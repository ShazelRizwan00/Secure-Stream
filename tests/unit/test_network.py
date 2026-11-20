"""Unit and integration tests for the network transfer layer."""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import struct
import threading
import time
from pathlib import Path

import pytest

from securestream.core.errors import (
    FormatError,
    NetworkError,
    ProtocolError,
    Rejected,
    UsageError,
)
from securestream.crypto.container import DEFAULT_CHUNK_SIZE, Header, KdfParams
from securestream.network.protocol import (
    MAX_CONTROL_BYTES,
    PROTOCOL_VERSION,
    Timeouts,
    close_quietly,
    expect_type,
    recv_exact,
    recv_message,
    send_message,
)
from securestream.network.receiver import Offer, receive_once
from securestream.network.sender import send_file


def _make_dummy_container(path: Path, payload_len: int = 1024) -> tuple[Header, bytes, str]:
    header = Header.build(
        original_size=payload_len,
        chunk_size=DEFAULT_CHUNK_SIZE,
        kdf=KdfParams(),
        salt=os.urandom(16),
        nonce_prefix=os.urandom(8),
        wrap_nonce=os.urandom(12),
        wrapped_dek=os.urandom(48),
    )
    header_bytes = header.serialize()
    # Dummy record data to match header.total_size
    records = os.urandom(header.total_size - len(header_bytes))
    full_data = header_bytes + records
    path.write_bytes(full_data)
    digest = hashlib.sha256(full_data).hexdigest()
    return header, full_data, digest


def test_protocol_roundtrip():
    s1, s2 = socket.socketpair()
    try:
        msg = {"type": "HELLO", "protocol": PROTOCOL_VERSION, "extra": "data"}
        send_message(s1, msg)
        received = recv_message(s2)
        assert received == msg
        expect_type(received, "HELLO")
    finally:
        s1.close()
        s2.close()


def test_protocol_oversize_declared():
    s1, s2 = socket.socketpair()
    try:
        # Declare 128 KiB frame (exceeds MAX_CONTROL_BYTES = 64 KiB)
        s1.sendall(struct.pack(">I", 128 * 1024))
        with pytest.raises(ProtocolError):
            recv_message(s2)
    finally:
        s1.close()
        s2.close()


def test_protocol_premature_eof():
    s1, s2 = socket.socketpair()
    try:
        s1.sendall(b"12")
        s1.close()
        with pytest.raises(ProtocolError):
            recv_exact(s2, 4)
    finally:
        s2.close()


def test_protocol_invalid_json():
    s1, s2 = socket.socketpair()
    try:
        raw = b"not json at all"
        s1.sendall(struct.pack(">I", len(raw)) + raw)
        with pytest.raises(ProtocolError):
            recv_message(s2)
    finally:
        s1.close()
        s2.close()


def test_protocol_missing_type():
    s1, s2 = socket.socketpair()
    try:
        raw = b'{"notype": 1}'
        s1.sendall(struct.pack(">I", len(raw)) + raw)
        with pytest.raises(ProtocolError):
            recv_message(s2)
    finally:
        s1.close()
        s2.close()


def test_sender_preflight_validations(tmp_path: Path):
    non_secure = tmp_path / "file.txt"
    non_secure.write_bytes(b"hello")
    with pytest.raises(UsageError):
        send_file("127.0.0.1", 45000, non_secure)

    corrupt_magic = tmp_path / "bad.secure"
    corrupt_magic.write_bytes(b"A" * 200)
    with pytest.raises(FormatError):
        send_file("127.0.0.1", 45000, corrupt_magic)

    non_existent = tmp_path / "nope.secure"
    with pytest.raises(UsageError):
        send_file("127.0.0.1", 45000, non_existent)


def test_loopback_transfer_success(tmp_path: Path):
    src_dir = tmp_path / "src"
    dst_dir = tmp_path / "dst"
    src_dir.mkdir()
    dst_dir.mkdir()

    src_file = src_dir / "transfer.secure"
    _hdr, full_data, src_digest = _make_dummy_container(src_file, payload_len=50_000)

    port = 45123
    recv_result = None
    recv_exc = None

    def run_receiver():
        nonlocal recv_result, recv_exc
        try:
            recv_result = receive_once(
                port=port,
                destination_dir=dst_dir,
                approve=lambda _: True,
            )
        except Exception as e:
            recv_exc = e

    t = threading.Thread(target=run_receiver)
    t.start()
    time.sleep(0.3)

    send_result = send_file("127.0.0.1", port, src_file)
    t.join(timeout=5)

    assert recv_exc is None
    assert recv_result is not None
    assert recv_result.bytes_received == len(full_data)
    assert send_result.bytes_sent == len(full_data)
    assert recv_result.sha256 == src_digest
    assert send_result.sha256 == src_digest

    saved_file = dst_dir / "transfer.secure"
    assert saved_file.exists()
    assert saved_file.read_bytes() == full_data


def test_transfer_decline(tmp_path: Path):
    src_dir = tmp_path / "src"
    dst_dir = tmp_path / "dst"
    src_dir.mkdir()
    dst_dir.mkdir()

    src_file = src_dir / "transfer.secure"
    _make_dummy_container(src_file, payload_len=1000)

    port = 45124
    recv_exc = None

    def run_receiver():
        nonlocal recv_exc
        try:
            receive_once(
                port=port,
                destination_dir=dst_dir,
                approve=lambda _: False,  # decline!
            )
        except Exception as e:
            recv_exc = e

    t = threading.Thread(target=run_receiver)
    t.start()
    time.sleep(0.3)

    with pytest.raises(Rejected):
        send_file("127.0.0.1", port, src_file)

    t.join(timeout=5)
    assert isinstance(recv_exc, Rejected)
    assert not (dst_dir / "transfer.secure").exists()
