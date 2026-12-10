"""Protocol-level attacks driven by a hand-written socket client against ``receive_once``.

Frames are built manually as ``len.to_bytes(4, "big") + json.dumps(obj).encode()`` - the
product's ``send_message`` is deliberately NOT reused, so framing bugs cannot hide. Every
receiver-side case asserts the receiver's exception type AND that the destination
directory ends up empty (no file, no ``*.part`` remnant).
"""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import struct
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

try:
    from tests.conftest import (
        connect_with_deadline,
        free_port,
        make_container,
        write_random,
    )
except ImportError:  # pragma: no cover - depends on import mode
    from conftest import connect_with_deadline, free_port, make_container, write_random

from securestream.core.errors import (
    FormatError,
    NetworkError,
    ProtocolError,
    Rejected,
    UsageError,
)
from securestream.crypto.container import HEADER_LEN
from securestream.network.protocol import PROTOCOL_VERSION, Timeouts
from securestream.network.receiver import receive_once
from securestream.network.sender import send_file

# --------------------------------------------------------------------------- helpers


def _frame(obj: dict) -> bytes:
    """Hand-built control frame: 4-byte big-endian length + JSON payload."""
    payload = json.dumps(obj).encode()
    return len(payload).to_bytes(4, "big") + payload


def _read_frame(sock: socket.socket) -> dict:
    header = b""
    while len(header) < 4:
        chunk = sock.recv(4 - len(header))
        if not chunk:
            raise ConnectionError("peer closed while reading frame length")
        header += chunk
    (length,) = struct.unpack(">I", header)
    payload = bytearray()
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            raise ConnectionError("peer closed while reading frame payload")
        payload.extend(chunk)
    return json.loads(bytes(payload))


def _hello(sock: socket.socket, protocol: int = PROTOCOL_VERSION) -> dict:
    sock.sendall(_frame({"type": "HELLO", "protocol": protocol}))
    return _read_frame(sock)


def _offer_for(container: Path, name: str = "good.secure", size_override: int | None = None) -> dict:
    data = container.read_bytes()
    return {
        "type": "OFFER",
        "name": name,
        "size": len(data) if size_override is None else size_override,
        "sha256": hashlib.sha256(data).hexdigest(),
        "header_b64": base64.b64encode(data[:HEADER_LEN]).decode(),
    }


def _run_receiver(
    port: int,
    dest_dir: Path,
    approve: Callable,
    timeouts: Timeouts | None = None,
) -> tuple[threading.Thread, dict, threading.Event]:
    holder: dict = {}
    done = threading.Event()

    def target() -> None:
        try:
            holder["result"] = receive_once(
                bind="127.0.0.1",
                port=port,
                destination_dir=dest_dir,
                approve=approve,
                timeouts=timeouts if timeouts is not None else Timeouts(),
            )
        except BaseException as err:  # noqa: BLE001 - re-raised into the test via holder
            holder["error"] = err
        finally:
            done.set()

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    return thread, holder, done


def _join_receiver(thread: threading.Thread, holder: dict, done: threading.Event) -> None:
    assert done.wait(15), "receiver thread did not terminate"
    thread.join(timeout=5)


def _assert_empty_dest(dest: Path) -> None:
    assert list(dest.iterdir()) == [], f"destination not empty: {list(dest.iterdir())}"
    assert list(dest.rglob("*.part")) == []


# ------------------------------------------------------------- receiver-side attacks


def test_offer_with_invalid_header_b64_rejected(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    port = free_port()
    thread, holder, done = _run_receiver(port, dest, lambda offer: True)
    sock = connect_with_deadline(port)
    _hello(sock)
    sock.sendall(
        _frame(
            {
                "type": "OFFER",
                "name": "x.secure",
                "size": HEADER_LEN + 32,
                "sha256": "a" * 64,
                "header_b64": base64.b64encode(b"\x00" * HEADER_LEN).decode(),
            }
        )
    )
    sock.close()
    _join_receiver(thread, holder, done)
    assert isinstance(holder.get("error"), FormatError)
    _assert_empty_dest(dest)


def test_offer_size_disagreeing_with_header_rejected(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    container = make_container(tmp_path / "c.secure", 4096, chunk_size=4096)
    port = free_port()
    thread, holder, done = _run_receiver(port, dest, lambda offer: True)
    sock = connect_with_deadline(port)
    _hello(sock)
    sock.sendall(_frame(_offer_for(container, size_override=container.stat().st_size + 1)))
    sock.close()
    _join_receiver(thread, holder, done)
    assert isinstance(holder.get("error"), FormatError)
    _assert_empty_dest(dest)


def test_control_frame_declaring_huge_length_rejected(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    port = free_port()
    thread, holder, done = _run_receiver(port, dest, lambda offer: True)
    sock = connect_with_deadline(port)
    _hello(sock)
    # Declare a ~4 GiB control frame length; must be refused before any allocation.
    sock.sendall(struct.pack(">I", 0xFFFFFFFF) + b"A" * 16)
    sock.close()
    _join_receiver(thread, holder, done)
    assert isinstance(holder.get("error"), ProtocolError)
    _assert_empty_dest(dest)


def test_midstream_disconnect_leaves_nothing(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    container = make_container(tmp_path / "c.secure", 8192, chunk_size=4096)
    data = container.read_bytes()
    port = free_port()
    thread, holder, done = _run_receiver(port, dest, lambda offer: True)
    sock = connect_with_deadline(port)
    _hello(sock)
    sock.sendall(_frame(_offer_for(container)))
    reply = _read_frame(sock)
    assert reply["type"] == "ACCEPT"
    sock.sendall(data[: len(data) // 2])  # halfway through the bytes
    sock.close()
    _join_receiver(thread, holder, done)
    assert isinstance(holder.get("error"), NetworkError)
    _assert_empty_dest(dest)


def test_silent_peer_times_out(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    port = free_port()
    thread, holder, done = _run_receiver(
        port, dest, lambda offer: True, timeouts=Timeouts(control=0.5)
    )
    sock = connect_with_deadline(port)
    try:
        sock.sendall(b"")  # no-op; peer deliberately sends nothing
        time.sleep(0.1)
    finally:
        sock.close()
    _join_receiver(thread, holder, done)
    assert isinstance(holder.get("error"), NetworkError)
    _assert_empty_dest(dest)


def test_hello_protocol_2_rejected(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    port = free_port()
    thread, holder, done = _run_receiver(port, dest, lambda offer: True)
    sock = connect_with_deadline(port)
    reply = _hello(sock, protocol=2)
    assert reply["type"] == "ERROR"
    sock.close()
    _join_receiver(thread, holder, done)
    assert isinstance(holder.get("error"), ProtocolError)
    _assert_empty_dest(dest)


# --------------------------------------------------------------- sender-side attacks


def test_sender_refuses_non_secure_extension(tmp_path: Path) -> None:
    plain = tmp_path / "file.txt"
    write_random(plain, 256)
    with pytest.raises(UsageError):
        send_file("127.0.0.1", free_port(), plain)

def test_sender_refuses_plaintext_renamed_to_secure(tmp_path: Path) -> None:
    fake = tmp_path / "fake.secure"
    write_random(fake, 512)
    with pytest.raises(FormatError) as info:
        send_file("127.0.0.1", free_port(), fake)
    assert info.value.field == "magic"


def test_sender_refuses_truncated_container(tmp_path: Path) -> None:
    container = make_container(tmp_path / "c.secure", 4096, chunk_size=4096)
    container.write_bytes(container.read_bytes()[:-8])
    with pytest.raises(FormatError):
        send_file("127.0.0.1", free_port(), container)


def test_declined_approval_propagates_rejected_and_writes_nothing(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    dest = tmp_path / "dest"
    src_dir.mkdir()
    dest.mkdir()
    container = make_container(src_dir / "c.secure", 4096, chunk_size=4096)
    port = free_port()
    thread, holder, done = _run_receiver(port, dest, lambda offer: False)

    # Retry only while the receiver has not bound its listening socket yet.
    last_err: Exception | None = None
    sent = False
    for _ in range(100):
        try:
            send_file("127.0.0.1", port, container)
            sent = True
            break
        except Rejected:
            sent = True
            break
        except NetworkError as err:  # connection refused before the bind won the race
            last_err = err
            time.sleep(0.05)
    assert sent, f"sender never reached a live receiver: {last_err}"

    _join_receiver(thread, holder, done)
    assert isinstance(holder.get("error"), Rejected)
    _assert_empty_dest(dest)


# ------------------------------------------------- post-stream integrity checks
#
# These two checks run *after* the user has approved the transfer, so they are the last
# line of defence on the receiver. Neither was previously exercised by any test.


def test_complete_stream_with_wrong_sha256_rejected(tmp_path: Path) -> None:
    """A full, well-framed stream whose bytes do not match the offered digest is refused."""
    dest = tmp_path / "dest"
    dest.mkdir()
    container = make_container(tmp_path / "c.secure", 8192, chunk_size=4096)
    data = container.read_bytes()
    offer = _offer_for(container)
    offer["sha256"] = "0" * 64  # structurally valid, deliberately not the real digest

    port = free_port()
    thread, holder, done = _run_receiver(port, dest, lambda offer: True)
    sock = connect_with_deadline(port)
    sock.settimeout(15.0)
    _hello(sock)
    sock.sendall(_frame(offer))
    assert _read_frame(sock)["type"] == "ACCEPT"
    sock.sendall(data)
    reply = _read_frame(sock)
    sock.close()

    assert reply["type"] == "RESULT"
    assert reply["ok"] is False
    assert "SHA-256" in reply["reason"]
    _join_receiver(thread, holder, done)
    assert isinstance(holder.get("error"), FormatError)
    _assert_empty_dest(dest)


def test_streamed_header_disagreeing_with_offer_rejected(tmp_path: Path) -> None:
    """A stream whose digest matches the offer but whose header does not is refused.

    The offered digest describes container B, while the offered header comes from the
    equally sized container A, so only the captured-header comparison can catch it.
    """
    dest = tmp_path / "dest"
    dest.mkdir()
    container_a = make_container(tmp_path / "a.secure", 8192, chunk_size=4096)
    container_b = make_container(tmp_path / "b.secure", 8192, chunk_size=4096)
    data_b = container_b.read_bytes()
    assert len(data_b) == container_a.stat().st_size, "containers must match in size"
    assert data_b[:HEADER_LEN] != container_a.read_bytes()[:HEADER_LEN]

    offer = _offer_for(container_b)
    offer["header_b64"] = base64.b64encode(container_a.read_bytes()[:HEADER_LEN]).decode()

    port = free_port()
    thread, holder, done = _run_receiver(port, dest, lambda offer: True)
    sock = connect_with_deadline(port)
    sock.settimeout(15.0)
    _hello(sock)
    sock.sendall(_frame(offer))
    assert _read_frame(sock)["type"] == "ACCEPT"
    sock.sendall(data_b)
    reply = _read_frame(sock)
    sock.close()

    assert reply["type"] == "RESULT"
    assert reply["ok"] is False
    assert "header" in reply["reason"]
    _join_receiver(thread, holder, done)
    error = holder.get("error")
    assert isinstance(error, FormatError)
    assert "header" in str(error)
    _assert_empty_dest(dest)
