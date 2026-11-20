"""Peer-supplied file-name attacks: traversal, absolute paths, and collisions.

A hostile sender must never steer the receiver's write outside the chosen destination
directory, and an existing file must never be clobbered - collisions land as
``name (1).secure``.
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
    from tests.conftest import connect_with_deadline, free_port, make_container
except ImportError:  # pragma: no cover - depends on import mode
    from conftest import connect_with_deadline, free_port, make_container

from securestream.core.errors import FormatError
from securestream.crypto.container import HEADER_LEN
from securestream.network.protocol import PROTOCOL_VERSION
from securestream.network.receiver import receive_once


def _frame(obj: dict) -> bytes:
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


def _offer_for(container: Path, name: str) -> dict:
    data = container.read_bytes()
    return {
        "type": "OFFER",
        "name": name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "header_b64": base64.b64encode(data[:HEADER_LEN]).decode(),
    }


def _run_receiver(port: int, dest_dir: Path, approve: Callable) -> tuple[threading.Thread, dict, threading.Event]:
    holder: dict = {}
    done = threading.Event()

    def target() -> None:
        try:
            holder["result"] = receive_once(
                bind="127.0.0.1",
                port=port,
                destination_dir=dest_dir,
                approve=approve,
            )
        except BaseException as err:  # noqa: BLE001
            holder["error"] = err
        finally:
            done.set()

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    return thread, holder, done


BAD_NAMES = ["../evil.secure", r"C:\evil.secure", r"..\evil.secure"]


@pytest.mark.parametrize("bad_name", BAD_NAMES, ids=["dotdot-slash", "windows-absolute", "dotdot-backslash"])
def test_hostile_offered_name_refused_and_nothing_escaped(tmp_path: Path, bad_name: str) -> None:
    root = tmp_path / "root"
    dest = root / "dest"
    dest.mkdir(parents=True)
    container = make_container(tmp_path / "c.secure", 4096, chunk_size=4096)

    port = free_port()
    thread, holder, done = _run_receiver(port, dest, lambda offer: True)
    sock = connect_with_deadline(port)
    sock.sendall(_frame({"type": "HELLO", "protocol": PROTOCOL_VERSION}))
    _read_frame(sock)
    sock.sendall(_frame(_offer_for(container, bad_name)))
    sock.close()

    assert done.wait(15)
    thread.join(timeout=5)
    assert isinstance(holder.get("error"), FormatError)
    assert list(dest.iterdir()) == []
    # Nothing may have been created anywhere outside the destination directory.
    assert sorted(entry.name for entry in root.iterdir()) == ["dest"]
    assert list(dest.rglob("*.part")) == []


def test_existing_destination_name_collides_into_unique_suffix(tmp_path: Path) -> None:
    root = tmp_path / "root"
    dest = root / "dest"
    dest.mkdir(parents=True)
    original = dest / "dup.secure"
    original.write_bytes(b"ORIGINAL-CONTENT-MUST-SURVIVE")

    container = make_container(tmp_path / "c.secure", 4096, chunk_size=4096)
    port = free_port()
    thread, holder, done = _run_receiver(port, dest, lambda offer: True)
    sock = connect_with_deadline(port)
    sock.sendall(_frame({"type": "HELLO", "protocol": PROTOCOL_VERSION}))
    _read_frame(sock)
    sock.sendall(_frame(_offer_for(container, "dup.secure")))
    reply = _read_frame(sock)
    assert reply["type"] == "ACCEPT"
    sock.sendall(container.read_bytes())
    result = _read_frame(sock)
    assert result["type"] == "RESULT" and result["ok"] is True
    sock.close()

    assert done.wait(15)
    thread.join(timeout=5)
    assert "error" not in holder

    landed = dest / "dup (1).secure"
    assert landed.is_file(), f"expected collision copy, got {sorted(p.name for p in dest.iterdir())}"
    assert landed.read_bytes() == container.read_bytes()
    assert original.read_bytes() == b"ORIGINAL-CONTENT-MUST-SURVIVE"
    assert {entry.name for entry in dest.iterdir()} == {"dup.secure", "dup (1).secure"}
