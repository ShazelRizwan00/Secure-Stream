"""Wire protocol encoding, framing, and primitives for TCP transfers.

Why this module exists and security rationale:
==============================================
SecureStream transfers encrypted containers over a dedicated TCP stream.
The transport exchanges JSON-encoded control messages (HELLO, OFFER,
ACCEPT/REJECT, RESULT) framed by a 4-byte big-endian unsigned length prefix,
followed by raw unencapsulated container bytes.

Security principles:
1. Strict Frame Bounds (DoS Defense):
   Control frames are strictly capped at MAX_CONTROL_BYTES (64 KiB). Any peer
   declaring a frame exceeding this limit is immediately disconnected and raises
   ProtocolError before allocating memory, preventing buffer-exhaustion attacks.
2. Exact Read Discipline:
   TCP is a byte-stream transport where socket read boundaries do not match
   application write boundaries. `recv_exact` loops until the full byte count is
   received; any premature EOF or socket disruption raises ProtocolError or
   NetworkError rather than silently returning partial data.
3. Fail-Closed Type Validation:
   Every control frame must deserialize into a valid JSON object containing a
   string "type" attribute. Malformed JSON, non-object payloads, or unexpected
   message types immediately raise ProtocolError and terminate the connection.
"""

from __future__ import annotations

import json
import socket
import struct
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

from securestream.core.errors import ProtocolError

__all__ = [
    "MAX_CONTROL_BYTES",
    "PROTOCOL_VERSION",
    "Timeouts",
    "close_quietly",
    "expect_type",
    "recv_exact",
    "recv_message",
    "send_message",
]

#: Supported protocol version.
PROTOCOL_VERSION: int = 1

#: Maximum allowed control frame payload size (64 KiB).
MAX_CONTROL_BYTES: int = 64 * 1024


@dataclass(frozen=True)
class Timeouts:
    """Socket timeout thresholds in seconds for transfer phases."""

    connect: float = 10.0
    control: float = 30.0
    approval: float = 120.0
    idle: float = 30.0


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from sock, looping on short reads.

    Security reason: prevents partial reads from causing silent frame desynchronization.

    Raises:
        ProtocolError: if EOF is encountered before n bytes are read.
    """
    if n < 0:
        raise ValueError(f"n must be non-negative, got {n}")
    if n == 0:
        return b""

    buf = bytearray(n)
    view = memoryview(buf)
    received = 0
    while received < n:
        nbytes = sock.recv_into(view[received:], n - received)
        if nbytes == 0:
            raise ProtocolError(f"unexpected end of stream: expected {n} bytes, got {received}")
        received += nbytes
    return bytes(buf)


def send_message(sock: socket.socket, obj: dict[str, Any]) -> None:
    """Serialize and send a JSON control frame prefixed by 4-byte big-endian length.

    Raises:
        ProtocolError: if the serialized frame exceeds MAX_CONTROL_BYTES.
    """
    try:
        payload = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as err:
        raise ProtocolError(f"failed to serialize control message: {err}") from err

    if len(payload) > MAX_CONTROL_BYTES:
        raise ProtocolError(f"control frame size {len(payload)} exceeds maximum {MAX_CONTROL_BYTES}")

    frame = struct.pack(">I", len(payload)) + payload
    sock.sendall(frame)


def recv_message(sock: socket.socket) -> dict[str, Any]:
    """Read and deserialize a length-prefixed JSON control frame.

    Raises:
        ProtocolError: if declared length exceeds cap, frame is truncated,
                       JSON is invalid, payload is not an object, or type is missing.
    """
    length_bytes = recv_exact(sock, 4)
    (length,) = struct.unpack(">I", length_bytes)
    if length > MAX_CONTROL_BYTES:
        raise ProtocolError(f"control frame declared length {length} exceeds maximum {MAX_CONTROL_BYTES}")

    payload = recv_exact(sock, length)
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as err:
        raise ProtocolError(f"control frame payload is not valid UTF-8: {err}") from err

    try:
        data = json.loads(text)
    except json.JSONDecodeError as err:
        raise ProtocolError(f"malformed JSON in control frame: {err}") from err

    if not isinstance(data, dict):
        raise ProtocolError("control frame payload must be a JSON object")

    if "type" not in data or not isinstance(data["type"], str):
        raise ProtocolError("control frame missing required string 'type' field")

    return data


def expect_type(msg: dict[str, Any], expected: str) -> None:
    """Verify that msg has the expected 'type', raising ProtocolError if it does not."""
    msg_type = msg.get("type")
    if msg_type != expected:
        if msg_type == "ERROR":
            reason = msg.get("reason", "no reason provided")
            raise ProtocolError(f"peer sent ERROR: {reason}")
        raise ProtocolError(f"unexpected message type: expected {expected!r}, got {msg_type!r}")


def close_quietly(sock: socket.socket | None) -> None:
    """Close a socket suppressing all exceptions."""
    if sock is not None:
        with suppress(Exception):
            sock.shutdown(socket.SHUT_RDWR)
        with suppress(Exception):
            sock.close()
