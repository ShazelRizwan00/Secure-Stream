"""Client-side TCP sender for SecureStream containers.

Why this module exists and security rationale:
==============================================
SecureStream containers are self-contained, authenticated cryptographic objects.
The sender connects to a remote receiver over TCP to transmit a container file.

Security principles:
1. Strict Pre-Transfer File Validation:
   Before opening a network connection or sending any bytes, the file is validated:
   - Must exist, be a regular file, and end with the `.secure` extension.
   - The first 118 bytes are parsed via :meth:`Header.parse` to enforce valid
     container magic (`SSTR`), supported version, and consistent parameters. Plaintext
     files renamed to `.secure` are rejected with :class:`FormatError`.
   - The actual file size on disk is compared against `header.total_size`. Padded
     or truncated containers are rejected with :class:`FormatError`.
   - The file size must not exceed `max_bytes` (default 8 GiB).
2. Two-Pass Verification:
   A preliminary pass computes the full SHA-256 digest in 1 MiB blocks before
   transmission, allowing the receiver to verify end-to-end integrity against the
   offered digest before committing the received file.
3. Strict Protocol State Machine:
   The sender enforces the sequence: HELLO -> OFFER -> ACCEPT/REJECT -> raw stream -> RESULT.
   Any unexpected response or protocol violation raises :class:`ProtocolError` or
   :class:`Rejected`, closing the connection immediately.
4. Transport Error Mapping:
   Socket timeouts, connection drops, and OS-level network errors are caught and
   mapped to :class:`NetworkError`, identifying the peer and operation phase.
"""

from __future__ import annotations

import base64
import hashlib
import socket
import time
from dataclasses import dataclass
from pathlib import Path

from securestream.core.errors import (
    Cancelled,
    FormatError,
    NetworkError,
    ProtocolError,
    Rejected,
    SecureStreamError,
    UsageError,
)
from securestream.core.events import (
    NULL_SINK,
    CancelToken,
    Phase,
    ProgressEvent,
    ProgressSink,
    report,
)
from securestream.crypto.container import HEADER_LEN, Header
from securestream.network.protocol import (
    PROTOCOL_VERSION,
    Timeouts,
    close_quietly,
    expect_type,
    recv_message,
    send_message,
)

__all__ = ["SendResult", "send_file"]

_SHA256_BLOCK_SIZE: int = 1024 * 1024  # 1 MiB
_SEND_BLOCK_SIZE: int = 256 * 1024     # 256 KiB


@dataclass(frozen=True, slots=True)
class SendResult:
    """Outcome of a successful container file transfer."""

    path: Path
    peer: tuple[str, int]
    bytes_sent: int
    elapsed_seconds: float
    sha256: str


def send_file(
    host: str,
    port: int,
    path: Path,
    *,
    timeouts: Timeouts = Timeouts(),
    progress: ProgressSink = NULL_SINK,
    cancel: CancelToken | None = None,
    max_bytes: int = 8 << 30,
) -> SendResult:
    """Send a SecureStream container file to a remote peer over TCP.

    Two-pass design:
        A first pass computes the SHA-256 digest of the entire file in 1 MiB
        blocks prior to connection establishment. This ensures that the OFFER
        control frame conveys the authoritative digest before any payload is sent.
        The second pass streams the raw container bytes in 256 KiB blocks.

    Raises:
        UsageError: if the path is invalid, not regular, does not end in `.secure`,
                    or exceeds `max_bytes`.
        FormatError: if the container header is invalid or the file size does not
                     match `header.total_size`.
        Rejected: if the peer receiver declines the transfer.
        ProtocolError: if the peer violates framing, version, or state sequencing.
        NetworkError: on connection failure, reset, timeout, or receiver failure.
        Cancelled: if transfer is aborted via `cancel`.
    """
    path_obj = Path(path)

    # 1. Validate file exists and is a regular file
    if not path_obj.is_file():
        raise UsageError(f"file not found or not a regular file: {path_obj}")

    # 2. Refuse any file that does not end with .secure
    if not path_obj.name.lower().endswith(".secure"):
        raise UsageError(f"refusing to transfer file without .secure extension: {path_obj.name}")

    # 3. Read first 118 bytes and parse container header
    file_size = path_obj.stat().st_size
    if file_size < HEADER_LEN:
        raise FormatError(f"container file is too small ({file_size} bytes, minimum {HEADER_LEN} bytes)")

    with open(path_obj, "rb") as f:
        header_bytes = f.read(HEADER_LEN)

    if len(header_bytes) != HEADER_LEN:
        raise FormatError(f"failed to read full header: got {len(header_bytes)} bytes")

    header = Header.parse(header_bytes)

    # 4. Require file size == header.total_size
    if file_size != header.total_size:
        raise FormatError(
            f"container size mismatch: header declares total_size {header.total_size}, but file size is {file_size}"
        )

    # 5. Require size <= max_bytes
    if file_size > max_bytes:
        raise UsageError(f"container size {file_size} exceeds maximum transfer limit {max_bytes}")

    # Compute SHA-256 digest in a preliminary pass over 1 MiB blocks
    hasher = hashlib.sha256()
    with open(path_obj, "rb") as f:
        while block := f.read(_SHA256_BLOCK_SIZE):
            hasher.update(block)
    file_sha256 = hasher.hexdigest()
    header_b64 = base64.b64encode(header_bytes).decode("ascii")

    peer = (host, port)
    peer_str = f"{host}:{port}"
    phase = "connect"
    sock: socket.socket | None = None

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeouts.connect)
        sock.connect(peer)

        # Exchange HELLO
        phase = "handshake"
        sock.settimeout(timeouts.control)
        send_message(sock, {"type": "HELLO", "protocol": PROTOCOL_VERSION})
        hello_reply = recv_message(sock)
        expect_type(hello_reply, "HELLO")
        if hello_reply.get("protocol") != PROTOCOL_VERSION:
            raise ProtocolError(f"unsupported peer protocol version: {hello_reply.get('protocol')}")

        # Send OFFER
        phase = "offer"
        offer_msg = {
            "type": "OFFER",
            "name": path_obj.name,
            "size": file_size,
            "sha256": file_sha256,
            "header_b64": header_b64,
        }
        send_message(sock, offer_msg)

        # Wait for ACCEPT / REJECT
        phase = "approval"
        sock.settimeout(timeouts.approval)
        approval_msg = recv_message(sock)
        if approval_msg.get("type") == "REJECT":
            reason = approval_msg.get("reason", "transfer rejected by peer")
            raise Rejected(f"transfer rejected by peer: {reason}")
        expect_type(approval_msg, "ACCEPT")

        # Stream raw bytes in blocks
        phase = "send"
        sock.settimeout(timeouts.idle)
        sent = 0
        t0 = time.perf_counter()
        report(progress, ProgressEvent(Phase.SEND, 0, file_size))

        with open(path_obj, "rb") as f:
            while sent < file_size:
                if cancel is not None:
                    cancel.raise_if_cancelled()
                block_size = min(_SEND_BLOCK_SIZE, file_size - sent)
                chunk = f.read(block_size)
                if not chunk:
                    raise ProtocolError(f"local file ended unexpectedly at {sent}/{file_size} bytes")
                sock.sendall(chunk)
                sent += len(chunk)
                report(progress, ProgressEvent(Phase.SEND, sent, file_size))

        # Await RESULT
        phase = "result"
        sock.settimeout(timeouts.control)
        result_msg = recv_message(sock)
        expect_type(result_msg, "RESULT")
        if not result_msg.get("ok"):
            reason = result_msg.get("reason", "remote receiver reported failure")
            raise NetworkError(f"remote receiver failed: {reason}")

        elapsed = max(time.perf_counter() - t0, 1e-6)
        return SendResult(
            path=path_obj,
            peer=peer,
            bytes_sent=sent,
            elapsed_seconds=elapsed,
            sha256=file_sha256,
        )

    except SecureStreamError:
        raise
    except (socket.timeout, ConnectionError, OSError) as err:
        raise NetworkError(f"network error during {phase} with {peer_str}: {err}") from err
    finally:
        close_quietly(sock)
