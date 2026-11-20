"""Server-side TCP receiver for SecureStream containers.

Why this module exists and security rationale:
==============================================
Receiving untrusted binary data over TCP presents severe security risks:
path traversal, unbounded memory allocation, disk exhaustion, race conditions,
and partial write exposure.

This module enforces strict defense-in-depth protections:
1. Strict Offer Preflight & Auto-Rejection:
   Before prompting the user for approval or allocating disk space:
   - Validates that the offered file name contains no directory separators, parent
     references, or reserved device names via :func:`validate_offered_name`.
   - Bounds the declared container size between `HEADER_LEN` (118 bytes) and `max_bytes`.
   - Parses the 118-byte header from `header_b64` via :meth:`Header.parse`, verifying
     the `SSTR` magic bytes, version, chunk parameters, and KDF settings.
   - Verifies `header.total_size == size` to ensure the offered container layout is consistent.
   - Confirms that local disk space is sufficient for `size` plus 64 MiB headroom.
   Any failure automatically sends a `REJECT` control message to the peer and raises
   :class:`FormatError`.
2. Explicit User Approval:
   Transfers require explicit approval via the `approve` callback. If declined,
   the receiver transmits a `REJECT` control message and raises :class:`Rejected`.
3. Atomic and Non-Overwriting Output:
   Received ciphertext streams directly into an atomic temporary file managed by
   :func:`atomic_output(unique_path(...))`. Unfinished or rejected transfers never
   overwrite existing files and never leave partial `.part` remnants on failure.
4. On-the-Fly Verification:
   The receiver hashes the incoming raw stream with SHA-256 and records the first
   118 bytes. Only when the byte count matches `size`, the SHA-256 matches the offer,
   and the first 118 bytes match the validated header is the container committed
   to disk and a `RESULT{ok:true}` acknowledged to the sender.
"""

from __future__ import annotations

import base64
import hashlib
import socket
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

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
from securestream.core.fsutil import (
    atomic_output,
    free_space,
    unique_path,
    validate_offered_name,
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

__all__ = ["Offer", "ReceiveResult", "receive_once"]

_DISK_HEADROOM_BYTES: int = 64 * 1024 * 1024  # 64 MiB headroom
_RECV_BLOCK_SIZE: int = 256 * 1024           # 256 KiB read buffer


@dataclass(frozen=True, slots=True)
class Offer:
    """Validated transfer offer presented by a sender."""

    peer: tuple[str, int]
    name: str
    size: int
    sha256: str
    header: Header


@dataclass(frozen=True, slots=True)
class ReceiveResult:
    """Outcome of a successfully received container file."""

    path: Path
    peer: tuple[str, int]
    bytes_received: int
    elapsed_seconds: float
    sha256: str


def receive_once(
    bind: str = "0.0.0.0",
    port: int = 45999,
    destination_dir: Path | None = None,
    *,
    approve: Callable[[Offer], bool],
    timeouts: Timeouts = Timeouts(),
    progress: ProgressSink = NULL_SINK,
    cancel: CancelToken | None = None,
    max_bytes: int = 8 << 30,
) -> ReceiveResult:
    """Listen for one incoming container transfer, validate, stream, and verify.

    Prints nothing to the console; all status and interaction are mediated through
    the `approve` callback and `progress` sink.

    Raises:
        UsageError: if destination directory is invalid.
        FormatError: if container offer fails preflight validation or checksum verification.
        Rejected: if the `approve` callback returns False.
        ProtocolError: if the peer violates framing, version, or protocol states.
        NetworkError: on socket disruption, timeout, or short read.
        Cancelled: if transfer is cancelled via `cancel`.
    """
    dest_dir = (destination_dir or Path.cwd()).resolve()
    if not dest_dir.is_dir():
        raise UsageError(f"destination directory does not exist or is not a directory: {dest_dir}")

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    conn: socket.socket | None = None
    try:
        try:
            server_sock.bind((bind, port))
            server_sock.listen(1)
        except OSError as err:
            raise NetworkError(f"failed to bind listening socket on {bind}:{port}: {err}") from err

        if cancel is not None:
            server_sock.settimeout(0.5)
            while True:
                cancel.raise_if_cancelled()
                try:
                    conn, addr = server_sock.accept()
                    break
                except (socket.timeout, TimeoutError):
                    continue
        else:
            conn, addr = server_sock.accept()

    finally:
        close_quietly(server_sock)

    peer = (str(addr[0]), int(addr[1]))
    peer_str = f"{peer[0]}:{peer[1]}"
    phase = "handshake"

    try:
        # 1. Exchange HELLO
        conn.settimeout(timeouts.control)
        client_hello = recv_message(conn)
        expect_type(client_hello, "HELLO")
        client_proto = client_hello.get("protocol")
        if client_proto != PROTOCOL_VERSION:
            with suppress(Exception):
                send_message(
                    conn,
                    {"type": "ERROR", "reason": f"unsupported protocol version: {client_proto}"},
                )
            raise ProtocolError(f"unsupported client protocol version: {client_proto}")
        send_message(conn, {"type": "HELLO", "protocol": PROTOCOL_VERSION})

        # 2. Read OFFER
        phase = "offer"
        offer_msg = recv_message(conn)
        expect_type(offer_msg, "OFFER")

        def auto_reject(reason: str) -> NoReturn:
            with suppress(Exception):
                send_message(conn, {"type": "REJECT", "reason": reason})
            raise FormatError(reason)

        name = offer_msg.get("name")
        if not isinstance(name, str):
            auto_reject("offered name must be a string")
        try:
            safe_name = validate_offered_name(name)
        except FormatError as err:
            auto_reject(f"invalid offered file name: {err}")

        size = offer_msg.get("size")
        if not isinstance(size, int) or isinstance(size, bool):
            auto_reject("offered size must be an integer")
        if not (HEADER_LEN <= size <= max_bytes):
            auto_reject(f"offered container size {size} out of bounds ({HEADER_LEN}..{max_bytes})")

        sha256_hex = offer_msg.get("sha256")
        if (
            not isinstance(sha256_hex, str)
            or len(sha256_hex) != 64
            or not all(c in "0123456789abcdefABCDEF" for c in sha256_hex)
        ):
            auto_reject("offered sha256 must be a 64-character hexadecimal string")

        header_b64 = offer_msg.get("header_b64")
        if not isinstance(header_b64, str):
            auto_reject("offered header_b64 must be a string")

        try:
            header_bytes = base64.b64decode(header_b64, validate=True)
        except Exception as err:
            auto_reject(f"failed to decode base64 header: {err}")

        if len(header_bytes) != HEADER_LEN:
            auto_reject(f"decoded header length must be {HEADER_LEN} bytes, got {len(header_bytes)}")

        try:
            header = Header.parse(header_bytes)
        except FormatError as err:
            auto_reject(f"invalid container header: {err}")

        if header.total_size != size:
            auto_reject(
                f"container size mismatch: header declares {header.total_size} bytes, offer declares {size} bytes"
            )

        avail_space = free_space(dest_dir)
        if avail_space < size + _DISK_HEADROOM_BYTES:
            auto_reject(
                f"insufficient disk space on destination volume: available {avail_space} bytes, "
                f"required {size + _DISK_HEADROOM_BYTES} bytes"
            )

        # 3. User approval
        phase = "approval"
        offer = Offer(
            peer=peer,
            name=safe_name,
            size=size,
            sha256=sha256_hex,
            header=header,
        )

        try:
            approved = approve(offer)
        except Exception as err:
            with suppress(Exception):
                send_message(conn, {"type": "REJECT", "reason": f"approval failed: {err}"})
            raise Rejected(f"approval check failed: {err}") from err

        if not approved:
            with suppress(Exception):
                send_message(conn, {"type": "REJECT", "reason": "transfer declined by user"})
            raise Rejected("transfer declined by user")

        send_message(conn, {"type": "ACCEPT"})

        # 4. Stream raw bytes into atomic output
        phase = "receive"
        target_path = unique_path(dest_dir / safe_name)
        conn.settimeout(timeouts.idle)
        hasher = hashlib.sha256()
        captured_header = bytearray()
        received = 0
        t0 = time.perf_counter()

        report(progress, ProgressEvent(Phase.RECEIVE, 0, size))

        try:
            with atomic_output(target_path) as out_file:
                while received < size:
                    if cancel is not None:
                        cancel.raise_if_cancelled()
                    block_to_read = min(_RECV_BLOCK_SIZE, size - received)
                    try:
                        chunk = conn.recv(block_to_read)
                    except (socket.timeout, ConnectionError, OSError) as err:
                        raise NetworkError(f"network error during receive from {peer_str}: {err}") from err

                    if not chunk:
                        raise NetworkError(
                            f"connection closed prematurely after {received}/{size} bytes from {peer_str}"
                        )

                    out_file.write(chunk)
                    hasher.update(chunk)
                    if len(captured_header) < HEADER_LEN:
                        needed = HEADER_LEN - len(captured_header)
                        captured_header.extend(chunk[:needed])

                    received += len(chunk)
                    report(progress, ProgressEvent(Phase.RECEIVE, received, size))

                if received != size:
                    raise NetworkError(f"incomplete transfer: expected {size} bytes, got {received}")

                calc_sha256 = hasher.hexdigest()
                if calc_sha256.lower() != sha256_hex.lower():
                    with suppress(Exception):
                        send_message(conn, {"type": "RESULT", "ok": False, "reason": "SHA-256 verification failed"})
                    raise FormatError(
                        f"SHA-256 checksum mismatch: expected {sha256_hex}, calculated {calc_sha256}"
                    )

                if bytes(captured_header) != header_bytes:
                    with suppress(Exception):
                        send_message(conn, {"type": "RESULT", "ok": False, "reason": "header bytes mismatch"})
                    raise FormatError("captured header bytes do not match offered header")

        except (SecureStreamError, Cancelled):
            raise
        except (socket.timeout, ConnectionError, OSError) as err:
            raise NetworkError(f"network error during receive from {peer_str}: {err}") from err

        # 5. Send RESULT
        phase = "result"
        conn.settimeout(timeouts.control)
        send_message(conn, {"type": "RESULT", "ok": True})
        elapsed = max(time.perf_counter() - t0, 1e-6)

        return ReceiveResult(
            path=target_path,
            peer=peer,
            bytes_received=received,
            elapsed_seconds=elapsed,
            sha256=calc_sha256,
        )

    except SecureStreamError:
        raise
    except (socket.timeout, ConnectionError, OSError) as err:
        raise NetworkError(f"network error during {phase} with {peer_str}: {err}") from err
    finally:
        close_quietly(conn)
