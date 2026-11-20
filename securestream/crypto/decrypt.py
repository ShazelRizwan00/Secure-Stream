"""Streaming file decryption with chunked AES-256-GCM tag verification.

Why this module exists and security rationale:
==============================================
Decrypting untrusted files requires strict defenses against corruption, truncation,
reordering, and denial of service:
1. **Preflight size validation**: Before performing expensive key derivation (Argon2id)
   or allocating buffers, :func:`securestream.crypto.container.check_container_size`
   verifies that the exact file size matches ``header.total_size``. A truncated or
   padded file is rejected immediately via :class:`FormatError` without burning CPU.
2. **Cryptographic binding**: DEK unwrap verifies that container metadata (including
   chunk size, original size, and KDF parameters) was not altered. An incorrect password
   or tampered header immediately raises :class:`AuthError`.
3. **Chunk-level authentication**: Every chunk record includes a 16-byte GCM authentication
   tag and authenticates 127 bytes of AAD (header || chunk_index || final_flag).
   Any swapped, modified, or reordered record raises :class:`AuthError` identifying the
   exact chunk index.
4. **Atomic output isolation**: AES-GCM in streaming mode produces plaintext before the
   tag is verified at the end of each record. Therefore, decrypted data must only ever
   be written to the :func:`securestream.core.atomic_output` temporary file. If any
   authentication tag fails, the temporary file is unlinked immediately, ensuring
   unauthenticated plaintext is never reachable at the destination path.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from securestream.core import (
    NULL_SINK,
    AuthError,
    CancelToken,
    FormatError,
    Phase,
    ProgressEvent,
    ProgressSink,
    UsageError,
    atomic_output,
    report,
)
from securestream.crypto.container import (
    HEADER_LEN,
    TAG_LEN,
    Header,
    check_container_size,
)
from securestream.crypto.key_manager import (
    derive_kek,
    unwrap_dek,
    zero,
)

__all__ = [
    "DecryptResult",
    "StreamDecryptor",
    "decrypt_file",
]

_READ_BUFFER = 1024 * 1024  # 1 MiB buffered reader


@dataclass(frozen=True, slots=True)
class DecryptResult:
    """Result summary of a completed file decryption operation."""

    source: Path
    destination: Path
    plaintext_size: int
    container_size: int
    chunk_size: int
    chunk_count: int
    elapsed_seconds: float


class StreamDecryptor:
    """Stateful chunked stream decryptor using AES-256-GCM.

    Enforces strict ascending chunk sequence starting at 0, verifies authentication
    tags, and validates that the container stream reached its declared final chunk.
    """

    __slots__ = ("_dek", "_header", "_next_index", "_saw_final")

    def __init__(self, dek: bytearray | bytes, header: Header) -> None:
        self._dek = dek
        self._header = header
        self._next_index = 0
        self._saw_final = False

    def open(self, record: bytes, index: int, final: bool) -> bytes:
        """Decrypt and verify one chunk record.

        Parameters:
            record: Ciphertext record (ciphertext + 16-byte authentication tag).
            index: Zero-based sequence number matching the expected chunk index.
            final: True if this is the final chunk in the stream.

        Returns:
            Decrypted plaintext bytes.

        Raises:
            UsageError: If chunk index is out of order, open is called after final,
                or final flag does not match the terminal chunk position.
            FormatError: If record length does not match expected chunk record size.
            AuthError: If authentication tag verification fails.
        """
        if self._saw_final:
            raise UsageError("cannot open chunks after final chunk has been opened")
        if index != self._next_index:
            raise UsageError(
                f"chunk index out of order: expected {self._next_index}, got {index}"
            )
        expected_final = index == self._header.chunk_count - 1
        if final != expected_final:
            raise UsageError(
                f"final flag mismatch for chunk {index}: expected {expected_final}, got {final}"
            )
        expected_len = self._header.record_len(index)
        if len(record) != expected_len:
            raise FormatError(
                f"invalid record length for chunk {index}: expected {expected_len} bytes, got {len(record)}",
                field=f"chunk_{index}",
            )

        ciphertext = record[:-TAG_LEN]
        tag = record[-TAG_LEN:]
        nonce = self._header.nonce_prefix + index.to_bytes(4, "big")
        aad = self._header.chunk_aad(index, final)

        cipher = Cipher(algorithms.AES(bytes(self._dek)), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
        decryptor.authenticate_additional_data(aad)
        try:
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        except InvalidTag as err:
            raise AuthError(
                f"authentication failed for chunk {index}: invalid authentication tag",
                chunk_index=index,
            ) from err

        self._next_index += 1
        if final:
            self._saw_final = True

        return plaintext

    def finish(self) -> None:
        """Validate that the container stream terminated cleanly at the final chunk.

        Raises:
            FormatError: If the final chunk record was not processed or stream is incomplete.
        """
        if not (self._saw_final and self._next_index == self._header.chunk_count):
            raise FormatError(
                "container stream truncated: final chunk was not reached",
                field="chunk_count",
            )


def decrypt_file(
    source: Path,
    destination: Path,
    password: bytes,
    *,
    progress: ProgressSink = NULL_SINK,
    cancel: CancelToken | None = None,
    overwrite: bool = False,
) -> DecryptResult:
    """Decrypt a SecureStream container file to its original plaintext.

    Order of operations:
    1. Validate source file exists and is a regular file.
    2. Read 118-byte container header and parse operational parameters.
    3. Run preflight size validation against actual file size BEFORE key derivation.
    4. Derive KEK via Argon2id and unwrap DEK (raises AuthError on wrong password/tampering).
    5. Inside atomic_output, read and decrypt each record, writing to isolated temporary file.
    6. Verify total plaintext bytes match header.original_size and call decryptor.finish().
    7. Securely zero key buffers in a finally block.

    Parameters:
        source: Path to input container file.
        destination: Path to write the decrypted plaintext.
        password: User-provided password bytes.
        progress: Progress callback receiving ProgressEvents.
        cancel: Optional cancellation token checked per chunk.
        overwrite: Whether to overwrite an existing destination file.

    Returns:
        :class:`DecryptResult` with operation statistics.

    Raises:
        UsageError: If inputs are invalid or destination already exists without overwrite.
        FormatError: If container is malformed, truncated, or size check fails.
        AuthError: If password is incorrect, header is tampered, or any chunk tag fails.
        Cancelled: If cancellation was requested via ``cancel``.
    """
    src_path = Path(source)
    dest_path = Path(destination)

    if not src_path.exists():
        raise UsageError(f"source file does not exist: {src_path}")
    if not src_path.is_file():
        raise UsageError(f"source must be a regular file: {src_path}")
    if not isinstance(password, (bytes, bytearray)):
        raise UsageError("password must be bytes or bytearray")

    if dest_path.is_dir():
        raise UsageError(f"destination is a directory: {dest_path}")
    if not overwrite and dest_path.exists():
        raise UsageError(f"{dest_path} already exists; refusing to overwrite")

    if cancel is not None:
        cancel.raise_if_cancelled()

    t0 = time.perf_counter()
    actual_file_size = src_path.stat().st_size
    if actual_file_size < HEADER_LEN:
        raise FormatError(
            f"file too small to be a SecureStream container: {actual_file_size} bytes, "
            f"minimum header size is {HEADER_LEN} bytes",
            field="container_size",
        )

    kek: bytearray | None = None
    dek: bytearray | None = None

    try:
        with open(src_path, "rb", buffering=_READ_BUFFER) as src_file:
            raw_header = src_file.read(HEADER_LEN)
            if len(raw_header) != HEADER_LEN:
                raise FormatError(
                    f"could not read full header: expected {HEADER_LEN} bytes, got {len(raw_header)}",
                    field="header_len",
                )
            header = Header.parse(raw_header)

            # Preflight size verification: MUST happen before Argon2 derivation
            check_container_size(header, actual_file_size)

            kek = derive_kek(password, header.salt, header.kdf)
            report(progress, ProgressEvent(Phase.KDF, 1, 1))

            dek = unwrap_dek(kek, header.wrap_nonce, header.wrapped_dek, header.wrap_aad_full())

            with atomic_output(dest_path, overwrite=overwrite) as dest_file:
                decryptor = StreamDecryptor(dek, header)
                written_bytes = 0

                for index in range(header.chunk_count):
                    if cancel is not None:
                        cancel.raise_if_cancelled()

                    expected_rec_len = header.record_len(index)
                    record = src_file.read(expected_rec_len)
                    if len(record) != expected_rec_len:
                        raise FormatError(
                            f"short read at chunk {index}: expected {expected_rec_len} bytes, "
                            f"got {len(record)} bytes",
                            field=f"chunk_{index}",
                        )

                    final = index == header.chunk_count - 1
                    plaintext_chunk = decryptor.open(record, index, final)
                    dest_file.write(plaintext_chunk)
                    written_bytes += len(plaintext_chunk)
                    report(progress, ProgressEvent(Phase.DECRYPT, written_bytes, header.original_size))

                if written_bytes != header.original_size:
                    raise FormatError(
                        f"plaintext size mismatch: expected {header.original_size} bytes, "
                        f"wrote {written_bytes} bytes",
                        field="original_size",
                    )

                decryptor.finish()

                if src_file.read(1) != b"":
                    raise FormatError(
                        "extra trailing data found after container records",
                        field="container_size",
                    )

        elapsed = time.perf_counter() - t0
        return DecryptResult(
            source=src_path,
            destination=dest_path,
            plaintext_size=header.original_size,
            container_size=actual_file_size,
            chunk_size=header.chunk_size,
            chunk_count=header.chunk_count,
            elapsed_seconds=elapsed,
        )
    finally:
        if dek is not None:
            zero(dek)
        if kek is not None:
            zero(kek)
