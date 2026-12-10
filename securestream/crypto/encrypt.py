"""Streaming file encryption with chunked AES-256-GCM and authenticated metadata.

Why this module exists and security rationale:
==============================================
Encrypting multi-gigabyte files requires constant-memory streaming. Loading whole files
into memory before encryption risks out-of-memory crashes and denies pipelining.
However, standard AES-GCM across an entire stream without framing cannot detect truncation
or reordering until the final authentication tag is verified.

SecureStream addresses this by chunking the file into fixed-size records (default 1 MiB)
and encrypting each record individually using AES-256-GCM.
To prevent chunk reordering, truncation, omission, duplication, or cross-file substitution:
1. Every chunk is encrypted with a unique 12-byte nonce: ``header.nonce_prefix (8 bytes) ||
   chunk_index (4 bytes, big-endian)``.
2. Every chunk is authenticated with 127 bytes of Associated Authenticated Data (AAD):
   ``header_bytes (118 bytes) || chunk_index (8 bytes, big-endian) || final_flag (1 byte)``.
3. State machine rules enforced by :class:`StreamEncryptor`:
   - Chunks must be sealed in strictly ascending sequential order starting at index 0.
   - Exactly one chunk may have ``final=True``, after which no further chunks can be sealed.
4. Atomicity: encrypted records are written to a temporary ``.part`` file via
   :func:`securestream.core.atomic_output` and renamed only after the entire container
   is successfully sealed.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from securestream.core import (
    NULL_SINK,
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
    DEFAULT_CHUNK_SIZE,
    WRAPPED_DEK_LEN,
    Header,
    KdfParams,
    chunk_aad,
)
from securestream.crypto.key_manager import (
    derive_kek,
    new_dek,
    new_nonce_prefix,
    new_salt,
    new_wrap_nonce,
    wrap_dek,
    zero,
)

__all__ = [
    "EncryptResult",
    "StreamEncryptor",
    "encrypt_file",
]


@dataclass(frozen=True, slots=True)
class EncryptResult:
    """Result summary of a completed file encryption operation."""

    source: Path
    destination: Path
    plaintext_size: int
    container_size: int
    chunk_size: int
    chunk_count: int
    elapsed_seconds: float


class StreamEncryptor:
    """Stateful chunked stream encryptor using AES-256-GCM.

    Enforces strict ascending chunk sequence starting at 0 and prohibits sealing
    any chunks after a ``final=True`` chunk.

    The AEAD object and the serialized header are built once per stream instead of
    once per chunk: ``AESGCM`` takes the nonce, plaintext and associated data in one
    call and returns ``ciphertext || tag`` as a single buffer, and re-packing the
    118-byte header for every AAD would be pure overhead.

    Key hygiene note: the streamer deliberately does **not** keep a reference to the caller's
    DEK buffer; ``AESGCM`` holds the only copy it needs, inside an OpenSSL context that
    Python cannot zero. That is one long-lived copy per stream instead of one per chunk,
    and :func:`securestream.crypto.key_manager.zero` still wipes the caller's ``bytearray``.
    """

    __slots__ = ("_aead", "_header", "_header_bytes", "_next_index", "_sealed_final")

    def __init__(self, dek: bytearray | bytes, header: Header) -> None:
        self._header = header
        self._aead = AESGCM(bytes(dek))
        self._header_bytes = header.serialize()
        self._next_index = 0
        self._sealed_final = False

    def seal(self, chunk: bytes | bytearray | memoryview, index: int, final: bool) -> bytes:
        """Encrypt and authenticate a plaintext chunk.

        Parameters:
            chunk: Plaintext payload bytes for this chunk.
            index: Zero-based sequence number matching the expected chunk index.
            final: True if this is the last chunk in the stream.

        Returns:
            Ciphertext concatenated with the 16-byte GCM authentication tag.

        Raises:
            UsageError: If chunk index is out of order, sealing is attempted after
                final, or final flag does not match the terminal chunk position.
        """
        if self._sealed_final:
            raise UsageError("cannot seal chunks after final chunk has been sealed")
        if index != self._next_index:
            raise UsageError(
                f"chunk index out of order: expected {self._next_index}, got {index}"
            )
        expected_final = index == self._header.chunk_count - 1
        if final != expected_final:
            raise UsageError(
                f"final flag mismatch for chunk {index}: expected {expected_final}, got {final}"
            )

        self._next_index += 1
        if final:
            self._sealed_final = True

        nonce = self._header.nonce_prefix + index.to_bytes(4, "big")
        aad = chunk_aad(self._header_bytes, index, final)

        return self._aead.encrypt(nonce, chunk, aad)


def encrypt_file(
    source: Path,
    destination: Path,
    password: bytes,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    kdf: KdfParams | None = None,
    progress: ProgressSink = NULL_SINK,
    cancel: CancelToken | None = None,
    overwrite: bool = False,
    durable: bool = True,
) -> EncryptResult:
    """Encrypt a file into a chunked authenticated SecureStream container.

    Order of operations:
    1. Validate source file exists and is a regular file.
    2. Snapshot source size.
    3. Generate salt, nonce prefix, wrap nonce, and DEK.
    4. Build a placeholder header to obtain the 70-byte AAD.
    5. Wrap the DEK with AES-256-GCM using derived KEK and 70-byte AAD.
    6. Rebuild the final Header with the real wrapped DEK.
    7. Atomically write the 118-byte header followed by chunk records.
    8. Report progress and enforce cancellation at chunk boundaries.
    9. Securely zero key buffers in a finally block.

    Chunks are read into one reused ``bytearray`` with ``readinto`` against an
    unbuffered handle, so the loop performs neither a per-chunk allocation nor the
    extra copy a buffered reader would make.

    Parameters:
        source: Path to plaintext file to encrypt.
        destination: Path to write the output container.
        password: User-provided encryption password bytes.
        chunk_size: Size of plaintext chunks (power of 2, 4 KiB..16 MiB).
        kdf: Optional Argon2id parameters (defaults to 64 MiB / 3 / 4).
        progress: Progress callback receiving ProgressEvents.
        cancel: Optional cancellation token checked per chunk.
        overwrite: Whether to overwrite an existing destination file.
        durable: ``fsync`` the container before the atomic rename. Default ``True``;
            setting it false keeps the rename atomic but gives up power-loss durability.

    Returns:
        :class:`EncryptResult` with operation statistics.

    Raises:
        UsageError: If inputs are invalid or destination already exists without overwrite.
        FormatError: If the source file changes size during encryption.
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
    source_size = src_path.stat().st_size

    salt = new_salt()
    nonce_prefix = new_nonce_prefix()
    wrap_nonce = new_wrap_nonce()
    dek = new_dek()
    kek: bytearray | None = None

    try:
        kdf_params = kdf if kdf is not None else KdfParams()
        placeholder = Header.build(
            original_size=source_size,
            chunk_size=chunk_size,
            kdf=kdf_params,
            salt=salt,
            nonce_prefix=nonce_prefix,
            wrap_nonce=wrap_nonce,
            wrapped_dek=b"\x00" * WRAPPED_DEK_LEN,
        )
        wrap_aad = placeholder.wrap_aad_full()

        kek = derive_kek(password, salt, kdf_params)
        report(progress, ProgressEvent(Phase.KDF, 1, 1))

        wrapped_dek = wrap_dek(kek, dek, wrap_nonce, wrap_aad)
        header = Header.build(
            original_size=source_size,
            chunk_size=chunk_size,
            kdf=kdf_params,
            salt=salt,
            nonce_prefix=nonce_prefix,
            wrap_nonce=wrap_nonce,
            wrapped_dek=wrapped_dek,
        )

        with open(src_path, "rb", buffering=0) as src_file:
            with atomic_output(dest_path, overwrite=overwrite, durable=durable) as dest_file:
                dest_file.write(header.serialize())
                encryptor = StreamEncryptor(dek, header)
                done_bytes = 0
                buf = bytearray(chunk_size)
                view = memoryview(buf)

                for index in range(header.chunk_count):
                    if cancel is not None:
                        cancel.raise_if_cancelled()

                    expected_len = header.chunk_plaintext_len(index)
                    # readinto may legally return fewer bytes than requested, so the
                    # fill is a loop; a single call would silently truncate the chunk.
                    got = 0
                    while got < expected_len:
                        count = src_file.readinto(view[got:expected_len])
                        if not count:
                            raise FormatError(
                                f"file changed during encryption: expected {expected_len} bytes "
                                f"for chunk {index}, got {got} bytes",
                                field="source_size",
                            )
                        got += count

                    final = index == header.chunk_count - 1
                    record = encryptor.seal(view[:expected_len], index, final)
                    dest_file.write(record)
                    done_bytes += expected_len
                    report(progress, ProgressEvent(Phase.ENCRYPT, done_bytes, source_size))

                if src_file.read(1) != b"":
                    raise FormatError("file grew during encryption", field="source_size")

        elapsed = time.perf_counter() - t0
        return EncryptResult(
            source=src_path,
            destination=dest_path,
            plaintext_size=source_size,
            container_size=header.total_size,
            chunk_size=chunk_size,
            chunk_count=header.chunk_count,
            elapsed_seconds=elapsed,
        )
    finally:
        if dek is not None:
            zero(dek)
        if kek is not None:
            zero(kek)
