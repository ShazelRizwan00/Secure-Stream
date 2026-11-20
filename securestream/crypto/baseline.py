"""Whole-file AES-256-GCM benchmark baseline reference implementation.

Why this module exists and security rationale:
==============================================
This module provides a non-streaming, whole-file AES-256-GCM reference implementation
used solely for benchmarking throughput, peak RSS, and latency comparisons against the
streaming chunked SecureStream container format.

Important operational and architectural distinctions:
1. **Benchmark-only format (SSTB)**:
   Baseline containers use the magic bytes ``b"SSTB"`` (SecureStream Benchmark) and a
   distinct 114-byte header. Containers produced by this module are strictly benchmark
   artefacts and are NEVER accepted by :func:`securestream.crypto.decrypt.decrypt_file`.
   Likewise, :func:`decrypt_file_baseline` rejects standard ``b"SSTR"`` streaming containers.
2. **Whole-file in-memory buffering**:
   Unlike chunked streaming, this baseline loads the entire file payload into process
   memory and executes AES-256-GCM in one shot via :class:`AESGCM`. This requires
   at least 2x the file size in resident memory.
3. **Resource exhaustion guard**:
   To prevent out-of-memory process crashes on the host system, both encrypt and decrypt
   baseline functions enforce a configurable ``max_bytes`` guard (default 2 GiB) that
   raises :class:`UsageError` *before* allocating or loading the payload.
"""

from __future__ import annotations

import secrets
import struct
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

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
    DEFAULT_CHUNK_SIZE,
    TAG_LEN,
    KdfParams,
)
from securestream.crypto.decrypt import DecryptResult
from securestream.crypto.encrypt import EncryptResult
from securestream.crypto.key_manager import (
    derive_kek,
    new_dek,
    new_salt,
    new_wrap_nonce,
    unwrap_dek,
    wrap_dek,
    zero,
)

__all__ = [
    "BASELINE_HEADER_LEN",
    "MAGIC_BASELINE",
    "decrypt_file_baseline",
    "encrypt_file_baseline",
]

# Magic bytes identifying a baseline container file: b"SSTB"
MAGIC_BASELINE: bytes = b"SSTB"

# Baseline header length in bytes (fixed 114-byte layout)
BASELINE_HEADER_LEN: int = 114

# Nonce length for whole-file encryption
FILE_NONCE_LEN: int = 12

# Layout: magic (4s), version (B=1), flags (B=0), original_size (Q),
#         kdf_memory_kib (I), kdf_time (I), kdf_parallelism (I),
#         salt (16s), wrap_nonce (12s), wrapped_dek (48s), file_nonce (12s)
# Total size: 4 + 1 + 1 + 8 + 4 + 4 + 4 + 16 + 12 + 48 + 12 = 114 bytes.
BASELINE_STRUCT: struct.Struct = struct.Struct(">4sBBQIII16s12s48s12s")

# Struct for authenticated data preceding wrapped_dek (bytes 0..54)
BASELINE_WRAP_AAD_STRUCT: struct.Struct = struct.Struct(">4sBBQIII16s12s")


def encrypt_file_baseline(
    source: Path,
    destination: Path,
    password: bytes,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    kdf: KdfParams | None = None,
    progress: ProgressSink = NULL_SINK,
    cancel: CancelToken | None = None,
    overwrite: bool = False,
    max_bytes: int = 2 << 30,
) -> EncryptResult:
    """Encrypt a file in one shot using whole-file AES-256-GCM for benchmarking.

    Parameters:
        source: Plaintext file to encrypt.
        destination: Path to write the output baseline container.
        password: User password bytes.
        chunk_size: Accepted for API compatibility with streaming encrypt_file.
        kdf: Optional Argon2id parameters.
        progress: Progress callback receiving ProgressEvents.
        cancel: Cancellation token.
        overwrite: Whether to overwrite existing destination.
        max_bytes: Maximum allowed file size to prevent host memory exhaustion.

    Returns:
        :class:`EncryptResult` with operation statistics.

    Raises:
        UsageError: If file exceeds max_bytes or parameters are invalid.
        FormatError: If file size changes during reading.
        Cancelled: If cancellation was requested.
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

    source_size = src_path.stat().st_size
    if source_size > max_bytes:
        raise UsageError(
            f"source file size ({source_size} bytes) exceeds baseline limit ({max_bytes} bytes)"
        )

    if cancel is not None:
        cancel.raise_if_cancelled()

    t0 = time.perf_counter()
    kdf_params = kdf if kdf is not None else KdfParams()
    kdf_params.validate()

    salt = new_salt()
    wrap_nonce = new_wrap_nonce()
    file_nonce = secrets.token_bytes(FILE_NONCE_LEN)
    dek = new_dek()
    kek: bytearray | None = None

    try:
        kek = derive_kek(password, salt, kdf_params)
        report(progress, ProgressEvent(Phase.KDF, 1, 1))

        wrap_aad = BASELINE_WRAP_AAD_STRUCT.pack(
            MAGIC_BASELINE,
            1,  # version
            0,  # flags
            source_size,
            kdf_params.memory_kib,
            kdf_params.time_cost,
            kdf_params.parallelism,
            salt,
            wrap_nonce,
        )
        wrapped_dek = wrap_dek(kek, dek, wrap_nonce, wrap_aad)

        header_bytes = BASELINE_STRUCT.pack(
            MAGIC_BASELINE,
            1,
            0,
            source_size,
            kdf_params.memory_kib,
            kdf_params.time_cost,
            kdf_params.parallelism,
            salt,
            wrap_nonce,
            wrapped_dek,
            file_nonce,
        )

        if cancel is not None:
            cancel.raise_if_cancelled()

        with open(src_path, "rb") as src_file:
            plaintext = src_file.read()

        if len(plaintext) != source_size:
            raise FormatError(
                f"file size changed during reading: expected {source_size} bytes, got {len(plaintext)} bytes",
                field="source_size",
            )

        aesgcm = AESGCM(bytes(dek))
        ciphertext = aesgcm.encrypt(file_nonce, plaintext, header_bytes)

        with atomic_output(dest_path, overwrite=overwrite) as dest_file:
            dest_file.write(header_bytes)
            dest_file.write(ciphertext)

        report(progress, ProgressEvent(Phase.ENCRYPT, source_size, source_size))
        elapsed = time.perf_counter() - t0

        return EncryptResult(
            source=src_path,
            destination=dest_path,
            plaintext_size=source_size,
            container_size=len(header_bytes) + len(ciphertext),
            chunk_size=source_size,
            chunk_count=1,
            elapsed_seconds=elapsed,
        )
    finally:
        if dek is not None:
            zero(dek)
        if kek is not None:
            zero(kek)


def decrypt_file_baseline(
    source: Path,
    destination: Path,
    password: bytes,
    *,
    progress: ProgressSink = NULL_SINK,
    cancel: CancelToken | None = None,
    overwrite: bool = False,
    max_bytes: int = 2 << 30,
) -> DecryptResult:
    """Decrypt a baseline SSTB container file in one shot for benchmarking.

    Parameters:
        source: Baseline container file to decrypt.
        destination: Path to write the output plaintext.
        password: User password bytes.
        progress: Progress callback receiving ProgressEvents.
        cancel: Cancellation token.
        overwrite: Whether to overwrite existing destination.
        max_bytes: Maximum allowed payload size to prevent host memory exhaustion.

    Returns:
        :class:`DecryptResult` with operation statistics.

    Raises:
        UsageError: If payload exceeds max_bytes or destination exists without overwrite.
        FormatError: If magic is not SSTB or container is malformed/truncated.
        AuthError: If authentication tag fails or password is wrong.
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

    actual_file_size = src_path.stat().st_size
    if actual_file_size < BASELINE_HEADER_LEN + TAG_LEN:
        raise FormatError(
            f"file too small to be a baseline container: {actual_file_size} bytes",
            field="container_size",
        )

    if cancel is not None:
        cancel.raise_if_cancelled()

    t0 = time.perf_counter()
    kek: bytearray | None = None
    dek: bytearray | None = None

    try:
        with open(src_path, "rb") as src_file:
            header_bytes = src_file.read(BASELINE_HEADER_LEN)
            if len(header_bytes) != BASELINE_HEADER_LEN:
                raise FormatError(
                    f"could not read baseline header: expected {BASELINE_HEADER_LEN} bytes, got {len(header_bytes)}",
                    field="header_len",
                )

            try:
                (
                    magic,
                    version,
                    flags,
                    original_size,
                    mem_kib,
                    time_cost,
                    parallelism,
                    salt,
                    wrap_nonce,
                    wrapped_dek,
                    file_nonce,
                ) = BASELINE_STRUCT.unpack(header_bytes)
            except struct.error as err:
                raise FormatError(f"malformed baseline header: {err}", field="header") from err

            if magic != MAGIC_BASELINE:
                raise FormatError(
                    f"invalid container magic: {magic!r}, expected {MAGIC_BASELINE!r}",
                    field="magic",
                )
            if version != 1:
                raise FormatError(f"unsupported version: {version}", field="version")
            if flags != 0:
                raise FormatError(f"unsupported flags: {flags}", field="flags")

            if original_size > max_bytes:
                raise UsageError(
                    f"declared original size ({original_size} bytes) exceeds baseline limit ({max_bytes} bytes)"
                )

            expected_container_size = BASELINE_HEADER_LEN + original_size + TAG_LEN
            if actual_file_size != expected_container_size:
                raise FormatError(
                    f"baseline container size mismatch: expected {expected_container_size} bytes, "
                    f"got {actual_file_size} bytes",
                    field="container_size",
                )

            kdf = KdfParams(memory_kib=mem_kib, time_cost=time_cost, parallelism=parallelism)
            kdf.validate()

            kek = derive_kek(password, salt, kdf)
            report(progress, ProgressEvent(Phase.KDF, 1, 1))

            wrap_aad = header_bytes[: BASELINE_WRAP_AAD_STRUCT.size]
            dek = unwrap_dek(kek, wrap_nonce, wrapped_dek, wrap_aad)

            ciphertext = src_file.read(original_size + TAG_LEN)
            if len(ciphertext) != original_size + TAG_LEN:
                raise FormatError(
                    f"short read for baseline ciphertext: expected {original_size + TAG_LEN} bytes, "
                    f"got {len(ciphertext)}",
                    field="ciphertext",
                )

            if src_file.read(1) != b"":
                raise FormatError(
                    "extra trailing bytes found in baseline container",
                    field="container_size",
                )

        aesgcm = AESGCM(bytes(dek))
        try:
            plaintext = aesgcm.decrypt(file_nonce, ciphertext, header_bytes)
        except InvalidTag as err:
            raise AuthError("container authentication failed: invalid tag") from err

        with atomic_output(dest_path, overwrite=overwrite) as dest_file:
            dest_file.write(plaintext)

        report(progress, ProgressEvent(Phase.DECRYPT, len(plaintext), len(plaintext)))
        elapsed = time.perf_counter() - t0

        return DecryptResult(
            source=src_path,
            destination=dest_path,
            plaintext_size=original_size,
            container_size=actual_file_size,
            chunk_size=original_size,
            chunk_count=1,
            elapsed_seconds=elapsed,
        )
    finally:
        if dek is not None:
            zero(dek)
        if kek is not None:
            zero(kek)
