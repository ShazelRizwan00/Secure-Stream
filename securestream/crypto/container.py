"""Container format, header serialization, and size preflight verification.

Why this module exists and security rationale:
==============================================
SecureStream encapsulates encrypted file data within a framed container. A valid
container consists of a fixed-size 118-byte header followed by a sequence of
authenticated ciphertext records (one record per chunk).

This module defines the pure structure, layout, and invariants of that container
format. It performs NO cryptographic primitives, NO Argon2 computation, NO file
I/O, and NO console output.

Security principles governing this design:
1. **Authenticated Metadata Binding (AAD)**:
   The container header contains critical operational parameters: the original
   plaintext size, the chunk size, the total chunk count, and the Argon2id KDF
   parameters. Because these fields dictate subsequent memory allocation and loop
   bounds, they must NOT be trusted until cryptographically verified.
   The header is bound to the cryptographic state in two places:
   - As Associated Authenticated Data (AAD) during the wrapping of the Data
     Encryption Key (DEK). Tampering with any header field invalidates the DEK
     unwrap tag before any chunk is decrypted.
   - As the prefix of every chunk's 127-byte AAD (header || chunk_index || final_flag).
     This guarantees that chunks cannot be reordered, omitted, duplicated,
     truncated, or swapped across different containers.

2. **DoS and Resource Exhaustion Defense**:
   Untrusted or hostile container files must never force excessive resource
   consumption prior to authentication. :meth:`Header.parse` strictly enforces
   hard limits on every field (chunk sizes between 4 KiB and 16 MiB, approved
   Argon2id parameters of exactly 65536 KiB memory, time_cost 3, parallelism 4)
   BEFORE any caller can invoke key derivation or allocate large buffers.
   Any malformed, out-of-bounds, or inconsistent field immediately raises
   :class:`FormatError` with the specific field name identified.

3. **Size Preflight Verification**:
   The exact container file size on disk is deterministic:
   ``HEADER_LEN + original_size + TAG_LEN * chunk_count``.
   :func:`check_container_size` verifies this expected size against the actual file
   size before decryption begins, preventing attackers from forcing multi-gigabyte
   decryption passes on truncated or trailing-padded files.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from securestream.core.errors import FormatError

__all__ = [
    "APPROVED_KDF_MEMORY_KIB",
    "APPROVED_KDF_PARALLELISM",
    "APPROVED_KDF_TIME_COST",
    "CHUNK_AAD_LEN",
    "DEFAULT_CHUNK_SIZE",
    "DEK_LEN",
    "HEADER_LEN",
    "HEADER_STRUCT",
    "MAGIC",
    "MAX_CHUNK_COUNT",
    "MAX_CHUNK_SIZE",
    "MAX_KDF_MEMORY_KIB",
    "MAX_KDF_PARALLELISM",
    "MAX_KDF_TIME",
    "MIN_CHUNK_SIZE",
    "MIN_KDF_MEMORY_KIB",
    "MIN_KDF_PARALLELISM",
    "MIN_KDF_TIME",
    "NONCE_PREFIX_LEN",
    "SALT_LEN",
    "TAG_LEN",
    "VERSION",
    "WRAPPED_DEK_LEN",
    "WRAP_AAD_FULL_LEN",
    "WRAP_AAD_LEN",
    "WRAP_NONCE_LEN",
    "Header",
    "KdfParams",
    "check_container_size",
    "chunk_aad",
]

# Magic bytes identifying a SecureStream container file: b"SSTR" (ASCII)
MAGIC: bytes = b"SSTR"

# Container format version: 1
VERSION: int = 1

# Header length in bytes (fixed 118-byte layout)
HEADER_LEN: int = 118

# AES-256-GCM authentication tag length in bytes
TAG_LEN: int = 16

# AES-256 Data Encryption Key (DEK) length in bytes
DEK_LEN: int = 32

# Default chunk size: 1 MiB (1,048,576 bytes)
DEFAULT_CHUNK_SIZE: int = 1 << 20

# Minimum allowed chunk size: 4 KiB (4,096 bytes)
MIN_CHUNK_SIZE: int = 4096

# Maximum allowed chunk size: 16 MiB (16,777,216 bytes)
MAX_CHUNK_SIZE: int = 16 << 20

# Argon2id salt length in bytes
SALT_LEN: int = 16

# Chunk nonce prefix length in bytes
NONCE_PREFIX_LEN: int = 8

# DEK wrap nonce (IV) length in bytes
WRAP_NONCE_LEN: int = 12

# Wrapped DEK length in bytes (32-byte DEK + 16-byte GCM authentication tag)
WRAPPED_DEK_LEN: int = 48

# Maximum allowed chunk count (32-bit unsigned integer maximum: 0xFFFFFFFF)
MAX_CHUNK_COUNT: int = 0xFFFFFFFF

# Approved Argon2id KDF parameters for container format version 1
APPROVED_KDF_MEMORY_KIB: int = 65536
APPROVED_KDF_TIME_COST: int = 3
APPROVED_KDF_PARALLELISM: int = 4

# Argon2id KDF parameter bounds (sanity envelope retained for a future version rather than as the acceptance test)
MIN_KDF_MEMORY_KIB: int = 8192       # 8 MiB minimum
MAX_KDF_MEMORY_KIB: int = 1048576    # 1 GiB maximum
MIN_KDF_TIME: int = 1                # 1 iteration minimum
MAX_KDF_TIME: int = 10               # 10 iterations maximum
MIN_KDF_PARALLELISM: int = 1         # 1 thread minimum
MAX_KDF_PARALLELISM: int = 8         # 8 threads maximum

# Authenticated Associated Data lengths
WRAP_AAD_LEN: int = 58               # Bytes 0..58 (all fields before wrap_nonce)
WRAP_AAD_FULL_LEN: int = 70          # Bytes 0..70 (all fields before wrapped_dek)
CHUNK_AAD_LEN: int = 127             # 118-byte header + 8-byte chunk index + 1-byte final flag

# Header binary layout (118 bytes, big-endian):
#   0:  4s  magic (b"SSTR")
#   4:  B   version (1)
#   5:  B   flags (0)
#   6:  Q   original_size (u64)
#  14:  I   chunk_size (u32)
#  18:  I   chunk_count (u32)
#  22:  I   kdf_memory_kib (u32)
#  26:  I   kdf_time (u32)
#  30:  I   kdf_parallelism (u32)
#  34: 16s  salt (16 bytes)
#  50:  8s  nonce_prefix (8 bytes)
#  58: 12s  wrap_nonce (12 bytes)
#  70: 48s  wrapped_dek (48 bytes)
# Total size: 4 + 1 + 1 + 8 + 4 + 4 + 4 + 4 + 4 + 16 + 8 + 12 + 48 = 118 bytes.
HEADER_STRUCT: struct.Struct = struct.Struct(">4sBBQIIIII16s8s12s48s")


@dataclass(frozen=True, slots=True)
class KdfParams:
    """Argon2id key derivation parameters stored in the container header.

    Container format version 1 approves exactly:
    - ``memory_kib``: 65,536 (64 MiB, APPROVED_KDF_MEMORY_KIB)
    - ``time_cost``: 3 iterations (APPROVED_KDF_TIME_COST)
    - ``parallelism``: 4 lanes (APPROVED_KDF_PARALLELISM)
    """

    memory_kib: int = APPROVED_KDF_MEMORY_KIB
    time_cost: int = APPROVED_KDF_TIME_COST
    parallelism: int = APPROVED_KDF_PARALLELISM

    def validate(self) -> None:
        """Validate parameters against the approved version 1 constants before key derivation.

        Security reason: enforces exact approved Argon2id parameters (65536 KiB,
        time_cost 3, parallelism 4) to prevent hostile containers from requesting
        excessive memory allocations or weak guessing costs before password verification.

        Raises:
            FormatError: if any parameter does not match the approved constant.
        """
        approved_tuple = (
            APPROVED_KDF_MEMORY_KIB,
            APPROVED_KDF_TIME_COST,
            APPROVED_KDF_PARALLELISM,
        )
        if (
            not isinstance(self.memory_kib, int)
            or isinstance(self.memory_kib, bool)
            or self.memory_kib != APPROVED_KDF_MEMORY_KIB
        ):
            raise FormatError(
                f"kdf_memory_kib must equal {APPROVED_KDF_MEMORY_KIB} (approved tuple is {approved_tuple}), "
                f"got {self.memory_kib!r}",
                field="kdf_memory_kib",
            )
        if (
            not isinstance(self.time_cost, int)
            or isinstance(self.time_cost, bool)
            or self.time_cost != APPROVED_KDF_TIME_COST
        ):
            raise FormatError(
                f"kdf_time must equal {APPROVED_KDF_TIME_COST} (approved tuple is {approved_tuple}), "
                f"got {self.time_cost!r}",
                field="kdf_time",
            )
        if (
            not isinstance(self.parallelism, int)
            or isinstance(self.parallelism, bool)
            or self.parallelism != APPROVED_KDF_PARALLELISM
        ):
            raise FormatError(
                f"kdf_parallelism must equal {APPROVED_KDF_PARALLELISM} (approved tuple is {approved_tuple}), "
                f"got {self.parallelism!r}",
                field="kdf_parallelism",
            )


def chunk_aad(header_bytes: bytes, index: int, final: bool) -> bytes:
    """Compute the 127-byte authenticated associated data for chunk ``index``.

    Constructs ``header_bytes + index.to_bytes(8, 'big') + (b'\\x01' if final else b'\\x00')``.

    Security reason: binds every chunk ciphertext to the full container header,
    its exact sequential index, and its finality flag. This prevents chunk
    reordering, omission, duplication, truncation, or cross-container chunk
    substitution under the same key.

    Parameters:
        header_bytes: Precomputed 118-byte serialized header.
        index: Zero-based chunk sequence number.
        final: True if this is the last chunk in the container, False otherwise.

    Returns:
        127 bytes of authenticated associated data.
    """
    if len(header_bytes) != HEADER_LEN:
        raise FormatError(
            f"header_bytes length must be {HEADER_LEN}, got {len(header_bytes)}",
            field="header_bytes",
        )
    if (
        not isinstance(index, int)
        or isinstance(index, bool)
        or index < 0
        or index > 0xFFFFFFFFFFFFFFFF
    ):
        raise FormatError(
            f"chunk index must be an unsigned 64-bit integer, got {index!r}",
            field="index",
        )
    return header_bytes + index.to_bytes(8, "big") + (b"\x01" if final else b"\x00")


@dataclass(frozen=True, slots=True)
class Header:
    """Parsed, validated 118-byte container header.

    Attributes:
        original_size: Length in bytes of the unencrypted payload stream.
        chunk_size: Size in bytes of each full plaintext chunk.
        chunk_count: Total number of chunk records in the container.
        kdf: Argon2id key derivation parameters.
        salt: 16-byte cryptographic salt for password derivation.
        nonce_prefix: 8-byte prefix used to derive per-chunk nonces.
        wrap_nonce: 12-byte initialization vector used to wrap the DEK.
        wrapped_dek: 48-byte ciphertext of the wrapped DEK (32 bytes key + 16 bytes tag).
    """

    original_size: int
    chunk_size: int
    chunk_count: int
    kdf: KdfParams
    salt: bytes
    nonce_prefix: bytes
    wrap_nonce: bytes
    wrapped_dek: bytes

    def __post_init__(self) -> None:
        """Validate header field consistency and types upon instantiation."""
        if (
            not isinstance(self.original_size, int)
            or isinstance(self.original_size, bool)
            or self.original_size < 0
            or self.original_size > 0xFFFFFFFFFFFFFFFF
        ):
            raise FormatError(
                f"original_size must be an unsigned 64-bit integer, got {self.original_size!r}",
                field="original_size",
            )
        if (
            not isinstance(self.chunk_size, int)
            or isinstance(self.chunk_size, bool)
            or not (MIN_CHUNK_SIZE <= self.chunk_size <= MAX_CHUNK_SIZE)
            or (self.chunk_size & (self.chunk_size - 1)) != 0
        ):
            raise FormatError(
                f"chunk_size must be a power of two between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}, "
                f"got {self.chunk_size!r}",
                field="chunk_size",
            )
        if not isinstance(self.kdf, KdfParams):
            raise FormatError("kdf must be a KdfParams instance", field="kdf")
        self.kdf.validate()

        expected_count = (
            max(1, (self.original_size + self.chunk_size - 1) // self.chunk_size)
            if self.original_size > 0
            else 1
        )
        if (
            not isinstance(self.chunk_count, int)
            or isinstance(self.chunk_count, bool)
            or self.chunk_count != expected_count
        ):
            raise FormatError(
                f"chunk_count mismatch: header has {self.chunk_count!r}, expected {expected_count}",
                field="chunk_count",
            )
        if self.chunk_count > MAX_CHUNK_COUNT:
            raise FormatError(
                f"chunk_count exceeds maximum ({MAX_CHUNK_COUNT}): {self.chunk_count}",
                field="chunk_count",
            )

        if not isinstance(self.salt, (bytes, bytearray, memoryview)) or len(self.salt) != SALT_LEN:
            raise FormatError(
                f"salt must be {SALT_LEN} bytes, got {len(self.salt) if hasattr(self.salt, '__len__') else type(self.salt)}",
                field="salt",
            )
        if (
            not isinstance(self.nonce_prefix, (bytes, bytearray, memoryview))
            or len(self.nonce_prefix) != NONCE_PREFIX_LEN
        ):
            raise FormatError(
                f"nonce_prefix must be {NONCE_PREFIX_LEN} bytes, "
                f"got {len(self.nonce_prefix) if hasattr(self.nonce_prefix, '__len__') else type(self.nonce_prefix)}",
                field="nonce_prefix",
            )
        if (
            not isinstance(self.wrap_nonce, (bytes, bytearray, memoryview))
            or len(self.wrap_nonce) != WRAP_NONCE_LEN
        ):
            raise FormatError(
                f"wrap_nonce must be {WRAP_NONCE_LEN} bytes, "
                f"got {len(self.wrap_nonce) if hasattr(self.wrap_nonce, '__len__') else type(self.wrap_nonce)}",
                field="wrap_nonce",
            )
        if (
            not isinstance(self.wrapped_dek, (bytes, bytearray, memoryview))
            or len(self.wrapped_dek) != WRAPPED_DEK_LEN
        ):
            raise FormatError(
                f"wrapped_dek must be {WRAPPED_DEK_LEN} bytes, "
                f"got {len(self.wrapped_dek) if hasattr(self.wrapped_dek, '__len__') else type(self.wrapped_dek)}",
                field="wrapped_dek",
            )

        # Ensure byte fields are stored as immutable bytes
        if not isinstance(self.salt, bytes):
            object.__setattr__(self, "salt", bytes(self.salt))
        if not isinstance(self.nonce_prefix, bytes):
            object.__setattr__(self, "nonce_prefix", bytes(self.nonce_prefix))
        if not isinstance(self.wrap_nonce, bytes):
            object.__setattr__(self, "wrap_nonce", bytes(self.wrap_nonce))
        if not isinstance(self.wrapped_dek, bytes):
            object.__setattr__(self, "wrapped_dek", bytes(self.wrapped_dek))

    @classmethod
    def build(
        cls,
        original_size: int,
        chunk_size: int,
        kdf: KdfParams,
        salt: bytes,
        nonce_prefix: bytes,
        wrap_nonce: bytes,
        wrapped_dek: bytes,
    ) -> Header:
        """Construct a validated Header, computing chunk_count automatically.

        Parameters:
            original_size: Non-negative payload length in bytes.
            chunk_size: Power-of-two chunk size between 4096 and 16 MiB.
            kdf: Validated Argon2id parameters.
            salt: Exactly 16 bytes of cryptographic salt.
            nonce_prefix: Exactly 8 bytes of nonce prefix.
            wrap_nonce: Exactly 12 bytes of DEK wrap IV.
            wrapped_dek: Exactly 48 bytes of wrapped DEK (32-byte key + 16-byte tag).

        Returns:
            A new immutable, validated :class:`Header` instance.
        """
        if (
            not isinstance(chunk_size, int)
            or isinstance(chunk_size, bool)
            or not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE)
            or (chunk_size & (chunk_size - 1)) != 0
        ):
            raise FormatError(
                f"chunk_size must be a power of two between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}, "
                f"got {chunk_size!r}",
                field="chunk_size",
            )
        if (
            not isinstance(original_size, int)
            or isinstance(original_size, bool)
            or original_size < 0
            or original_size > 0xFFFFFFFFFFFFFFFF
        ):
            raise FormatError(
                f"original_size must be an unsigned 64-bit integer, got {original_size!r}",
                field="original_size",
            )

        computed_chunk_count = (
            max(1, (original_size + chunk_size - 1) // chunk_size)
            if original_size > 0
            else 1
        )
        if computed_chunk_count > MAX_CHUNK_COUNT:
            raise FormatError(
                f"chunk_count exceeds maximum ({MAX_CHUNK_COUNT}): {computed_chunk_count}",
                field="chunk_count",
            )

        if not isinstance(kdf, KdfParams):
            raise FormatError("kdf must be a KdfParams instance", field="kdf")
        kdf.validate()

        if not isinstance(salt, (bytes, bytearray, memoryview)) or len(salt) != SALT_LEN:
            raise FormatError(
                f"salt must be {SALT_LEN} bytes, got {len(salt) if hasattr(salt, '__len__') else type(salt)}",
                field="salt",
            )
        if (
            not isinstance(nonce_prefix, (bytes, bytearray, memoryview))
            or len(nonce_prefix) != NONCE_PREFIX_LEN
        ):
            raise FormatError(
                f"nonce_prefix must be {NONCE_PREFIX_LEN} bytes, "
                f"got {len(nonce_prefix) if hasattr(nonce_prefix, '__len__') else type(nonce_prefix)}",
                field="nonce_prefix",
            )
        if (
            not isinstance(wrap_nonce, (bytes, bytearray, memoryview))
            or len(wrap_nonce) != WRAP_NONCE_LEN
        ):
            raise FormatError(
                f"wrap_nonce must be {WRAP_NONCE_LEN} bytes, "
                f"got {len(wrap_nonce) if hasattr(wrap_nonce, '__len__') else type(wrap_nonce)}",
                field="wrap_nonce",
            )
        if (
            not isinstance(wrapped_dek, (bytes, bytearray, memoryview))
            or len(wrapped_dek) != WRAPPED_DEK_LEN
        ):
            raise FormatError(
                f"wrapped_dek must be {WRAPPED_DEK_LEN} bytes, "
                f"got {len(wrapped_dek) if hasattr(wrapped_dek, '__len__') else type(wrapped_dek)}",
                field="wrapped_dek",
            )

        return cls(
            original_size=original_size,
            chunk_size=chunk_size,
            chunk_count=computed_chunk_count,
            kdf=kdf,
            salt=bytes(salt),
            nonce_prefix=bytes(nonce_prefix),
            wrap_nonce=bytes(wrap_nonce),
            wrapped_dek=bytes(wrapped_dek),
        )

    @classmethod
    def parse(cls, raw: bytes) -> Header:
        """Parse and validate a 118-byte container header block.

        Security reason: all sanity bounds (magic, version, chunk size, approved KDF
        parameters, chunk count) are verified *before* returning this object, preventing
        hostile inputs from triggering expensive Argon2 calculations or runaway memory
        allocations.

        Raises:
            FormatError: if the block is malformed, truncated, or exceeds bounds.
        """
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise FormatError("header data must be bytes-like", field="header_len")
        if len(raw) != HEADER_LEN:
            raise FormatError(
                f"invalid header length: expected {HEADER_LEN} bytes, got {len(raw)} bytes",
                field="header_len",
            )

        try:
            (
                magic,
                version,
                flags,
                original_size,
                chunk_size,
                chunk_count,
                memory_kib,
                time_cost,
                parallelism,
                salt,
                nonce_prefix,
                wrap_nonce,
                wrapped_dek,
            ) = HEADER_STRUCT.unpack(raw)
        except struct.error as err:
            raise FormatError(f"malformed container header: {err}", field="header") from err

        if magic != MAGIC:
            raise FormatError(f"invalid container magic: {magic!r}, expected {MAGIC!r}", field="magic")
        if version != VERSION:
            raise FormatError(
                f"unsupported container version: {version}, expected {VERSION}",
                field="version",
            )
        if flags != 0:
            raise FormatError(f"unsupported container flags: {flags:#x}, expected 0", field="flags")

        if (
            not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE)
            or (chunk_size & (chunk_size - 1)) != 0
        ):
            raise FormatError(
                f"chunk_size must be a power of two between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}, "
                f"got {chunk_size}",
                field="chunk_size",
            )

        kdf = KdfParams(memory_kib=memory_kib, time_cost=time_cost, parallelism=parallelism)
        kdf.validate()

        expected_count = (
            max(1, (original_size + chunk_size - 1) // chunk_size)
            if original_size > 0
            else 1
        )
        if chunk_count != expected_count:
            raise FormatError(
                f"chunk_count mismatch: header has {chunk_count}, expected {expected_count}",
                field="chunk_count",
            )
        if chunk_count > MAX_CHUNK_COUNT:
            raise FormatError(
                f"chunk_count exceeds maximum ({MAX_CHUNK_COUNT}): {chunk_count}",
                field="chunk_count",
            )

        if len(salt) != SALT_LEN:
            raise FormatError(f"salt must be {SALT_LEN} bytes, got {len(salt)}", field="salt")
        if len(nonce_prefix) != NONCE_PREFIX_LEN:
            raise FormatError(
                f"nonce_prefix must be {NONCE_PREFIX_LEN} bytes, got {len(nonce_prefix)}",
                field="nonce_prefix",
            )
        if len(wrap_nonce) != WRAP_NONCE_LEN:
            raise FormatError(
                f"wrap_nonce must be {WRAP_NONCE_LEN} bytes, got {len(wrap_nonce)}",
                field="wrap_nonce",
            )
        if len(wrapped_dek) != WRAPPED_DEK_LEN:
            raise FormatError(
                f"wrapped_dek must be {WRAPPED_DEK_LEN} bytes, got {len(wrapped_dek)}",
                field="wrapped_dek",
            )

        return cls(
            original_size=original_size,
            chunk_size=chunk_size,
            chunk_count=chunk_count,
            kdf=kdf,
            salt=salt,
            nonce_prefix=nonce_prefix,
            wrap_nonce=wrap_nonce,
            wrapped_dek=wrapped_dek,
        )

    def serialize(self) -> bytes:
        """Pack this header into its canonical 118-byte wire representation."""
        try:
            return HEADER_STRUCT.pack(
                MAGIC,
                VERSION,
                0,  # flags
                self.original_size,
                self.chunk_size,
                self.chunk_count,
                self.kdf.memory_kib,
                self.kdf.time_cost,
                self.kdf.parallelism,
                self.salt,
                self.nonce_prefix,
                self.wrap_nonce,
                self.wrapped_dek,
            )
        except struct.error as err:
            raise FormatError(f"failed to serialize header: {err}", field="header") from err

    def wrap_aad(self, length: int = WRAP_AAD_LEN) -> bytes:
        """Return authenticated associated data for DEK wrapping and unwrapping.

        Parameters:
            length: Either 58 (``WRAP_AAD_LEN``, default) or 70 (``WRAP_AAD_FULL_LEN``).
                - Offset 0..58 covers magic, version, flags, sizes, KDF parameters,
                  salt, and nonce_prefix (all fields preceding ``wrap_nonce``).
                - Offset 58..70 is ``wrap_nonce`` (12 bytes), which immediately precedes
                  ``wrapped_dek`` (bytes 70..118).
                Passing ``length=70`` includes ``wrap_nonce`` in the authenticated data.

        Security reason: authenticating container parameters (chunk size, stream length,
        KDF parameters) as associated data prevents an attacker from tampering with
        critical operational parameters without invalidating the DEK ciphertext tag.
        """
        if length not in (WRAP_AAD_LEN, WRAP_AAD_FULL_LEN):
            raise FormatError(
                f"invalid wrap_aad length: {length}; must be {WRAP_AAD_LEN} or {WRAP_AAD_FULL_LEN}",
                field="length",
            )
        return self.serialize()[:length]

    def wrap_aad_full(self) -> bytes:
        """Return the full 70-byte AAD prefix (including wrap_nonce) for DEK wrapping."""
        return self.wrap_aad(WRAP_AAD_FULL_LEN)

    def chunk_aad(self, index: int, final: bool) -> bytes:
        """Compute the 127-byte authenticated associated data for chunk ``index``."""
        return chunk_aad(self.serialize(), index, final)

    def chunk_plaintext_len(self, index: int) -> int:
        """Return the plaintext length in bytes of the chunk at ``index``."""
        if (
            not isinstance(index, int)
            or isinstance(index, bool)
            or not (0 <= index < self.chunk_count)
        ):
            raise FormatError(
                f"chunk index {index} out of bounds (0..{self.chunk_count - 1})",
                field="index",
            )
        if index < self.chunk_count - 1:
            return self.chunk_size
        # Final chunk length (0 when original_size == 0)
        return self.original_size - index * self.chunk_size

    def record_len(self, index: int) -> int:
        """Return the ciphertext record size in bytes (plaintext + TAG_LEN) for chunk ``index``."""
        return self.chunk_plaintext_len(index) + TAG_LEN

    @property
    def total_size(self) -> int:
        """Total size in bytes of the whole container on disk (header + all ciphertext records)."""
        return HEADER_LEN + self.original_size + TAG_LEN * self.chunk_count


def check_container_size(header: Header, actual_size: int) -> None:
    """Validate that the container file size on disk matches the header specification.

    Preflight verification runs before reading or decrypting records, preventing
    attackers from forcing multi-gigabyte decryption runs on truncated or padded files.

    Raises:
        FormatError: if ``actual_size`` does not match ``header.total_size``.
    """
    if (
        not isinstance(actual_size, int)
        or isinstance(actual_size, bool)
        or actual_size < 0
    ):
        raise FormatError(
            f"actual container size must be a non-negative integer, got {actual_size!r}",
            field="actual_size",
        )
    if actual_size != header.total_size:
        raise FormatError(
            f"container size mismatch: expected {header.total_size} bytes, got {actual_size} bytes",
            field="total_size",
        )
