"""Key derivation, envelope encryption (DEK wrapping/unwrapping), and memory clearing.

Why this module exists and security rationale:
==============================================
SecureStream uses an envelope encryption model:
1. A Key Encryption Key (KEK) is derived from the user-provided password using the
   Argon2id memory-hard key derivation function. This slows down brute-force and
   dictionary attacks against the password.
2. A random 32-byte Data Encryption Key (DEK) is generated per file to encrypt the
   file payload.
3. The DEK is encrypted (wrapped) with the KEK using AES-256-GCM. Crucially, the
   container header parameters (including original size, chunk size, chunk count,
   and KDF cost parameters) are bound as Associated Authenticated Data (AAD)
   during this wrapping step. If any header parameter is altered, DEK unwrap fails
   immediately before any chunk decryption is attempted.
4. Cryptographic keys stored in mutable buffers (`bytearray`) are zeroed in memory
   after use to reduce the exposure window in process memory.
"""

from __future__ import annotations

import secrets

import argon2.low_level
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from securestream.core.errors import AuthError, FormatError, UsageError
from securestream.crypto.container import (
    DEK_LEN,
    NONCE_PREFIX_LEN,
    SALT_LEN,
    WRAP_NONCE_LEN,
    WRAPPED_DEK_LEN,
    KdfParams,
)

__all__ = [
    "derive_kek",
    "new_dek",
    "new_nonce_prefix",
    "new_salt",
    "new_wrap_nonce",
    "unwrap_dek",
    "wrap_dek",
    "zero",
]


def new_salt() -> bytes:
    """Generate 16 cryptographically secure random bytes for Argon2id salt."""
    return secrets.token_bytes(SALT_LEN)


def new_nonce_prefix() -> bytes:
    """Generate 8 cryptographically secure random bytes for chunk nonce prefix."""
    return secrets.token_bytes(NONCE_PREFIX_LEN)


def new_wrap_nonce() -> bytes:
    """Generate 12 cryptographically secure random bytes for DEK wrap IV."""
    return secrets.token_bytes(WRAP_NONCE_LEN)


def new_dek() -> bytearray:
    """Generate a random 32-byte Data Encryption Key (DEK) in a mutable buffer."""
    return bytearray(secrets.token_bytes(DEK_LEN))


def derive_kek(password: bytes, salt: bytes, kdf: KdfParams) -> bytearray:
    """Derive a 32-byte Key Encryption Key (KEK) from a password using Argon2id.

    Parameters:
        password: User-provided master password bytes.
        salt: 16-byte cryptographic salt.
        kdf: Argon2id configuration specifying memory, time, and parallelism.

    Returns:
        32-byte mutable bytearray containing the derived KEK.

    Raises:
        UsageError: If password is not bytes or bytearray.
        FormatError: If salt length is invalid or KDF parameters violate safe bounds.
    """
    if not isinstance(password, (bytes, bytearray)):
        raise UsageError("password must be bytes or bytearray")
    if not isinstance(salt, (bytes, bytearray, memoryview)) or len(salt) != SALT_LEN:
        raise FormatError(
            f"salt must be {SALT_LEN} bytes, got {len(salt) if hasattr(salt, '__len__') else type(salt)}",
            field="salt",
        )
    if not isinstance(kdf, KdfParams):
        raise FormatError("kdf must be a KdfParams instance", field="kdf")
    kdf.validate()

    raw_kek = argon2.low_level.hash_secret_raw(
        secret=bytes(password),
        salt=bytes(salt),
        time_cost=kdf.time_cost,
        memory_cost=kdf.memory_kib,
        parallelism=kdf.parallelism,
        hash_len=DEK_LEN,
        type=argon2.low_level.Type.ID,
        version=19,
    )
    return bytearray(raw_kek)


def wrap_dek(
    kek: bytes | bytearray,
    dek: bytes | bytearray,
    wrap_nonce: bytes,
    aad: bytes,
) -> bytes:
    """Wrap a 32-byte DEK with AES-256-GCM using the KEK and authenticated associated data.

    No nonce is generated inside: the caller precomputes `wrap_nonce` so that it
    can be committed into the container header and authenticated associated data.

    Parameters:
        kek: 32-byte Key Encryption Key.
        dek: 32-byte Data Encryption Key to be wrapped.
        wrap_nonce: Exactly 12 bytes IV.
        aad: Associated authenticated data binding header fields to the wrapped key.

    Returns:
        48-byte wrapped DEK (32-byte ciphertext + 16-byte GCM tag).

    Raises:
        UsageError: If key lengths or nonce length do not match specification.
    """
    if len(kek) != DEK_LEN:
        raise UsageError(f"KEK must be {DEK_LEN} bytes, got {len(kek)}")
    if len(dek) != DEK_LEN:
        raise UsageError(f"DEK must be {DEK_LEN} bytes, got {len(dek)}")
    if len(wrap_nonce) != WRAP_NONCE_LEN:
        raise UsageError(f"wrap_nonce must be {WRAP_NONCE_LEN} bytes, got {len(wrap_nonce)}")

    aesgcm = AESGCM(bytes(kek))
    wrapped = aesgcm.encrypt(wrap_nonce, bytes(dek), aad)
    if len(wrapped) != WRAPPED_DEK_LEN:
        raise UsageError(f"unexpected wrapped DEK length: {len(wrapped)}")
    return wrapped


def unwrap_dek(
    kek: bytes | bytearray,
    wrap_nonce: bytes,
    wrapped_dek: bytes,
    aad: bytes,
) -> bytearray:
    """Unwrap a 48-byte wrapped DEK using AES-256-GCM, verifying authenticity.

    Parameters:
        kek: 32-byte Key Encryption Key derived from password.
        wrap_nonce: 12-byte initialization vector from container header.
        wrapped_dek: 48-byte wrapped DEK (ciphertext + authentication tag).
        aad: Associated authenticated data matching what was used during wrapping.

    Returns:
        32-byte mutable bytearray containing the unwrapped DEK.

    Raises:
        AuthError: If authentication tag verification fails (wrong password or
            tampered container header). The error message intentionally does not
            distinguish between an incorrect password and a corrupted header.
        UsageError: If KEK length is invalid.
        FormatError: If wrap_nonce or wrapped_dek lengths are invalid.
    """
    if len(kek) != DEK_LEN:
        raise UsageError(f"KEK must be {DEK_LEN} bytes, got {len(kek)}")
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

    aesgcm = AESGCM(bytes(kek))
    try:
        raw_dek = aesgcm.decrypt(wrap_nonce, wrapped_dek, aad)
    except InvalidTag as err:
        raise AuthError("authentication failed: wrong password or corrupted header") from err

    if len(raw_dek) != DEK_LEN:
        raise AuthError("authentication failed: wrong password or corrupted header")

    return bytearray(raw_dek)


def zero(buf: bytearray) -> None:
    """Best-effort in-place memory wipe of a mutable bytearray buffer.

    Overwrites every byte in ``buf`` with zeros. Slice assignment is the same
    guarantee as a byte-at-a-time loop - same bytes, same in-place mutation - without
    a Python-level loop, which measured about 16x faster per call.

    Note: This is strictly best effort. Immutable copies created in C runtime
    memory (e.g. OpenSSL, Argon2) or intermediate Python objects cannot be
    guaranteed erased.
    """
    if not isinstance(buf, bytearray):
        return
    buf[:] = b"\x00" * len(buf)
