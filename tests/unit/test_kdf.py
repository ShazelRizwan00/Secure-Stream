"""KDF parameter validation, key derivation, and DEK wrap/unwrap tests."""

from __future__ import annotations

import pytest

from securestream.core.errors import AuthError, FormatError
from securestream.crypto.container import KdfParams
from securestream.crypto.key_manager import derive_kek, unwrap_dek, wrap_dek, zero

SALT = bytes(range(16))
AAD = b"aad"

# Approved parameters; each derivation costs ~0.3 s at 64 MiB, so keep the count low.


def test_kdf_defaults_approved() -> None:
    params = KdfParams()
    assert (params.memory_kib, params.time_cost, params.parallelism) == (65536, 3, 4)


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"memory_kib": 8192}, "kdf_memory_kib"),
        ({"memory_kib": 1048576}, "kdf_memory_kib"),
        ({"time_cost": 0}, "kdf_time"),
        ({"time_cost": 1000}, "kdf_time"),
        ({"parallelism": 1}, "kdf_parallelism"),
        ({"parallelism": 64}, "kdf_parallelism"),
    ],
)
def test_kdf_deviations_rejected(kwargs: dict, field: str) -> None:
    with pytest.raises(FormatError) as excinfo:
        KdfParams(**kwargs).validate()
    assert excinfo.value.field == field


def test_derive_kek_properties() -> None:
    kek1 = derive_kek(b"pw-a", SALT, KdfParams())
    kek2 = derive_kek(b"pw-a", SALT, KdfParams())
    assert len(kek1) == 32
    assert bytes(kek1) == bytes(kek2)  # deterministic
    other_salt = derive_kek(b"pw-a", bytes(range(16, 32)), KdfParams())
    other_pw = derive_kek(b"pw-b", SALT, KdfParams())
    assert bytes(other_salt) != bytes(kek1)
    assert bytes(other_pw) != bytes(kek1)


def test_wrap_unwrap_roundtrip() -> None:
    from securestream.crypto.key_manager import new_dek, new_wrap_nonce

    kek = derive_kek(b"pw", SALT, KdfParams())
    dek = new_dek()
    nonce = new_wrap_nonce()
    wrapped = wrap_dek(kek, dek, nonce, AAD)
    assert len(wrapped) == 48
    recovered = unwrap_dek(kek, nonce, wrapped, AAD)
    assert bytes(recovered) == bytes(dek)


def _wrapped() -> tuple[bytearray, bytes, bytes]:
    from securestream.crypto.key_manager import new_dek, new_wrap_nonce

    kek = derive_kek(b"pw", SALT, KdfParams())
    dek = new_dek()
    nonce = new_wrap_nonce()
    return kek, nonce, wrap_dek(kek, dek, nonce, AAD)


def test_unwrap_wrong_kek() -> None:
    kek, nonce, wrapped = _wrapped()
    wrong_kek = derive_kek(b"other", SALT, KdfParams())
    with pytest.raises(AuthError):
        unwrap_dek(wrong_kek, nonce, wrapped, AAD)


def test_unwrap_wrong_nonce() -> None:
    kek, nonce, wrapped = _wrapped()
    bad_nonce = bytes(b ^ 0xFF for b in nonce)
    with pytest.raises(AuthError):
        unwrap_dek(kek, bad_nonce, wrapped, AAD)


def test_unwrap_wrong_aad() -> None:
    kek, nonce, wrapped = _wrapped()
    with pytest.raises(AuthError):
        unwrap_dek(kek, nonce, wrapped, AAD + b"x")


def test_unwrap_flipped_wrapped_byte() -> None:
    kek, nonce, wrapped = _wrapped()
    tampered = bytearray(wrapped)
    tampered[0] ^= 0x01
    with pytest.raises(AuthError):
        unwrap_dek(kek, nonce, bytes(tampered), AAD)


def test_zero_clears_in_place() -> None:
    buf = bytearray(b"secret-key-material-1234")
    zero(buf)
    assert buf == bytearray(len(buf))
