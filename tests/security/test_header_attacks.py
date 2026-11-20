"""Single-byte/field header patch attacks against a serialized container header.

Structural fields (magic, version, flags, sizes, chunk_count, KDF parameters) must be
rejected with :class:`FormatError` carrying the offending ``.field`` BEFORE any key
derivation happens - proven by monkeypatching ``securestream.crypto.decrypt.derive_kek``
with a sentinel that raises a custom exception. Fields that are only authenticated by
the DEK-wrap AAD (salt, nonce_prefix, wrap_nonce, wrapped_dek) must survive parsing and
instead fail with :class:`AuthError` at unwrap time.
"""

from __future__ import annotations

from pathlib import Path

import pytest

try:
    from tests.conftest import PASSWORD, make_container
except ImportError:  # pragma: no cover - depends on import mode
    from conftest import PASSWORD, make_container

from securestream.core.errors import AuthError, FormatError
from securestream.crypto.container import HEADER_LEN
from securestream.crypto.decrypt import decrypt_file

# Header field offsets in the 118-byte big-endian layout.
OFF_MAGIC = 0
OFF_VERSION = 4
OFF_FLAGS = 5
OFF_ORIGINAL_SIZE = 6
OFF_CHUNK_SIZE = 14
OFF_CHUNK_COUNT = 18
OFF_KDF_MEMORY = 22
OFF_SALT = 34
OFF_NONCE_PREFIX = 50
OFF_WRAP_NONCE = 58
OFF_WRAPPED_DEK = 70

# 12289 bytes -> ceil(12289/4096) == 4 chunks; original_size+1 keeps chunk_count == 4
# so the tamper is caught by the size preflight (total_size), not a count mismatch.
BASE_SIZE = 12289


class _SentinelError(Exception):
    """Raised by the derive_kek stand-in; must never surface for structural tampering."""


def _boom_derive_kek(*_args: object, **_kwargs: object) -> bytearray:
    raise _SentinelError("derive_kek must not run for a structurally tampered header")


@pytest.fixture
def pristine(tmp_path: Path) -> Path:
    work = tmp_path / "base"
    work.mkdir()
    return make_container(work / "base.secure", BASE_SIZE, chunk_size=4096)


def _patched_copy(tmp_path: Path, name: str, pristine: Path, offset: int, payload: bytes) -> tuple[Path, Path]:
    work = tmp_path / name
    work.mkdir()
    data = bytearray(pristine.read_bytes())
    data[offset : offset + len(payload)] = payload
    out = work / "c.secure"
    out.write_bytes(bytes(data))
    return work, out


def _assert_clean(work: Path, dest: Path) -> None:
    assert not dest.exists(), "destination must never be created for a patched header"
    leftovers = list(work.rglob("*.part"))
    assert leftovers == [], f"temporary .part files left behind: {leftovers}"


STRUCTURAL_CASES = [
    ("magic_S_to_X", OFF_MAGIC, b"XSTR", "magic"),
    ("version_1_to_2", OFF_VERSION, b"\x02", "version"),
    ("flags_0_to_1", OFF_FLAGS, b"\x01", "flags"),
    ("original_size_plus_1", OFF_ORIGINAL_SIZE, (BASE_SIZE + 1).to_bytes(8, "big"), "total_size"),
    ("chunk_size_4096_to_2048", OFF_CHUNK_SIZE, (2048).to_bytes(4, "big"), "chunk_size"),
    ("chunk_count_plus_1", OFF_CHUNK_COUNT, (5).to_bytes(4, "big"), "chunk_count"),
    ("chunk_count_0xFFFFFFFF", OFF_CHUNK_COUNT, b"\xff\xff\xff\xff", "chunk_count"),
    ("kdf_memory_65536_to_1048576", OFF_KDF_MEMORY, (1048576).to_bytes(4, "big"), "kdf_memory_kib"),
]


@pytest.mark.parametrize(
    ("name", "offset", "payload", "field"),
    STRUCTURAL_CASES,
    ids=[case[0] for case in STRUCTURAL_CASES],
)
def test_structural_patch_rejected_before_kdf(
    tmp_path: Path,
    pristine: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    offset: int,
    payload: bytes,
    field: str,
) -> None:
    monkeypatch.setattr("securestream.crypto.decrypt.derive_kek", _boom_derive_kek)
    work, container = _patched_copy(tmp_path, name, pristine, offset, payload)

    dest = work / "out.bin"
    with pytest.raises(FormatError) as info:
        decrypt_file(container, dest, PASSWORD)

    assert info.value.field == field, f"expected field={field!r}, got {info.value.field!r}"
    _assert_clean(work, dest)


def test_control_untouched_container_reaches_kdf(
    tmp_path: Path, pristine: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Proves the sentinel patch is wired correctly: an intact container reaches derive_kek."""
    monkeypatch.setattr("securestream.crypto.decrypt.derive_kek", _boom_derive_kek)
    work = pristine.parent
    dest = work / "out.bin"
    with pytest.raises(_SentinelError):
        decrypt_file(pristine, dest, PASSWORD)
    _assert_clean(work, dest)


@pytest.mark.parametrize(
    ("name", "offset"),
    [
        ("salt_byte", OFF_SALT),
        ("nonce_prefix_byte", OFF_NONCE_PREFIX),
        ("wrap_nonce_byte", OFF_WRAP_NONCE),
        ("wrapped_dek_byte", OFF_WRAPPED_DEK),
    ],
)
def test_aad_authenticated_byte_flip_reaches_auth_error(
    tmp_path: Path, pristine: Path, name: str, offset: int
) -> None:
    original = pristine.read_bytes()
    work, container = _patched_copy(
        tmp_path, name, pristine, offset, bytes([original[offset] ^ 0xFF])
    )

    dest = work / "out.bin"
    with pytest.raises(AuthError):
        decrypt_file(container, dest, PASSWORD)
    _assert_clean(work, dest)


def test_header_length_invariant() -> None:
    assert HEADER_LEN == 118
