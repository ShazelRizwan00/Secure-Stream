"""Integration round-trip tests: encrypt -> decrypt over real files."""

from __future__ import annotations

import hashlib

import pytest

from securestream.core.errors import AuthError, UsageError
from securestream.crypto.container import Header
from securestream.crypto.decrypt import decrypt_file
from securestream.crypto.encrypt import encrypt_file

try:
    from tests.conftest import PASSWORD, write_random
except ImportError:  # pragma: no cover - depends on import mode
    from conftest import PASSWORD, write_random

PART_SUFFIX = ".part"


def _sha256(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _roundtrip(tmp_path, size: int, chunk_size: int = 4096):
    plain = tmp_path / f"plain-{size}.bin"
    write_random(plain, size)
    container = tmp_path / f"plain-{size}.bin.secure"
    result = encrypt_file(plain, container, PASSWORD, chunk_size=chunk_size)
    assert container.is_file()
    header = Header.parse(container.read_bytes()[:118])
    assert result.container_size == header.total_size
    assert container.stat().st_size == header.total_size
    recovered = tmp_path / f"plain-{size}.out"
    decrypt_file(container, recovered, PASSWORD)
    assert recovered.stat().st_size == size
    assert _sha256(recovered) == _sha256(plain)


@pytest.mark.parametrize("size", [0, 1, 4095, 4096, 4097, 4098, 16384])
def test_roundtrip_sizes(tmp_path, size: int) -> None:
    _roundtrip(tmp_path, size)


def test_roundtrip_multi_chunk_partial_tail(tmp_path) -> None:
    _roundtrip(tmp_path, 10000, chunk_size=4096)  # 3 chunks: 4096+4096+1808


def test_roundtrip_all_byte_values(tmp_path) -> None:
    plain = tmp_path / "all-bytes.bin"
    plain.write_bytes(bytes(range(256)))
    container = tmp_path / "all-bytes.bin.secure"
    encrypt_file(plain, container, PASSWORD, chunk_size=4096)
    recovered = tmp_path / "all-bytes.out"
    decrypt_file(container, recovered, PASSWORD)
    assert recovered.read_bytes() == bytes(range(256))


def test_roundtrip_non_ascii_filename(tmp_path) -> None:
    plain = tmp_path / "данные файл.bin"
    plain.write_bytes(b"non-ascii payload \xe2\x9c\x93")
    container = tmp_path / "данные файл.bin.secure"
    encrypt_file(plain, container, PASSWORD, chunk_size=4096)
    recovered = tmp_path / "данные файл.out"
    decrypt_file(container, recovered, PASSWORD)
    assert recovered.read_bytes() == plain.read_bytes()


def test_wrong_password_leaves_no_output(tmp_path) -> None:
    plain = tmp_path / "secret.bin"
    write_random(plain, 8192)
    container = tmp_path / "secret.bin.secure"
    encrypt_file(plain, container, PASSWORD, chunk_size=4096)
    dest = tmp_path / "secret.out"
    with pytest.raises(AuthError):
        decrypt_file(container, dest, b"wrong-password")
    assert not dest.exists()
    assert not any(p.name.endswith(PART_SUFFIX) for p in tmp_path.iterdir())


def test_existing_destination_refused_without_overwrite(tmp_path) -> None:
    plain = tmp_path / "doc.bin"
    write_random(plain, 8192)
    container = tmp_path / "doc.bin.secure"
    encrypt_file(plain, container, PASSWORD, chunk_size=4096)
    dest = tmp_path / "doc.out"
    dest.write_bytes(b"precious")
    with pytest.raises(UsageError):
        decrypt_file(container, dest, PASSWORD)
    assert dest.read_bytes() == b"precious"
    with pytest.raises(UsageError):
        encrypt_file(plain, container, PASSWORD, chunk_size=4096)
