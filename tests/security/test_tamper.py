"""Tamper-evidence tests: every mutation of a container must be rejected cleanly.

Each case operates on a fresh 3-chunk container (chunk_size=4096, ~12 KiB plaintext)
inside its own temporary directory and asserts three things:
1. the expected exception type (with the matching ``chunk_index`` where applicable),
2. the destination file was never created,
3. no ``*.part`` temporary file was left anywhere in the tree.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

try:
    from tests.conftest import PASSWORD, make_container
except ImportError:  # pragma: no cover - depends on import mode
    from conftest import PASSWORD, make_container

from securestream.core.errors import AuthError, FormatError
from securestream.crypto.decrypt import decrypt_file

CHUNK_SIZE = 4096
PLAINTEXT_SIZE = 3 * CHUNK_SIZE  # exactly 3 full chunks
HEADER_LEN = 118
TAG_LEN = 16
RECORD_LEN = CHUNK_SIZE + TAG_LEN  # 4112 bytes per record


def _workdir(tmp_path: Path, name: str) -> Path:
    work = tmp_path / name
    work.mkdir()
    return work


def _assert_clean(work: Path, dest: Path) -> None:
    assert not dest.exists(), "destination must never be created for a tampered container"
    leftovers = list(work.rglob("*.part"))
    assert leftovers == [], f"temporary .part files left behind: {leftovers}"


def _flip_ct_byte(index: int) -> Callable[[bytes], bytes]:
    def mutate(data: bytes) -> bytes:
        offset = HEADER_LEN + index * RECORD_LEN
        return data[:offset] + bytes([data[offset] ^ 0xFF]) + data[offset + 1 :]
    return mutate


def _flip_tag_byte(index: int) -> Callable[[bytes], bytes]:
    def mutate(data: bytes) -> bytes:
        offset = HEADER_LEN + index * RECORD_LEN + CHUNK_SIZE + TAG_LEN - 1
        return data[:offset] + bytes([data[offset] ^ 0xFF]) + data[offset + 1 :]
    return mutate


def _truncate_one(data: bytes) -> bytes:
    return data[:-1]


def _drop_last_record(data: bytes) -> bytes:
    return data[: HEADER_LEN + 2 * RECORD_LEN]


def _append_sixteen(data: bytes) -> bytes:
    return data + b"\x00" * 16


def _swap_records_0_1(data: bytes) -> bytes:
    rec0 = data[HEADER_LEN : HEADER_LEN + RECORD_LEN]
    rec1 = data[HEADER_LEN + RECORD_LEN : HEADER_LEN + 2 * RECORD_LEN]
    return data[:HEADER_LEN] + rec1 + rec0 + data[HEADER_LEN + 2 * RECORD_LEN :]


def _duplicate_record_0_over_1(data: bytes) -> bytes:
    rec0 = data[HEADER_LEN : HEADER_LEN + RECORD_LEN]
    return data[:HEADER_LEN] + rec0 + rec0 + data[HEADER_LEN + 2 * RECORD_LEN :]


def _identity(data: bytes) -> bytes:
    return data


TAMPER_CASES = [
    ("flip_ct_chunk0", _flip_ct_byte(0), AuthError, 0),
    ("flip_ct_chunk1", _flip_ct_byte(1), AuthError, 1),
    ("flip_ct_chunk2", _flip_ct_byte(2), AuthError, 2),
    ("flip_tag_chunk0", _flip_tag_byte(0), AuthError, 0),
    ("flip_tag_chunk2", _flip_tag_byte(2), AuthError, 2),
    ("truncate_1_byte", _truncate_one, FormatError, None),
    ("drop_last_record", _drop_last_record, FormatError, None),
    ("append_16_bytes", _append_sixteen, FormatError, None),
    ("swap_records_0_1", _swap_records_0_1, AuthError, 0),
    ("duplicate_record_0_over_1", _duplicate_record_0_over_1, AuthError, 1),
]


@pytest.mark.parametrize(
    ("name", "mutate", "exc_type", "chunk_index"),
    TAMPER_CASES,
    ids=[case[0] for case in TAMPER_CASES],
)
def test_tampered_container_rejected_cleanly(
    tmp_path: Path,
    name: str,
    mutate: Callable[[bytes], bytes],
    exc_type: type[Exception],
    chunk_index: int | None,
) -> None:
    work = _workdir(tmp_path, name)
    container = make_container(work / "c.secure", PLAINTEXT_SIZE, chunk_size=CHUNK_SIZE)
    container.write_bytes(mutate(container.read_bytes()))

    dest = work / "out.bin"
    with pytest.raises(exc_type) as info:
        decrypt_file(container, dest, PASSWORD)

    if chunk_index is not None:
        assert info.value.chunk_index == chunk_index, (
            f"expected chunk_index={chunk_index}, got {info.value.chunk_index}"
        )
    _assert_clean(work, dest)


def test_record_spliced_from_same_password_container_rejected(tmp_path: Path) -> None:
    work = _workdir(tmp_path, "splice")
    container = make_container(work / "a.secure", PLAINTEXT_SIZE, chunk_size=CHUNK_SIZE)
    other = make_container(work / "b.secure", PLAINTEXT_SIZE, chunk_size=CHUNK_SIZE)

    data = bytearray(container.read_bytes())
    start = HEADER_LEN + RECORD_LEN
    end = HEADER_LEN + 2 * RECORD_LEN
    data[start:end] = other.read_bytes()[start:end]  # record 1 from the sibling container
    container.write_bytes(bytes(data))

    dest = work / "out.bin"
    with pytest.raises(AuthError) as info:
        decrypt_file(container, dest, PASSWORD)
    assert info.value.chunk_index == 1
    _assert_clean(work, dest)


def test_wrong_password_rejected_cleanly(tmp_path: Path) -> None:
    work = _workdir(tmp_path, "wrong_password")
    container = make_container(work / "c.secure", PLAINTEXT_SIZE, chunk_size=CHUNK_SIZE)

    dest = work / "out.bin"
    with pytest.raises(AuthError):
        decrypt_file(container, dest, b"not-the-password")
    _assert_clean(work, dest)


#: Written to the destination before a failing ``overwrite=True`` run and checked after.
SENTINEL = b"existing plaintext must survive a failed overwrite\n"


@pytest.mark.parametrize(
    ("name", "mutate"),
    [("tampered_container", _flip_tag_byte(0)), ("wrong_password", _identity)],
    ids=["tampered_container", "wrong_password"],
)
def test_failed_overwrite_preserves_existing_destination(
    tmp_path: Path, name: str, mutate: Callable[[bytes], bytes]
) -> None:
    """A failing run with ``overwrite=True`` must leave the existing destination untouched.

    The atomicity guarantee in ``atomic_output`` is what stops a tag failure from
    exposing unauthenticated plaintext over a file the user already had; until this
    test, no case ever passed ``overwrite=True`` and so nothing pinned it.
    """
    work = _workdir(tmp_path, f"overwrite_{name}")
    container = make_container(work / "c.secure", PLAINTEXT_SIZE, chunk_size=CHUNK_SIZE)
    container.write_bytes(mutate(container.read_bytes()))

    dest = work / "out.bin"
    dest.write_bytes(SENTINEL)
    password = PASSWORD if name == "tampered_container" else b"not-the-password"

    with pytest.raises(AuthError):
        decrypt_file(container, dest, password, overwrite=True)

    assert dest.read_bytes() == SENTINEL, "a failed run must never touch an existing destination"
    assert list(work.rglob("*.part")) == [], "no .part temporary may survive a failure"
