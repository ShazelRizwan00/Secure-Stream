"""Container header layout and validation tests."""

from __future__ import annotations

import struct

import pytest

from securestream.crypto.container import (
    HEADER_LEN,
    HEADER_STRUCT,
    TAG_LEN,
    VERSION,
    Header,
    KdfParams,
    check_container_size,
    chunk_aad,
)

SALT = bytes(range(16))
NONCE_PREFIX = bytes(range(8))
WRAP_NONCE = bytes(range(12))


def build_header(size: int, chunk_size: int = 4096) -> Header:
    return Header.build(
        original_size=size,
        chunk_size=chunk_size,
        kdf=KdfParams(),
        salt=SALT,
        nonce_prefix=NONCE_PREFIX,
        wrap_nonce=WRAP_NONCE,
        wrapped_dek=b"\xab" * 48,
    )


@pytest.mark.parametrize("size", [0, 1, 4095, 4096, 4097, 20480])
def test_serialize_parse_roundtrip(size: int) -> None:
    header = build_header(size)
    raw = header.serialize()
    assert len(raw) == HEADER_LEN
    parsed = Header.parse(raw)
    assert parsed.original_size == header.original_size
    assert parsed.chunk_size == header.chunk_size
    assert parsed.chunk_count == header.chunk_count
    assert parsed.salt == SALT
    assert parsed.nonce_prefix == NONCE_PREFIX
    assert parsed.wrap_nonce == WRAP_NONCE
    assert parsed.wrapped_dek == b"\xab" * 48
    assert parsed == header


def test_header_struct_size() -> None:
    assert HEADER_STRUCT.size == HEADER_LEN == 118


def test_field_offsets() -> None:
    header = build_header(8192)
    raw = header.serialize()
    assert raw[0:4] == b"SSTR"
    assert raw[4] == VERSION
    assert raw[5] == 0  # flags
    assert struct.unpack(">Q", raw[6:14])[0] == 8192  # original_size
    assert struct.unpack(">I", raw[14:18])[0] == 4096  # chunk_size
    assert struct.unpack(">I", raw[18:22])[0] == 2  # chunk_count
    assert struct.unpack(">I", raw[22:26])[0] == 65536  # kdf_memory_kib
    assert struct.unpack(">I", raw[26:30])[0] == 3  # kdf_time
    assert struct.unpack(">I", raw[30:34])[0] == 4  # kdf_parallelism
    assert raw[34:50] == SALT
    assert raw[50:58] == NONCE_PREFIX
    assert raw[58:70] == WRAP_NONCE
    assert raw[70:118] == b"\xab" * 48


@pytest.mark.parametrize("size,chunk_size,count", [(0, 4096, 1), (1, 4096, 1), (4096, 4096, 1),
                                                   (4097, 4096, 2), (20480, 4096, 5)])
def test_count_arithmetic(size: int, chunk_size: int, count: int) -> None:
    header = build_header(size, chunk_size)
    assert header.chunk_count == count
    assert header.chunk_plaintext_len(count - 1) == size - (count - 1) * chunk_size
    assert sum(header.record_len(i) for i in range(count)) == size + TAG_LEN * count
    assert header.total_size == HEADER_LEN + size + TAG_LEN * count


def test_empty_file_single_record() -> None:
    header = build_header(0)
    assert header.chunk_count == 1
    assert header.chunk_plaintext_len(0) == 0
    assert header.record_len(0) == TAG_LEN == 16
    assert header.total_size == 118 + 16 == 134


def test_check_container_size() -> None:
    header = build_header(8192)
    check_container_size(header, header.total_size)  # exact size accepted
    with pytest.raises(Exception) as short:
        check_container_size(header, header.total_size - 1)
    with pytest.raises(Exception) as padded:
        check_container_size(header, header.total_size + 1)
    with pytest.raises(Exception) as negative:
        check_container_size(header, -1)
    for exc in (short, padded, negative):
        assert type(exc.value).__name__ == "FormatError"


def test_chunk_aad_layout() -> None:
    header = build_header(8192)
    raw = header.serialize()
    for index, final in [(0, False), (1, True), (4096, False)]:
        aad = header.chunk_aad(index, final)
        assert len(aad) == 127
        assert aad[:118] == raw
        assert aad[118:126] == index.to_bytes(8, "big")
        assert aad[126] == (1 if final else 0)
    module_aad = chunk_aad(raw, 3, True)
    assert len(module_aad) == 127
    assert module_aad[118:126] == (3).to_bytes(8, "big")
    assert module_aad[126] == 1


def test_wrap_aad_lengths() -> None:
    header = build_header(0)
    assert len(header.wrap_aad()) == 58
    assert len(header.wrap_aad_full()) == 70
    assert header.wrap_aad_full() == header.serialize()[:70]
    assert header.wrap_aad() == header.serialize()[:58]


def _valid_raw() -> bytes:
    return build_header(8192).serialize()


def _patched(offset: int, value: bytes) -> bytes:
    raw = bytearray(_valid_raw())
    raw[offset:offset + len(value)] = value
    return bytes(raw)


@pytest.mark.parametrize(
    ("raw", "field"),
    [
        (b"SSTR", "header_len"),                                # short input
        (_patched(0, b"XXXX"), "magic"),                        # bad magic
        (_patched(4, b"\x02"), "version"),                      # version 2
        (_patched(5, b"\x01"), "flags"),                        # flags set
        (_patched(14, struct.pack(">I", 3000)), "chunk_size"),  # 3000 not power of two
        (_patched(14, struct.pack(">I", 2048)), "chunk_size"),  # below minimum
        (_patched(14, struct.pack(">I", 32 << 20)), "chunk_size"),  # above maximum
        (_patched(22, struct.pack(">I", 8192)), "kdf_memory_kib"),
        (_patched(22, struct.pack(">I", 1048576)), "kdf_memory_kib"),
        (_patched(26, struct.pack(">I", 0)), "kdf_time"),
        (_patched(26, struct.pack(">I", 1000)), "kdf_time"),
        (_patched(30, struct.pack(">I", 1)), "kdf_parallelism"),
        (_patched(30, struct.pack(">I", 64)), "kdf_parallelism"),
        (_patched(18, struct.pack(">I", 7)), "chunk_count"),    # inconsistent chunk_count
    ],
)
def test_parse_rejections(raw: bytes, field: str) -> None:
    with pytest.raises(Exception) as excinfo:
        Header.parse(raw)
    err = excinfo.value
    assert type(err).__name__ == "FormatError"
    assert err.field == field
