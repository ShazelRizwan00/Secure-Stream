"""End-to-end critical-path gate: exactly ten tests, each marked ``critical``.

These cover the minimum working product: header round-trip, password and tamper
rejection, empty/partial/multi-chunk round-trips, loopback TCP transfer, truncation
defence, destination-collision refusal, and the CLI success path.
"""

from __future__ import annotations

import hashlib
import socket
import struct
import threading
import time
from pathlib import Path

import pytest

try:
    from tests.conftest import (
        PASSWORD,
        connect_with_deadline,
        free_port,
        make_container,
        write_random,
    )
except ImportError:  # pragma: no cover - depends on import mode
    from conftest import PASSWORD, connect_with_deadline, free_port, make_container, write_random

from securestream.core.errors import AuthError, FormatError, NetworkError, Rejected, UsageError
from securestream.crypto.container import (
    HEADER_LEN,
    Header,
    KdfParams,
    check_container_size,
)
from securestream.crypto.decrypt import decrypt_file
from securestream.crypto.encrypt import encrypt_file
from securestream.network.protocol import PROTOCOL_VERSION, Timeouts
from securestream.network.receiver import receive_once
from securestream.network.sender import send_file


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _assert_no_part(directory: Path) -> None:
    assert list(directory.rglob("*.part")) == []


# 1. Header serialize/parse round-trip plus one rejected field.
@pytest.mark.critical
def test_header_serialize_parse_roundtrip_and_rejected_field(tmp_path: Path) -> None:
    header = Header.build(
        original_size=10000,
        chunk_size=4096,
        kdf=KdfParams(),
        salt=bytes(range(16)),
        nonce_prefix=bytes(range(8)),
        wrap_nonce=bytes(range(12)),
        wrapped_dek=bytes(range(48)),
    )
    raw = header.serialize()
    assert len(raw) == HEADER_LEN
    parsed = Header.parse(raw)
    assert parsed == header
    assert parsed.chunk_count == 3

    tampered = bytearray(raw)
    tampered[4] = 2  # version 1 -> 2
    with pytest.raises(FormatError) as info:
        Header.parse(bytes(tampered))
    assert info.value.field == "version"


# 2. Wrong password rejected with no output file.
@pytest.mark.critical
def test_wrong_password_rejected_no_output(tmp_path: Path) -> None:
    container = make_container(tmp_path / "c.secure", 4096, chunk_size=4096)
    dest = tmp_path / "out.bin"
    with pytest.raises(AuthError):
        decrypt_file(container, dest, b"definitely-not-the-password")
    assert not dest.exists()
    _assert_no_part(tmp_path)


# 3. Flipped ciphertext byte raises AuthError.
@pytest.mark.critical
def test_flipped_ciphertext_byte_auth_error(tmp_path: Path) -> None:
    container = make_container(tmp_path / "c.secure", 4096, chunk_size=4096)
    data = bytearray(container.read_bytes())
    data[HEADER_LEN] ^= 0xFF  # first ciphertext byte of chunk 0
    container.write_bytes(bytes(data))
    dest = tmp_path / "out.bin"
    with pytest.raises(AuthError) as info:
        decrypt_file(container, dest, PASSWORD)
    assert info.value.chunk_index == 0
    assert not dest.exists()
    _assert_no_part(tmp_path)


# 4. Empty file round-trip to 0 bytes.
@pytest.mark.critical
def test_empty_file_roundtrip(tmp_path: Path) -> None:
    source = tmp_path / "empty.bin"
    write_random(source, 0)
    container = tmp_path / "empty.secure"
    encrypt_file(source, container, PASSWORD, chunk_size=4096)
    dest = tmp_path / "empty.out"
    decrypt_file(container, dest, PASSWORD)
    assert dest.is_file()
    assert dest.stat().st_size == 0


# 5. Multi-chunk file with partial tail round-trip, sha256 equal.
@pytest.mark.critical
def test_multichunk_partial_tail_roundtrip(tmp_path: Path) -> None:
    source = tmp_path / "tail.bin"
    write_random(source, 2 * 4096 + 123)
    container = tmp_path / "tail.secure"
    encrypt_file(source, container, PASSWORD, chunk_size=4096)
    dest = tmp_path / "tail.out"
    decrypt_file(container, dest, PASSWORD)
    assert _sha256(dest) == _sha256(source)


# 6. Size chunk_size+1 round-trip.
@pytest.mark.critical
def test_size_chunk_size_plus_one_roundtrip(tmp_path: Path) -> None:
    source = tmp_path / "plus1.bin"
    write_random(source, 4096 + 1)
    container = tmp_path / "plus1.secure"
    encrypt_file(source, container, PASSWORD, chunk_size=4096)
    dest = tmp_path / "plus1.out"
    decrypt_file(container, dest, PASSWORD)
    assert _sha256(dest) == _sha256(source)
    assert dest.stat().st_size == 4097


# 7. Loopback TCP transfer via send_file/receive_once with a thread.
@pytest.mark.critical
def test_loopback_tcp_transfer(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    dest = tmp_path / "dest"
    src_dir.mkdir()
    dest.mkdir()
    container = make_container(src_dir / "transfer.secure", 20000, chunk_size=4096)
    expected = _sha256(container)

    holder: dict = {}
    done = threading.Event()

    def receiver() -> None:
        try:
            holder["result"] = receive_once(
                bind="127.0.0.1",
                port=port,
                destination_dir=dest,
                approve=lambda offer: True,
                timeouts=Timeouts(),
            )
        except BaseException as err:  # noqa: BLE001
            holder["error"] = err
        finally:
            done.set()

    port = free_port()
    thread = threading.Thread(target=receiver, daemon=True)
    thread.start()

    # Retry only while the receiver has not bound its listening socket yet.
    last_err: Exception | None = None
    sent = False
    for _ in range(100):
        try:
            send_file("127.0.0.1", port, container)
            sent = True
            break
        except (Rejected, ProtocolError):
            sent = True
            break
        except NetworkError as err:  # connection refused before the bind won the race
            last_err = err
            time.sleep(0.05)
    assert sent, f"send_file never reached a live receiver: {last_err}"

    assert done.wait(15)
    thread.join(timeout=5)
    assert "error" not in holder, holder.get("error")
    received = holder["result"].path
    assert _sha256(received) == expected
    _assert_no_part(dest)


# 8. Truncated container rejected.
@pytest.mark.critical
def test_truncated_container_rejected(tmp_path: Path) -> None:
    container = make_container(tmp_path / "c.secure", 8192, chunk_size=4096)
    truncated = tmp_path / "trunc.secure"
    truncated.write_bytes(container.read_bytes()[:-1])

    header = Header.parse(truncated.read_bytes()[:HEADER_LEN])
    with pytest.raises(FormatError):
        check_container_size(header, truncated.stat().st_size)
    with pytest.raises(FormatError):
        decrypt_file(truncated, tmp_path / "out.bin", PASSWORD)
    assert not (tmp_path / "out.bin").exists()
    _assert_no_part(tmp_path)


# 9. Existing destination refused without overwrite.
@pytest.mark.critical
def test_existing_destination_refused_without_overwrite(tmp_path: Path) -> None:
    source = tmp_path / "doc.bin"
    write_random(source, 4096)
    container = tmp_path / "doc.secure"
    encrypt_file(source, container, PASSWORD, chunk_size=4096)

    dest = tmp_path / "doc.out"
    dest.write_bytes(b"SENTINEL")
    with pytest.raises(UsageError):
        decrypt_file(container, dest, PASSWORD)
    assert dest.read_bytes() == b"SENTINEL"
    _assert_no_part(tmp_path)


# 10. CLI encrypt+decrypt success path, exit 0, identical bytes.
@pytest.mark.critical
def test_cli_encrypt_decrypt_success(tmp_path: Path) -> None:
    from tests.conftest import run_cli

    source = tmp_path / "cli.bin"
    write_random(source, 12345)
    container = tmp_path / "cli.secure"
    recovered = tmp_path / "cli.out"

    enc = run_cli(
        "encrypt", str(source), "-o", str(container), "--password-stdin",
        stdin_data=PASSWORD.decode() + "\n",
    )
    assert enc.returncode == 0, enc.stderr
    assert container.is_file()

    dec = run_cli(
        "decrypt", str(container), "-o", str(recovered), "--password-stdin",
        stdin_data=PASSWORD.decode() + "\n",
    )
    assert dec.returncode == 0, dec.stderr
    assert recovered.read_bytes() == source.read_bytes()
