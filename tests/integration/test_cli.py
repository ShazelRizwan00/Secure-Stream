"""CLI integration tests run through a real subprocess."""

from __future__ import annotations

import hashlib

try:
    from tests.conftest import PASSWORD, run_cli
except ImportError:  # pragma: no cover - depends on import mode
    from conftest import PASSWORD, run_cli


def _sha256(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def test_version_exit_zero() -> None:
    result = run_cli("--version")
    assert result.returncode == 0


def test_encrypt_help_exit_zero() -> None:
    result = run_cli("encrypt", "--help")
    assert result.returncode == 0


def test_no_arguments_exit_four() -> None:
    result = run_cli()
    assert result.returncode == 4


def test_encrypt_decrypt_roundtrip(tmp_path) -> None:
    plain = tmp_path / "payload.bin"
    plain.write_bytes(b"0123456789abcdef" * 512)  # 8192 bytes
    container = tmp_path / "payload.secure"
    recovered = tmp_path / "payload.out"

    enc = run_cli(
        "encrypt", str(plain), "-o", str(container), "--password-stdin",
        stdin_data=PASSWORD.decode() + "\n",
    )
    assert enc.returncode == 0, enc.stderr
    assert container.is_file()

    dec = run_cli(
        "decrypt", str(container), "-o", str(recovered), "--password-stdin",
        stdin_data=PASSWORD.decode() + "\n",
    )
    assert dec.returncode == 0, dec.stderr
    assert _sha256(recovered) == _sha256(plain)


def test_wrong_password_exit_two(tmp_path) -> None:
    plain = tmp_path / "secret.bin"
    plain.write_bytes(b"x" * 8192)
    container = tmp_path / "secret.secure"
    assert run_cli(
        "encrypt", str(plain), "-o", str(container), "--password-stdin",
        stdin_data=PASSWORD.decode() + "\n",
    ).returncode == 0
    dest = tmp_path / "secret.out"
    result = run_cli(
        "decrypt", str(container), "-o", str(dest), "--password-stdin",
        stdin_data="not-the-password\n",
    )
    assert result.returncode == 2
    assert not dest.exists()


def test_missing_input_exit_four(tmp_path) -> None:
    result = run_cli("encrypt", str(tmp_path / "ghost.bin"), "--password-stdin",
                     stdin_data=PASSWORD.decode() + "\n")
    assert result.returncode == 4


def test_chunk_size_not_power_of_two_rejected(tmp_path) -> None:
    plain = tmp_path / "c.bin"
    plain.write_bytes(b"y" * 8192)
    result = run_cli("encrypt", str(plain), "-o", str(tmp_path / "c.secure"),
                     "--chunk-size", "5000", "--password-stdin",
                     stdin_data=PASSWORD.decode() + "\n")
    assert result.returncode == 4


def test_chunk_size_1m_accepted(tmp_path) -> None:
    plain = tmp_path / "m.bin"
    plain.write_bytes(b"z" * 8192)
    result = run_cli("encrypt", str(plain), "-o", str(tmp_path / "m.secure"),
                     "--chunk-size", "1M", "--password-stdin",
                     stdin_data=PASSWORD.decode() + "\n")
    assert result.returncode == 0, result.stderr


def test_existing_destination_without_overwrite_exit_four(tmp_path) -> None:
    plain = tmp_path / "d.bin"
    plain.write_bytes(b"w" * 8192)
    container = tmp_path / "d.secure"
    first = run_cli("encrypt", str(plain), "-o", str(container), "--password-stdin",
                    stdin_data=PASSWORD.decode() + "\n")
    assert first.returncode == 0
    second = run_cli("encrypt", str(plain), "-o", str(container), "--password-stdin",
                     stdin_data=PASSWORD.decode() + "\n")
    assert second.returncode == 4


def test_encrypt_overwrite_replaces_existing_container(tmp_path) -> None:
    plain = tmp_path / "o.bin"
    plain.write_bytes(b"o" * 8192)
    container = tmp_path / "o.secure"
    container.write_bytes(b"stale container bytes")

    enc = run_cli("encrypt", str(plain), "-o", str(container), "--overwrite", "--password-stdin",
                  stdin_data=PASSWORD.decode() + "\n")
    assert enc.returncode == 0, enc.stderr

    recovered = tmp_path / "o.out"
    dec = run_cli("decrypt", str(container), "-o", str(recovered), "--password-stdin",
                  stdin_data=PASSWORD.decode() + "\n")
    assert dec.returncode == 0, dec.stderr
    assert _sha256(recovered) == _sha256(plain)


def test_decrypt_overwrite_replaces_existing_plaintext(tmp_path) -> None:
    plain = tmp_path / "p.bin"
    plain.write_bytes(b"p" * 8192)
    container = tmp_path / "p.secure"
    assert run_cli("encrypt", str(plain), "-o", str(container), "--password-stdin",
                   stdin_data=PASSWORD.decode() + "\n").returncode == 0

    dest = tmp_path / "p.out"
    dest.write_bytes(b"old contents that must be replaced")
    dec = run_cli("decrypt", str(container), "-o", str(dest), "--overwrite", "--password-stdin",
                  stdin_data=PASSWORD.decode() + "\n")
    assert dec.returncode == 0, dec.stderr
    assert _sha256(dest) == _sha256(plain)


def test_no_fsync_roundtrip_is_byte_exact(tmp_path) -> None:
    plain = tmp_path / "f.bin"
    plain.write_bytes(bytes(range(256)) * 32)  # 8192 bytes
    container = tmp_path / "f.secure"
    recovered = tmp_path / "f.out"

    enc = run_cli("encrypt", str(plain), "-o", str(container), "--no-fsync", "--password-stdin",
                  stdin_data=PASSWORD.decode() + "\n")
    assert enc.returncode == 0, enc.stderr

    dec = run_cli("decrypt", str(container), "-o", str(recovered), "--no-fsync", "--password-stdin",
                  stdin_data=PASSWORD.decode() + "\n")
    assert dec.returncode == 0, dec.stderr
    assert _sha256(recovered) == _sha256(plain)


def test_non_tty_without_password_stdin_exit_four(tmp_path) -> None:
    plain = tmp_path / "t.bin"
    plain.write_bytes(b"t" * 512)
    container = tmp_path / "t.secure"

    # subprocess stdin is a pipe, never a TTY, and no --password-stdin was declared.
    result = run_cli("encrypt", str(plain), "-o", str(container))

    assert result.returncode == 4
    assert "--password-stdin" in (result.stdout + result.stderr)
    assert not container.exists()
