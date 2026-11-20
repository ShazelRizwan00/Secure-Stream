"""Shared helpers for SecureStream test suites.

Importable by later security/e2e tests: ``from tests.conftest import PASSWORD, run_cli``.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from securestream.crypto.encrypt import encrypt_file

PASSWORD: bytes = b"test-password"

_REPO_ROOT = Path(__file__).resolve().parent.parent

_WRITE_CHUNK = 4 * 1024 * 1024  # 4 MiB - never buffer more than this


def free_port() -> int:
    """Bind an ephemeral port on 127.0.0.1, read it, and release it."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def write_random(path: Path, size: int) -> Path:
    """Write ``size`` cryptographically random bytes to ``path`` in <=4 MiB pieces."""
    path.parent.mkdir(parents=True, exist_ok=True)
    remaining = size
    with open(path, "wb") as handle:
        while remaining > 0:
            piece = min(remaining, _WRITE_CHUNK)
            handle.write(os.urandom(piece))
            remaining -= piece
    return path


def make_container(path: Path, size: int, *, chunk_size: int = 4096) -> Path:
    """Create a plaintext of ``size`` bytes and encrypt it to ``path``; return ``path``."""
    source = path.with_name(path.name + ".src")
    write_random(source, size)
    try:
        encrypt_file(source, path, PASSWORD, chunk_size=chunk_size)
    finally:
        source.unlink(missing_ok=True)
    return path


def run_cli(*args: str, stdin_data: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run ``py -m securestream`` with the given arguments from the repository root."""
    return subprocess.run(
        [sys.executable, "-m", "securestream.main", *args],
        input=stdin_data,
        capture_output=True,
        text=True,
        cwd=str(_REPO_ROOT),
        timeout=120,
    )


def connect_with_deadline(port: int, deadline: float = 5.0) -> socket.socket:
    """Loop until a TCP connection to 127.0.0.1:port succeeds or the deadline passes."""
    end = time.monotonic() + deadline
    last_error: OSError | None = None
    while time.monotonic() < end:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(0.2)
            sock.connect(("127.0.0.1", port))
            return sock
        except OSError as err:
            last_error = err
            sock.close()
    raise ConnectionError(f"could not connect to 127.0.0.1:{port} within {deadline}s: {last_error}")


@pytest.fixture
def tmp_work(tmp_path: Path) -> Path:
    """A per-test working directory."""
    return tmp_path


@pytest.fixture
def container(tmp_path: Path) -> Path:
    """An 8192-byte container built with chunk_size=4096 (2 chunks)."""
    return make_container(tmp_path / "data.secure", 8192, chunk_size=4096)
