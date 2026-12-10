"""Filesystem helpers: atomic output, safe names, and peak-memory measurement.

Two rules drive this module.

1. **A destination file only ever appears complete.** Callers write into a temporary
   ``.part`` file in the destination directory, flush it to disk, and then rename it
   into place. If anything fails - a bad tag, a short read, a disk error, Ctrl+C - the
   temporary file is removed and the destination is untouched. Unverified plaintext is
   therefore never reachable under the name the user asked for.
2. **Peer-supplied names are never trusted.** A name arriving from the network is
   validated before it is used, and names derived from local paths are sanitised so a
   hostile container cannot steer a write outside the chosen directory.
"""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import BinaryIO

from securestream.core.errors import FormatError, UsageError

__all__ = [
    "PART_SUFFIX",
    "atomic_output",
    "free_space",
    "peak_rss",
    "sanitize_name",
    "unique_path",
    "validate_offered_name",
]

PART_SUFFIX = ".part"

#: Buffered write size; large enough to keep syscall overhead low on multi-GB files.
WRITE_BUFFER = 1024 * 1024

#: Windows device names that cannot be used as file names.
_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)

#: Characters Windows refuses in file names (and that make names ambiguous elsewhere).
_UNSAFE_CHARS = frozenset('<>:"/\\|?*')

_MAX_NAME_CHARS = 255


def _is_reserved(stem: str) -> bool:
    """Whether ``stem`` (the part before the first dot) names a Windows device."""
    return stem.split(".")[0].strip().upper() in _RESERVED_NAMES


def validate_offered_name(name: str, *, required_suffix: str = ".secure") -> str:
    """Validate a file name supplied by a peer and return it unchanged.

    Raises :class:`FormatError` unless the name is a plain basename with the expected
    suffix. This runs *before* the user is asked to accept a transfer, so a hostile
    sender cannot present ``../../etc/passwd`` as an offer.
    """
    if not isinstance(name, str) or not name.strip():
        raise FormatError("offered file name is empty", field="name")
    if len(name) > _MAX_NAME_CHARS:
        raise FormatError("offered file name is too long", field="name")
    if "/" in name or "\\" in name:
        raise FormatError("offered file name contains a path separator", field="name")
    if ".." in name:
        raise FormatError("offered file name contains a parent-directory reference", field="name")
    if any(ord(char) < 32 for char in name):
        raise FormatError("offered file name contains a control character", field="name")
    if any(char in _UNSAFE_CHARS for char in name):
        raise FormatError("offered file name contains a reserved character", field="name")
    if name != name.strip() or name.endswith("."):
        raise FormatError("offered file name has a trailing space or dot", field="name")
    if _is_reserved(name):
        raise FormatError("offered file name is a reserved device name", field="name")
    if not name.lower().endswith(required_suffix.lower()):
        raise FormatError(f"offered file name must end with {required_suffix}", field="name")
    return name


def sanitize_name(name: str, *, default: str = "recovered", max_chars: int = _MAX_NAME_CHARS) -> str:
    """Turn an arbitrary local path or peer string into a safe basename.

    Best-effort counterpart to :func:`validate_offered_name`: instead of rejecting, it
    strips directories, replaces unusable characters, removes trailing dots and
    spaces, shortens to ``max_chars`` keeping the extension, and falls back to
    ``default`` when nothing usable remains. The result is always a single path
    component that does not address a parent directory or a device.
    """
    candidate = str(name).replace("\\", "/").split("/")[-1]
    cleaned = "".join(
        "_" if (char in _UNSAFE_CHARS or ord(char) < 32 or not char.isprintable()) else char
        for char in candidate
    ).strip().rstrip(" .")
    if cleaned in {"", ".", ".."} or cleaned.startswith(".."):
        cleaned = ""
    if cleaned and _is_reserved(cleaned):
        cleaned = f"_{cleaned}"
    if len(cleaned) > max_chars:
        stem, dot, suffix = cleaned.rpartition(".")
        if dot and len(suffix) < 32:
            keep = max_chars - len(suffix) - 1
            cleaned = f"{stem[:keep]}.{suffix}"
        else:
            cleaned = cleaned[:max_chars]
    return cleaned or default


def unique_path(path: Path) -> Path:
    """Return ``path``, or the first free ``name (n).ext`` variant, never overwriting.

    Used so a transfer or decryption can never destroy an existing file: the receiver
    lands on ``report.secure``, then ``report (1).secure``, and so on.
    """
    if not path.exists():
        return path
    suffix = "".join(path.suffixes[-1:])
    stem = path.name[: len(path.name) - len(suffix)] if suffix else path.name
    for counter in range(1, 10_000):
        candidate = path.with_name(f"{stem} ({counter}){suffix}")
        if not candidate.exists():
            return candidate
    raise UsageError(f"could not find a free file name next to {path.name}")


def free_space(path: Path) -> int:
    """Free bytes on the volume holding ``path`` (walking up to an existing parent)."""
    probe = path
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    with suppress(OSError):
        return shutil.disk_usage(probe).free
    return 0


def _fsync_directory(directory: Path) -> None:
    """Best-effort directory fsync so a rename survives power loss on POSIX."""
    if sys.platform == "win32":
        return
    with suppress(OSError):
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _create_part_file(parent: Path, stem: str) -> tuple[int, Path]:
    """Create a fresh ``.<stem>.<token>.part`` file with restrictive permissions."""
    for _attempt in range(32):
        part = parent / f".{stem}.{os.urandom(6).hex()}{PART_SUFFIX}"
        try:
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            return fd, part
        except FileExistsError:
            continue
    raise UsageError(f"could not create a temporary file next to {stem}")


@contextmanager
def atomic_output(destination: Path, *, overwrite: bool = False, durable: bool = True) -> Iterator[BinaryIO]:
    """Write ``destination`` atomically, yielding a buffered binary handle.

    On normal exit the data is flushed, ``fsync``-ed, closed and renamed into place, so
    the destination name only ever refers to complete content. On any exception the
    temporary file is deleted and the destination is left exactly as it was. Existing
    files are refused unless ``overwrite`` is true.

    ``durable=False`` skips only the ``fsync``. The rename is still atomic and the
    temporary file is still removed on failure, so the destination name can never
    expose a partially written file - but after a power loss that name may point at
    stale or zeroed blocks, because the data was never forced to the platter. Default
    stays ``True``; the opt-out exists for callers that would rather have the speed
    (``os.fsync`` of a multi-hundred-megabyte file is hundreds of milliseconds).
    """
    dest = Path(destination)
    if dest.is_dir():
        raise UsageError(f"{dest} is a directory")
    if not overwrite and dest.exists():
        raise UsageError(f"{dest} already exists; refusing to overwrite")
    parent = dest.parent if str(dest.parent) else Path(".")
    if not parent.is_dir():
        raise UsageError(f"destination directory does not exist: {parent}")

    fd, part = _create_part_file(parent, dest.name)
    handle = os.fdopen(fd, "wb", buffering=WRITE_BUFFER)
    committed = False
    try:
        yield handle
        handle.flush()
        if durable:
            os.fsync(handle.fileno())
        handle.close()
        os.replace(part, dest)
        committed = True
        _fsync_directory(parent)
    finally:
        with suppress(Exception):
            if not handle.closed:
                handle.close()
        if not committed:
            with suppress(OSError):
                os.unlink(part)


def peak_rss() -> int:
    """Peak resident set size of this process in bytes.

    Uses ``resource.getrusage`` on POSIX and ``psutil``'s ``peak_wset`` on Windows,
    falling back to the Win32 ``GetProcessMemoryInfo`` counter so the benchmark still
    measures native AES buffers when ``psutil`` is absent. Never raises; returns ``0``
    when no counter is available.
    """
    try:
        if sys.platform == "win32":
            return _peak_rss_windows()
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # Linux reports kilobytes, macOS reports bytes.
        return int(usage if sys.platform == "darwin" else usage * 1024)
    except Exception:  # noqa: BLE001 - measurement must never break a benchmark
        return 0


def _peak_rss_windows() -> int:
    try:
        import psutil

        info = psutil.Process().memory_info()
        peak = getattr(info, "peak_wset", None)
        if peak:
            return int(peak)
    except Exception:  # noqa: BLE001 - fall through to the ctypes counter
        pass
    return _peak_rss_windows_ctypes()


def _peak_rss_windows_ctypes() -> int:
    import ctypes
    from ctypes import wintypes

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    counters = PROCESS_MEMORY_COUNTERS()
    counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_info = kernel32.K32GetProcessMemoryInfo
    get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
    get_info.restype = wintypes.BOOL
    if not get_info(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        return 0
    return int(counters.PeakWorkingSetSize)
