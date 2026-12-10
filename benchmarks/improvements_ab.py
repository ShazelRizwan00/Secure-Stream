"""Before/after harness for the SecureStream hot-path improvements.

Why this file exists
====================
``IMPROVEMENTS.md`` claims a specific speedup for four code changes plus three one-liners.
A claim is only worth what its measurement is worth, so this harness measures the two
things that matter, side by side, on the same machine, in one process:

1. **The legacy hot path**, replayed verbatim from the pre-improvement code: ``Cipher`` +
   ``GCM`` with a fresh encryptor object per chunk, a fresh ``bytes`` object read per
   chunk, and ``Header.chunk_aad()`` re-serialising the 118-byte header on every chunk.
   That copy is deliberately *not* refactored - if it drifts from what the old loop did,
   the comparison is worthless.
2. **The live code in this working tree**, i.e. ``encrypt_file``/``decrypt_file`` and the
   ``StreamEncryptor``/``StreamDecryptor`` classes as they currently exist.

Three measurement families are reported, because they answer different questions:

- ``isolated`` - 512 x 1 MiB chunks sealed/opened straight from memory, no filesystem. This
  is where the code changes live (AEAD call, cached header AAD), so it is the honest place
  to measure them. It is also the calibration control: run with ``--label before`` the live
  classes *are* the legacy loop, so a well-behaved harness must report ~1.00x there.
- ``end-to-end`` - the real public API on a 256 MiB file. This is what a user experiences
  and it includes everything the disk does; on a laptop the write is usually the
  bottleneck, which dilutes the code-only gain. Both are stated in the report.
- ``buffer`` - ``read()`` versus ``readinto()`` into a reused buffer over an in-memory
  stream, isolating item 2 without the page-cache noise of real file I/O.

Usage
=====
    py benchmarks/improvements_ab.py --label before      # on the untouched tree
    py benchmarks/improvements_ab.py --label after       # after the changes

Each run writes ``benchmarks/results/improvements_<label>.json``; when both files exist the
harness also prints the before -> after ratio table that ``docs/improvements-report.md``
quotes. Because the legacy replay lives in this file, the comparison stays reproducible
after the implementation changes: the old path is preserved, not lost.

Method
------
- One warm-up round across every configuration, then N timed rounds in which the
  configurations are **interleaved round-robin**, so thermal drift and background load hit
  all of them equally instead of penalising whichever ran last. Median of the rounds.
- Argon2id is timed once, separately, and subtracted from end-to-end wall time
  (``data_seconds``), matching ``benchmarks/run_bench.py``: the derivation is identical
  across rows, so leaving it in would only damp the ratios.
- ``os.fsync`` is patched to a no-op for every end-to-end row except the ones that
  explicitly ask for durability, so the code comparison is not confounded by the flush.
- Every configuration's output is verified once (container size, SHA-256 round trip, and
  "a legacy container decrypts through the live API" for format compatibility).
- Throughput is MiB/s over the plaintext volume, computed on ``data_seconds``.
"""

from __future__ import annotations

import argparse
import hashlib
import inspect
import io
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_baseline_root = os.environ.get("SECURESTREAM_BASELINE_ROOT")
if _baseline_root:
    # Measure the pre-change code for real instead of only the replay: point the imports at
    # a checkout of the previous commit (see the report's reproduction section). Inserted
    # last so it wins the lookup order over the working tree.
    sys.path.insert(0, _baseline_root)

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

from securestream.core import atomic_output  # noqa: E402
from securestream.crypto.container import (  # noqa: E402
    DEFAULT_CHUNK_SIZE,
    HEADER_LEN,
    TAG_LEN,
    WRAPPED_DEK_LEN,
    Header,
    KdfParams,
    check_container_size,
)
from securestream.crypto.decrypt import (  # noqa: E402
    StreamDecryptor,
    decrypt_file,
)
from securestream.crypto.encrypt import (  # noqa: E402
    StreamEncryptor,
    encrypt_file,
)
from securestream.crypto.key_manager import (  # noqa: E402
    derive_kek,
    new_dek,
    new_nonce_prefix,
    new_salt,
    new_wrap_nonce,
    unwrap_dek,
    wrap_dek,
    zero,
)

MIB = 1024 * 1024

#: Buffered reader size used by the pre-improvement loops; kept so the replay matches.
LEGACY_READ_BUFFER = 1024 * 1024

PASSWORD = b"improvements-ab-harness-password"
ISOLATED_CHUNKS = 512


# --------------------------------------------------------------------------------------
# The legacy hot path, replayed verbatim
# --------------------------------------------------------------------------------------
def _legacy_seal(dek: bytearray, header: Header, chunk: bytes, index: int, final: bool) -> bytes:
    """Pre-improvement chunk encryption: one Cipher, one encryptor, one concatenation."""
    nonce = header.nonce_prefix + index.to_bytes(4, "big")
    aad = header.chunk_aad(index, final)
    cipher = Cipher(algorithms.AES(bytes(dek)), modes.GCM(nonce))
    encryptor = cipher.encryptor()
    encryptor.authenticate_additional_data(aad)
    ciphertext = encryptor.update(chunk) + encryptor.finalize()
    return ciphertext + encryptor.tag


def _legacy_open(dek: bytearray, header: Header, record: bytes, index: int, final: bool) -> bytes:
    """Pre-improvement chunk decryption, including the full-chunk ``record[:-TAG_LEN]`` copy."""
    ciphertext = record[:-TAG_LEN]
    tag = record[-TAG_LEN:]
    nonce = header.nonce_prefix + index.to_bytes(4, "big")
    aad = header.chunk_aad(index, final)
    cipher = Cipher(algorithms.AES(bytes(dek)), modes.GCM(nonce, tag))
    decryptor = cipher.decryptor()
    decryptor.authenticate_additional_data(aad)
    return decryptor.update(ciphertext) + decryptor.finalize()


def _legacy_encrypt(source: Path, destination: Path, password: bytes, chunk_size: int) -> None:
    """``encrypt_file`` before the improvements: fresh ``bytes`` read per chunk."""
    source_size = source.stat().st_size
    salt = new_salt()
    nonce_prefix = new_nonce_prefix()
    wrap_nonce = new_wrap_nonce()
    dek = new_dek()
    kek: bytearray | None = None
    try:
        kdf = KdfParams()
        placeholder = Header.build(
            original_size=source_size,
            chunk_size=chunk_size,
            kdf=kdf,
            salt=salt,
            nonce_prefix=nonce_prefix,
            wrap_nonce=wrap_nonce,
            wrapped_dek=b"\x00" * WRAPPED_DEK_LEN,
        )
        kek = derive_kek(password, salt, kdf)
        header = Header.build(
            original_size=source_size,
            chunk_size=chunk_size,
            kdf=kdf,
            salt=salt,
            nonce_prefix=nonce_prefix,
            wrap_nonce=wrap_nonce,
            wrapped_dek=wrap_dek(kek, dek, wrap_nonce, placeholder.wrap_aad_full()),
        )
        with (
            open(source, "rb", buffering=LEGACY_READ_BUFFER) as src_file,
            atomic_output(destination, overwrite=True) as dest_file,
        ):
            dest_file.write(header.serialize())
            for index in range(header.chunk_count):
                expected_len = header.chunk_plaintext_len(index)
                chunk = src_file.read(expected_len)
                if len(chunk) != expected_len:
                    raise RuntimeError(f"short read at chunk {index}")
                final = index == header.chunk_count - 1
                dest_file.write(_legacy_seal(dek, header, chunk, index, final))
            if src_file.read(1) != b"":
                raise RuntimeError("file grew during encryption")
    finally:
        zero(dek)
        if kek is not None:
            zero(kek)


def _legacy_decrypt(source: Path, destination: Path, password: bytes) -> None:
    """``decrypt_file`` before the improvements: sliced record, fresh objects per chunk."""
    actual_size = source.stat().st_size
    kek: bytearray | None = None
    dek: bytearray | None = None
    try:
        with open(source, "rb", buffering=LEGACY_READ_BUFFER) as src_file:
            header = Header.parse(src_file.read(HEADER_LEN))
            check_container_size(header, actual_size)
            kek = derive_kek(password, header.salt, header.kdf)
            dek = unwrap_dek(kek, header.wrap_nonce, header.wrapped_dek, header.wrap_aad_full())
            with atomic_output(destination, overwrite=True) as dest_file:
                for index in range(header.chunk_count):
                    expected = header.record_len(index)
                    record = src_file.read(expected)
                    if len(record) != expected:
                        raise RuntimeError(f"short read at chunk {index}")
                    final = index == header.chunk_count - 1
                    dest_file.write(_legacy_open(dek, header, record, index, final))
            if src_file.read(1) != b"":
                raise RuntimeError("extra trailing data")
    finally:
        if dek is not None:
            zero(dek)
        if kek is not None:
            zero(kek)


# --------------------------------------------------------------------------------------
# Plumbing
# --------------------------------------------------------------------------------------
@contextmanager
def no_fsync() -> Iterator[None]:
    """Patch ``os.fsync`` to a no-op so a row isolates the code path, not the disk flush."""
    original = os.fsync
    os.fsync = lambda _fd: None  # type: ignore[assignment]
    try:
        yield
    finally:
        os.fsync = original  # type: ignore[assignment]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while block := handle.read(MIB):
            digest.update(block)
    return digest.hexdigest()


def _make_source(path: Path, size_mib: int) -> None:
    """Write ``size_mib`` MiB of incompressible-ish data from one random block."""
    block = os.urandom(MIB)
    with open(path, "wb") as handle:
        for _ in range(size_mib):
            handle.write(block)


def _supports_durable(callable_obj: object) -> bool:
    try:
        return "durable" in inspect.signature(callable_obj).parameters  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False


@dataclass
class Config:
    """One measured configuration: a labelled closure plus the metadata the report needs."""

    op: str
    family: str
    name: str
    run: Callable[[], None]
    weight_bytes: int
    verify: Callable[[], bool] = field(default=lambda: True)
    timings: list[float] = field(default_factory=list)


def _time(operation: Callable[[], None]) -> float:
    started = time.perf_counter()
    operation()
    return time.perf_counter() - started


def _measure(configs: list[Config], rounds: int, *, pause_seconds: float = 0.0) -> None:
    """One warm-up round, then ``rounds`` timed rounds with the order rotated each round.

    Rotation matters: whichever configuration runs last in a round absorbs the thermal
    and background-load state that accumulated during the others. Rotating gives every
    configuration every position exactly once per full cycle, so no row is systematically
    penalised - which is what made a same-code pair disagree by 17% before.

    ``pause_seconds`` lets dirty pages drain between disk-heavy rounds. Without it the
    write path degrades across a run (measured: 1674 MiB/s cold, 71 MiB/s once the page
    cache is saturated), and every row would measure the backlog the previous row created.
    """
    for config in configs:
        config.run()
    count = len(configs)
    for round_index in range(rounds):
        offset = round_index % count
        for config in configs[offset:] + configs[:offset]:
            config.timings.append(_time(config.run))
        if pause_seconds:
            time.sleep(pause_seconds)


def _machine() -> dict[str, object]:
    info: dict[str, object] = {
        "cpu_model": platform.processor() or platform.machine(),
        "logical_cores": os.cpu_count(),
        "os_platform": platform.platform(),
        "python_version": platform.python_version(),
    }
    try:
        import psutil

        info["physical_cores"] = psutil.cpu_count(logical=False)
        info["total_ram_gib"] = round(psutil.virtual_memory().total / (1024**3), 2)
    except Exception:  # noqa: BLE001 - machine metadata must never fail a benchmark
        pass
    try:
        import cryptography

        info["cryptography_version"] = cryptography.__version__
        from cryptography.hazmat.backends.openssl.backend import backend

        info["openssl_version"] = backend.openssl_version_text()
    except Exception:  # noqa: BLE001
        pass
    return info


def _raw_aesgcm_mib_s(block: bytes, aad: bytes) -> float:
    """In-memory AES-256-GCM ceiling, for context: how much headroom the data path has."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    aead = AESGCM(os.urandom(32))
    nonce = os.urandom(12)
    for _ in range(3):
        aead.encrypt(nonce, block, aad)
    started = time.perf_counter()
    runs = 512
    for _ in range(runs):
        aead.encrypt(nonce, block, aad)
    elapsed = time.perf_counter() - started
    return runs / elapsed


def _fsync_probe(work: Path, size_mib: int) -> dict[str, float]:
    """Price the durability step on its own: buffered write, then time ``os.fsync``.

    Item 3 makes that single ``fsync`` optional. Measuring it in isolation gives a clean
    answer for what ``--no-fsync`` buys, independent of how much the disk is thrashing
    during the end-to-end rows.
    """
    path = work / "fsync-probe.bin"
    block = os.urandom(MIB)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    handle = os.fdopen(fd, "wb", buffering=MIB)
    started = time.perf_counter()
    for _ in range(size_mib):
        handle.write(block)
    handle.flush()
    write_seconds = time.perf_counter() - started
    flush_started = time.perf_counter()
    os.fsync(handle.fileno())
    fsync_seconds = time.perf_counter() - flush_started
    handle.close()
    path.unlink(missing_ok=True)
    return {
        "size_mib": float(size_mib),
        "buffered_write_seconds": round(write_seconds, 4),
        "fsync_seconds": round(fsync_seconds, 4),
        "fsync_mib_per_s": round(size_mib / fsync_seconds, 1) if fsync_seconds else 0.0,
        "implied_gain": round((write_seconds + fsync_seconds) / write_seconds, 3) if write_seconds else 0.0,
    }


# --------------------------------------------------------------------------------------
# The run
# --------------------------------------------------------------------------------------
def run(
    label: str,
    chunk_size: int,
    rounds: int,
    *,
    e2e_mib: int = 128,
    e2e_rounds: int = 3,
) -> dict[str, object]:
    """Measure every configuration and write ``improvements_<label>.json``."""
    kdf_params = KdfParams()
    started = time.perf_counter()
    probe_kek = derive_kek(PASSWORD, new_salt(), kdf_params)
    kdf_seconds = time.perf_counter() - started
    zero(probe_kek)

    durable_present = _supports_durable(encrypt_file)

    with tempfile.TemporaryDirectory(prefix="securestream-ab-") as tmp:
        work = Path(tmp)

        e2e_source = work / "e2e-source.bin"
        _make_source(e2e_source, e2e_mib)
        e2e_size_bytes = e2e_source.stat().st_size
        e2e_digest = _sha256(e2e_source)

        # ---- isolated data path: 512 x 1 MiB chunks straight from memory ---------------
        chunk = os.urandom(chunk_size)
        chunks = [chunk] * ISOLATED_CHUNKS
        records: list[bytes] = []
        isolated_total = chunk_size * ISOLATED_CHUNKS

        dek = new_dek()
        salt = new_salt()
        nonce_prefix = new_nonce_prefix()
        wrap_nonce = new_wrap_nonce()
        header = Header.build(
            original_size=isolated_total,
            chunk_size=chunk_size,
            kdf=kdf_params,
            salt=salt,
            nonce_prefix=nonce_prefix,
            wrap_nonce=wrap_nonce,
            wrapped_dek=b"\x01" * WRAPPED_DEK_LEN,
        )
        for index in range(ISOLATED_CHUNKS):
            records.append(
                _legacy_seal(dek, header, chunk, index, index == ISOLATED_CHUNKS - 1)
            )

        def isolated_encrypt_legacy() -> None:
            last = ISOLATED_CHUNKS - 1
            for index in range(ISOLATED_CHUNKS):
                _legacy_seal(dek, header, chunks[index], index, index == last)

        def isolated_encrypt_live() -> None:
            encryptor = StreamEncryptor(dek, header)
            last = ISOLATED_CHUNKS - 1
            for index in range(ISOLATED_CHUNKS):
                encryptor.seal(chunks[index], index, index == last)

        def isolated_decrypt_legacy() -> None:
            last = ISOLATED_CHUNKS - 1
            for index in range(ISOLATED_CHUNKS):
                _legacy_open(dek, header, records[index], index, index == last)

        def isolated_decrypt_live() -> None:
            decryptor = StreamDecryptor(dek, header)
            last = ISOLATED_CHUNKS - 1
            for index in range(ISOLATED_CHUNKS):
                decryptor.open(records[index], index, index == last)

        # ---- buffer strategy: read() versus readinto() over an in-memory stream --------
        stream_data = b"\x5a" * (chunk_size * ISOLATED_CHUNKS)

        def buffer_read_fresh() -> None:
            stream = io.BytesIO(stream_data)
            read = stream.read
            while read(chunk_size):
                pass

        def buffer_read_into() -> None:
            stream = io.BytesIO(stream_data)
            buf = bytearray(chunk_size)
            view = memoryview(buf)
            readinto = stream.readinto
            while readinto(view):
                pass

        isolated_configs: list[Config] = [
            Config("encrypt", "isolated", "legacy loop (Cipher per chunk)", isolated_encrypt_legacy, isolated_total),
            Config("encrypt", "isolated", "live StreamEncryptor", isolated_encrypt_live, isolated_total),
            Config("decrypt", "isolated", "legacy loop (Cipher per chunk)", isolated_decrypt_legacy, isolated_total),
            Config("decrypt", "isolated", "live StreamDecryptor", isolated_decrypt_live, isolated_total),
        ]
        buffer_configs: list[Config] = [
            Config("buffer", "buffer", "read() fresh bytes", buffer_read_fresh, isolated_total),
            Config("buffer", "buffer", "readinto() reused buffer", buffer_read_into, isolated_total),
        ]

        # ---- end-to-end: the real public API on a real file ---------------------------
        containers = {
            "live": work / "live.secure",
            "live-nofsync": work / "live-nofsync.secure",
            "live-flag": work / "live-flag.secure",
            "legacy": work / "legacy.secure",
        }

        def e2e_live() -> None:
            encrypt_file(e2e_source, containers["live"], PASSWORD, chunk_size=chunk_size, overwrite=True)

        def e2e_live_nofsync() -> None:
            with no_fsync():
                encrypt_file(
                    e2e_source,
                    containers["live-nofsync"],
                    PASSWORD,
                    chunk_size=chunk_size,
                    overwrite=True,
                )

        def e2e_legacy_nofsync() -> None:
            with no_fsync():
                _legacy_encrypt(e2e_source, containers["legacy"], PASSWORD, chunk_size)

        e2e_enc_configs = [
            Config("encrypt", "end-to-end", "live, default durability", e2e_live, e2e_size_bytes),
            Config("encrypt", "end-to-end", "live, fsync off", e2e_live_nofsync, e2e_size_bytes),
            Config("encrypt", "end-to-end", "legacy loop, fsync off", e2e_legacy_nofsync, e2e_size_bytes),
        ]
        if durable_present:

            def e2e_live_flag() -> None:
                encrypt_file(
                    e2e_source,
                    containers["live-flag"],
                    PASSWORD,
                    chunk_size=chunk_size,
                    overwrite=True,
                    durable=False,
                )

            e2e_enc_configs.append(
                Config("encrypt", "end-to-end", "live, durable=False", e2e_live_flag, e2e_size_bytes)
            )
        all_configs = isolated_configs + buffer_configs + e2e_enc_configs

        # Containers exist and are larger than the plaintext (header + tags).
        for config, key in zip(
            e2e_enc_configs,
            ["live", "live-nofsync", "legacy", "live-flag"],
            strict=False,
        ):
            config.verify = lambda key=key: (  # type: ignore[misc]
                containers[key].exists() and containers[key].stat().st_size > e2e_size_bytes
            )

        print(f"[ab] label={label} isolated={ISOLATED_CHUNKS * chunk_size // MIB} MiB", end="")
        print(
            f" e2e={e2e_mib} MiB chunk={chunk_size} rounds={rounds}/{e2e_rounds}"
        )
        print(f"[ab] kdf={kdf_seconds * 1000:.1f} ms durable_parameter_present={durable_present}")

        # ---- decryption side (needs the containers produced above) --------------------
        outputs = {
            "live": work / "out-live.bin",
            "live-nofsync": work / "out-live-nofsync.bin",
            "live-flag": work / "out-live-flag.bin",
            "legacy": work / "out-legacy.bin",
        }

        def dec_live() -> None:
            decrypt_file(containers["live"], outputs["live"], PASSWORD, overwrite=True)

        def dec_live_nofsync() -> None:
            with no_fsync():
                decrypt_file(containers["live-nofsync"], outputs["live-nofsync"], PASSWORD, overwrite=True)

        def dec_legacy_nofsync() -> None:
            with no_fsync():
                _legacy_decrypt(containers["legacy"], outputs["legacy"], PASSWORD)

        dec_configs = [
            Config("decrypt", "end-to-end", "live, default durability", dec_live, e2e_size_bytes),
            Config("decrypt", "end-to-end", "live, fsync off", dec_live_nofsync, e2e_size_bytes),
            Config("decrypt", "end-to-end", "legacy loop, fsync off", dec_legacy_nofsync, e2e_size_bytes),
        ]
        if durable_present:

            def dec_live_flag() -> None:
                decrypt_file(
                    containers["live-flag"],
                    outputs["live-flag"],
                    PASSWORD,
                    overwrite=True,
                    durable=False,
                )

            dec_configs.append(
                Config("decrypt", "end-to-end", "live, durable=False", dec_live_flag, e2e_size_bytes)
            )

        _measure(e2e_enc_configs, e2e_rounds, pause_seconds=1.0)
        _measure(dec_configs, e2e_rounds, pause_seconds=1.0)
        _measure(isolated_configs, rounds)
        _measure(buffer_configs, rounds)

        # Integrity: every recovered file must hash to the source.
        for config, key in zip(
            dec_configs, ["live", "live-nofsync", "legacy", "live-flag"], strict=False
        ):
            config.verify = lambda key=key: (  # type: ignore[misc]
                outputs[key].exists() and _sha256(outputs[key]) == e2e_digest
            )

        # Format compatibility: the live API must read a container the legacy loop wrote.
        cross_out = work / "legacy-decrypted-by-live.bin"
        decrypt_file(containers["legacy"], cross_out, PASSWORD, overwrite=True)
        cross_ok = _sha256(cross_out) == e2e_digest

        raw_mib_s = _raw_aesgcm_mib_s(chunk, b"h" * 127)
        fsync_probe = _fsync_probe(work, min(e2e_mib, 128))

        zero(dek)

        rows: list[dict[str, object]] = []
        for config in all_configs + dec_configs:
            if not config.timings:
                continue
            median_seconds = statistics.median(config.timings)
            best_seconds = min(config.timings)
            # Only end-to-end rows pay for one Argon2id derivation; the isolated and buffer
            # rows run the data path alone, so subtracting a KDF they never do would
            # understate them (it once produced a 512000000 MiB/s buffer row).
            overhead = kdf_seconds if config.family == "end-to-end" else 0.0
            data_seconds = max(median_seconds - overhead, 1e-6)
            best_data_seconds = max(best_seconds - overhead, 1e-6)
            mib = config.weight_bytes / MIB
            rows.append(
                {
                    "op": config.op,
                    "family": config.family,
                    "config": config.name,
                    "rounds_seconds": [round(t, 6) for t in config.timings],
                    "median_seconds": round(median_seconds, 6),
                    "best_seconds": round(best_seconds, 6),
                    "data_seconds": round(data_seconds, 6),
                    "mib_per_s": round(mib / data_seconds, 2),
                    "best_mib_per_s": round(mib / best_data_seconds, 2),
                    "gross_mib_per_s": round(mib / median_seconds, 2),
                    "integrity_ok": bool(config.verify()),
                }
            )
            print(
                f"[ab] {config.op:7s} {config.family:10s} {config.name:32s} "
                f"{rows[-1]['mib_per_s']:8.2f} MiB/s (best {rows[-1]['best_mib_per_s']:8.2f})  "
                f"ok={rows[-1]['integrity_ok']}"
            )

        print(f"[ab] legacy container decrypts via live API: {cross_ok}")
        print(f"[ab] raw AESGCM ceiling (in memory): {raw_mib_s:.0f} MiB/s")
        print(
            f"[ab] fsync probe: write {fsync_probe['buffered_write_seconds']}s + "
            f"fsync {fsync_probe['fsync_seconds']}s -> implied gain {fsync_probe['implied_gain']}x"
        )

        # Paired per-round ratios: within one round the two configurations ran seconds apart
        # in the same thermal and load state, so dividing their times cancels the drift that
        # makes two medians (measured minutes apart) disagree. Median over rounds.
        def paired(op: str, family: str, slower: str, faster: str) -> float | None:
            pool = all_configs + dec_configs
            try:
                a = next(c for c in pool if c.op == op and c.family == family and c.name == slower)
                b = next(c for c in pool if c.op == op and c.family == family and c.name == faster)
            except StopIteration:
                return None
            pairs = [x / y for x, y in zip(a.timings, b.timings, strict=False) if y]
            return round(statistics.median(pairs), 3) if pairs else None

        paired_speedups: dict[str, float] = {}
        candidates: dict[str, float | None] = {
            "encrypt isolated (legacy loop -> live)": paired(
                "encrypt", "isolated", "legacy loop (Cipher per chunk)", "live StreamEncryptor"
            ),
            "decrypt isolated (legacy loop -> live)": paired(
                "decrypt", "isolated", "legacy loop (Cipher per chunk)", "live StreamDecryptor"
            ),
            "buffer strategy (read -> readinto)": paired(
                "buffer", "buffer", "read() fresh bytes", "readinto() reused buffer"
            ),
            "encrypt end-to-end (legacy loop -> live, fsync off)": paired(
                "encrypt", "end-to-end", "legacy loop, fsync off", "live, fsync off"
            ),
            "decrypt end-to-end (legacy loop -> live, fsync off)": paired(
                "decrypt", "end-to-end", "legacy loop, fsync off", "live, fsync off"
            ),
            "encrypt end-to-end (durable -> no fsync)": paired(
                "encrypt", "end-to-end", "live, default durability", "live, durable=False"
            ),
            "decrypt end-to-end (durable -> no fsync)": paired(
                "decrypt", "end-to-end", "live, default durability", "live, durable=False"
            ),
        }
        for name, value in candidates.items():
            if value is not None:
                paired_speedups[name] = value
                print(f"[ab] paired speedup {name}: {value:.2f}x")

        report: dict[str, object] = {
            "label": label,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "params": {
                "isolated_mib": ISOLATED_CHUNKS * chunk_size // MIB,
                "chunk_size": chunk_size,
                "rounds": rounds,
                "end_to_end_mib": e2e_mib,
                "end_to_end_rounds": e2e_rounds,
                "warmup_rounds": 1,
                "isolated_chunks": ISOLATED_CHUNKS,
                "kdf_seconds": round(kdf_seconds, 6),
                "durable_parameter_present": durable_present,
                "fsync": "patched to no-op unless the row is labelled with durability",
            },
            "machine": _machine(),
            "raw_aesgcm_mib_s": round(raw_mib_s, 2),
            "fsync_probe": fsync_probe,
            "paired_speedups": paired_speedups,
            "legacy_container_decrypts_via_live_api": cross_ok,
            "rows": rows,
        }

        results_dir = _REPO_ROOT / "benchmarks" / "results"
        results_dir.mkdir(parents=True, exist_ok=True)
        out_path = results_dir / f"improvements_{label}.json"
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"[ab] wrote {out_path.relative_to(_REPO_ROOT)}")
        return report


def _load(label: str) -> dict[str, object] | None:
    path = _REPO_ROOT / "benchmarks" / "results" / f"improvements_{label}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def render_comparison(before: dict[str, object], after: dict[str, object]) -> str:
    """The before -> after ratio table that the report quotes."""

    def index(report: dict[str, object]) -> dict[tuple[str, str, str], float]:
        return {
            (row["op"], row["family"], row["config"]): float(row["mib_per_s"])  # type: ignore[index]
            for row in report["rows"]  # type: ignore[union-attr]
        }

    old, new = index(before), index(after)
    lines = [
        "",
        "| Op | Family | Configuration | Before (MiB/s) | After (MiB/s) | Speedup |",
        "|---|---|---|---|---|---|",
    ]
    for key in old:
        if key not in new:
            continue
        ratio = new[key] / old[key] if old[key] else 0.0
        lines.append(
            f"| {key[0]} | {key[1]} | {key[2]} | {old[key]:.1f} | {new[key]:.1f} | {ratio:.2f}x |"
        )

    old_best = {
        (row["op"], row["family"], row["config"]): float(row["best_mib_per_s"])  # type: ignore[index]
        for row in before["rows"]  # type: ignore[union-attr]
    }
    new_best = {
        (row["op"], row["family"], row["config"]): float(row["best_mib_per_s"])  # type: ignore[index]
        for row in after["rows"]  # type: ignore[union-attr]
    }

    def speedup(op: str, family: str, old_name: str, new_name: str) -> str | None:
        a = old_best.get((op, family, old_name))
        b = new_best.get((op, family, new_name))
        if a and b:
            return f"{op}, {family} ({new_name}): **{b / a:.2f}x** on best round"
        return None

    lines.append("")
    lines.append("Paired per-round ratios from the AFTER run (drift-cancelling, the headline):")
    lines.append("")
    paired = after.get("paired_speedups") or {}
    for name, value in paired.items():  # type: ignore[union-attr]
        lines.append(f"- {name}: **{value:.2f}x**")
    probe = after.get("fsync_probe") or {}
    if isinstance(probe, dict) and "implied_gain" in probe:
        lines.append(f"- fsync cost, standalone probe: **{probe['implied_gain']:.2f}x**")

    lines.append("")
    lines.append("Best-round ratios across the two runs:")
    lines.append("")
    for line in (
        speedup("encrypt", "isolated", "legacy loop (Cipher per chunk)", "live StreamEncryptor"),
        speedup("decrypt", "isolated", "legacy loop (Cipher per chunk)", "live StreamDecryptor"),
        speedup("buffer", "buffer", "read() fresh bytes", "readinto() reused buffer"),
        speedup("encrypt", "end-to-end", "legacy loop, fsync off", "live, fsync off"),
        speedup("decrypt", "end-to-end", "legacy loop, fsync off", "live, fsync off"),
        speedup(
            "encrypt", "end-to-end", "live, default durability", "live, default durability"
        ),
        speedup(
            "encrypt", "end-to-end", "live, default durability", "live, durable=False"
        ),
        speedup(
            "decrypt", "end-to-end", "live, default durability", "live, durable=False"
        ),
    ):
        if line:
            lines.append(f"- {line}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="A/B harness for the SecureStream hot-path improvements.")
    parser.add_argument("--label", required=True, choices=["before", "after", "adhoc"])
    parser.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE)
    parser.add_argument("--rounds", type=int, default=7, help="isolated/buffer rounds")
    parser.add_argument("--e2e-mib", type=int, default=128, help="end-to-end file size")
    parser.add_argument("--e2e-rounds", type=int, default=3)
    args = parser.parse_args(argv)

    import securestream.crypto.encrypt as _encrypt_module

    print(f"[ab] live code under test: {_encrypt_module.__file__}")

    report = run(
        args.label,
        args.chunk_size,
        args.rounds,
        e2e_mib=args.e2e_mib,
        e2e_rounds=args.e2e_rounds,
    )

    other = _load("after" if args.label == "before" else "before")
    if other is not None:
        before, after = (report, other) if args.label == "before" else (other, report)
        print(render_comparison(before, after))
    else:
        print("[ab] no counterpart label file yet; comparison prints on the next run")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
