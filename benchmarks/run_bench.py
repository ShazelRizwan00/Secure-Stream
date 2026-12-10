"""Comprehensive benchmark runner for SecureStream.

Measures throughput, peak resident set size (RSS), CPU utilization, and container
overhead across a configurable grid of file sizes and chunk sizes, comparing
chunked streaming encryption/decryption against whole-file AES-256-GCM baseline.

KDF Timing Methodology:
Each operation (streaming chunked or whole-file baseline, encryption or decryption)
performs exactly one key derivation (Argon2id derive_kek). In order to isolate pure
symmetric data throughput from the static cost of password key derivation, each
worker subprocess measures the key derivation explicitly and standalone BEFORE
commencing the timed file operation.

The worker derives a KEK using the exact salt and KDF parameters configured for
that operation (for encryption, generated salt and default KdfParams; for decryption,
parameters parsed directly from the container header). The derivation is timed with
time.perf_counter() and recorded as `kdf_seconds`. Because each file operation
executes exactly one key derivation, subtracting one separately measured derivation
from the operation's measured wall time is legitimate:
    data_seconds = max(elapsed_seconds - kdf_seconds, 1e-6)
Note that this standalone derivation is an extra measurement cost incurred by the
benchmark campaign runner and is NOT part of the operation's `elapsed_seconds`.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

# Ensure repository root is on sys.path so worker subprocesses can import securestream
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

CSV_COLUMNS: list[str] = [
    "timestamp",
    "op",
    "phase",
    "file_size_bytes",
    "chunk_size_bytes",
    "trial",
    "status",
    "kdf_seconds",
    "elapsed_seconds",
    "data_seconds",
    "throughput_mib_s",
    "gross_throughput_mib_s",
    "peak_rss_bytes",
    "peak_rss_mib",
    "cpu_seconds",
    "cpu_percent",
    "container_size_bytes",
    "overhead_bytes",
    "integrity_ok",
    "error",
]

BENCHMARK_PASSWORD: bytes = b"bench-secret-stream-passphrase-2025"


# ---------------------------------------------------------------------------
# Size Parsing & Formatting Helpers
# ---------------------------------------------------------------------------


def parse_size(spec: str) -> int:
    """Parse size specification string (e.g. '100MB', '1GB', '256KB') to integer bytes."""
    s = spec.strip().lower()
    if not s:
        raise ValueError("Size specification cannot be empty")
    mult = 1
    for suf, m in (
        ("gib", 1024**3),
        ("gb", 1024**3),
        ("g", 1024**3),
        ("mib", 1024**2),
        ("mb", 1024**2),
        ("m", 1024**2),
        ("kib", 1024),
        ("kb", 1024),
        ("k", 1024),
        ("b", 1),
    ):
        if s.endswith(suf):
            s = s[: -len(suf)]
            mult = m
            break
    try:
        return int(float(s.strip()) * mult)
    except ValueError as err:
        raise ValueError(f"Invalid size string: '{spec}'") from err


def format_size(num_bytes: int) -> str:
    """Format byte count into human-readable unit string (e.g. '100MB', '1GB')."""
    if num_bytes >= 1024**3 and num_bytes % (1024**3) == 0:
        return f"{num_bytes // (1024**3)}GB"
    if num_bytes >= 1024**2 and num_bytes % (1024**2) == 0:
        return f"{num_bytes // (1024**2)}MB"
    if num_bytes >= 1024 and num_bytes % 1024 == 0:
        return f"{num_bytes // 1024}KB"
    if num_bytes >= 1024**3:
        return f"{num_bytes / (1024**3):.1f}GB"
    if num_bytes >= 1024**2:
        return f"{num_bytes / (1024**2):.1f}MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f}KB"
    return f"{num_bytes}B"


def _disk_shortfall_reason(available_disk: int, required_disk: int) -> str:
    """Human-readable reason recorded for a cell skipped for lack of free disk."""
    return (
        f"Free disk ({available_disk // (1024**2)} MiB) < "
        f"required ({required_disk // (1024**2)} MiB)"
    )


def _baseline_limit_reason(size: int, skip_baseline_above: int) -> str:
    """Human-readable reason recorded for a cell skipped by the baseline size cap."""
    return (
        f"File size {format_size(size)} exceeds baseline limit "
        f"{format_size(skip_baseline_above)}"
    )


# ---------------------------------------------------------------------------
# Worker Subprocess Mode
# ---------------------------------------------------------------------------


def run_worker() -> None:
    """Isolated worker subprocess executing exactly one timed operation.

    Import only stdlib and securestream crypto/fsutil modules here.
    Never import rich or matplotlib in worker.
    """
    from securestream.core.fsutil import peak_rss
    from securestream.crypto.baseline import (
        BASELINE_HEADER_LEN,
        BASELINE_STRUCT,
        decrypt_file_baseline,
        encrypt_file_baseline,
    )
    from securestream.crypto.container import HEADER_LEN, Header, KdfParams
    from securestream.crypto.decrypt import decrypt_file
    from securestream.crypto.encrypt import encrypt_file
    from securestream.crypto.key_manager import derive_kek, new_salt, zero

    parser = argparse.ArgumentParser(description="SecureStream benchmark worker")
    parser.add_argument("op", choices=["encrypt-chunked", "decrypt-chunked", "encrypt-baseline", "decrypt-baseline"])
    parser.add_argument("--source", required=True)
    parser.add_argument("--dest", required=True)
    parser.add_argument("--chunk-size", type=int, default=1024 * 1024)
    args = parser.parse_args(sys.argv[2:])

    # Read password line from stdin
    pwd_line = sys.stdin.readline()
    if not pwd_line:
        res = {"status": "error", "error": "Password line missing on stdin"}
        print(json.dumps(res))
        sys.exit(1)
    password = pwd_line.rstrip("\r\n").encode("utf-8")

    source_path = Path(args.source)
    dest_path = Path(args.dest)
    chunk_size = args.chunk_size
    op = args.op

    status = "ok"
    error_msg = ""
    sha256_digest = ""
    file_size = 0
    container_size = 0
    kdf_seconds = 0.0
    elapsed_seconds = 0.0
    data_seconds = 0.0
    throughput_mib_s = 0.0
    gross_throughput_mib_s = 0.0
    cpu_seconds = 0.0
    cpu_percent = 0.0
    peak_rss_bytes = peak_rss()
    peak_rss_mib = peak_rss_bytes / 1048576.0
    overhead_bytes = 0

    try:
        # Pre-measure standalone KDF derivation using identical salt and KDF parameters
        if op in ("encrypt-chunked", "encrypt-baseline"):
            kdf_params = KdfParams()
            salt = new_salt()
        elif op == "decrypt-chunked":
            with open(source_path, "rb") as f:
                raw_header = f.read(HEADER_LEN)
            header = Header.parse(raw_header)
            salt = header.salt
            kdf_params = header.kdf
        elif op == "decrypt-baseline":
            with open(source_path, "rb") as f:
                raw_header = f.read(BASELINE_HEADER_LEN)
            fields = BASELINE_STRUCT.unpack(raw_header)
            salt = fields[7]
            kdf_params = KdfParams(
                memory_kib=fields[4],
                time_cost=fields[5],
                parallelism=fields[6],
            )
        else:
            raise ValueError(f"Unknown operation: {op}")

        t_kdf_start = time.perf_counter()
        measured_kek = derive_kek(password, salt, kdf_params)
        kdf_seconds = time.perf_counter() - t_kdf_start
        zero(measured_kek)

        # Timed file operation
        rss_before = peak_rss()
        cpu_before = time.process_time()
        t_start = time.perf_counter()

        if op == "encrypt-chunked":
            res_chunked_enc = encrypt_file(
                source_path,
                dest_path,
                password,
                chunk_size=chunk_size,
                overwrite=True,
            )
            file_size = res_chunked_enc.plaintext_size
            container_size = res_chunked_enc.container_size
        elif op == "decrypt-chunked":
            res_chunked_dec = decrypt_file(
                source_path,
                dest_path,
                password,
                overwrite=True,
            )
            file_size = res_chunked_dec.plaintext_size
            container_size = res_chunked_dec.container_size
            # Calculate SHA-256 of recovered plaintext
            h = hashlib.sha256()
            with open(dest_path, "rb") as f:
                while block := f.read(1024 * 1024):
                    h.update(block)
            sha256_digest = h.hexdigest()
        elif op == "encrypt-baseline":
            res_base_enc = encrypt_file_baseline(
                source_path,
                dest_path,
                password,
                overwrite=True,
                max_bytes=4 << 30,
            )
            file_size = res_base_enc.plaintext_size
            container_size = res_base_enc.container_size
        elif op == "decrypt-baseline":
            res_base_dec = decrypt_file_baseline(
                source_path,
                dest_path,
                password,
                overwrite=True,
                max_bytes=4 << 30,
            )
            file_size = res_base_dec.plaintext_size
            container_size = res_base_dec.container_size
            # Calculate SHA-256 of recovered plaintext
            h = hashlib.sha256()
            with open(dest_path, "rb") as f:
                while block := f.read(1024 * 1024):
                    h.update(block)
            sha256_digest = h.hexdigest()

        t_end = time.perf_counter()
        cpu_after = time.process_time()
        rss_after = peak_rss()

        elapsed_seconds = t_end - t_start
        cpu_seconds = cpu_after - cpu_before
        cpu_percent = (cpu_seconds / elapsed_seconds * 100.0) if elapsed_seconds > 0 else 0.0

        data_seconds = max(elapsed_seconds - kdf_seconds, 1e-6)
        throughput_mib_s = (file_size / data_seconds) / 1048576.0 if file_size > 0 else 0.0
        gross_throughput_mib_s = (
            (file_size / elapsed_seconds) / 1048576.0 if (file_size > 0 and elapsed_seconds > 0) else 0.0
        )

        peak_rss_bytes = max(rss_before, rss_after)
        peak_rss_mib = peak_rss_bytes / 1048576.0
        overhead_bytes = max(0, container_size - file_size)
    except Exception as err:
        status = "error"
        error_msg = str(err)

    output = {
        "status": status,
        "kdf_seconds": kdf_seconds,
        "elapsed_seconds": elapsed_seconds,
        "data_seconds": data_seconds,
        "throughput_mib_s": throughput_mib_s,
        "gross_throughput_mib_s": gross_throughput_mib_s,
        "peak_rss_bytes": peak_rss_bytes,
        "peak_rss_mib": peak_rss_mib,
        "cpu_seconds": cpu_seconds,
        "cpu_percent": cpu_percent,
        "container_size_bytes": container_size,
        "overhead_bytes": overhead_bytes,
        "sha256": sha256_digest,
        "error": error_msg,
    }
    print(json.dumps(output))
    sys.exit(0 if status == "ok" else 1)


# ---------------------------------------------------------------------------
# Machine Environment Info
# ---------------------------------------------------------------------------


def collect_machine_info(work_dir: Path, out_dir: Path) -> dict:
    """Probe hardware, operating system, and crypto library versions."""
    import platform

    import cryptography
    import psutil
    from cryptography.hazmat.backends.openssl.backend import backend

    cpu_model = platform.processor()
    if sys.platform == "win32":
        try:
            import winreg

            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            )
            val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            cpu_model = str(val).strip()
        except Exception:
            pass

    disk_free = shutil.disk_usage(work_dir).free
    total_ram = psutil.virtual_memory().total

    info = {
        "start_time": datetime.now(UTC).isoformat(),
        "cpu_model": cpu_model,
        "physical_cores": psutil.cpu_count(logical=False),
        "logical_cores": psutil.cpu_count(logical=True),
        "total_ram_bytes": total_ram,
        "total_ram_gib": round(total_ram / (1024**3), 2),
        "os_platform": platform.platform(),
        "os_version": platform.version(),
        "python_version": platform.python_version(),
        "cryptography_version": cryptography.__version__,
        "openssl_version": backend.openssl_version_text(),
        "disk_free_start_bytes": disk_free,
        "disk_free_start_gib": round(disk_free / (1024**3), 2),
        "notes": "SecureStream benchmark campaign: constant-memory streaming vs whole-file AES-GCM",
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "machine.json", "w", encoding="utf-8") as f:
        json.dump(info, f, indent=2)

    return info


# ---------------------------------------------------------------------------
# Reporting & Visualization
# ---------------------------------------------------------------------------


def render_summary_tables(rows: list[dict]) -> None:
    """Print Rich summary tables comparing chunked vs baseline and memory scaling."""
    import statistics

    from rich.console import Console
    from rich.table import Table

    # Use a comfortable width (110) if standard stream is narrow
    console = Console(width=max(Console().width or 80, 110))

    # Filter for valid measured rows
    bench_rows = [r for r in rows if r["status"] == "ok" and r["phase"] == "bench"]
    all_sizes = sorted({int(r["file_size_bytes"]) for r in rows})

    # Table 1: Chunked vs Baseline Comparison
    t1 = Table(
        title="[bold cyan]SecureStream Benchmark Summary: Chunked vs Baseline[/bold cyan]",
        show_header=True,
        header_style="bold magenta",
    )
    t1.add_column("File Size", justify="right")
    t1.add_column("Chunk Enc (MB/s)", justify="right")
    t1.add_column("Base Enc (MB/s)", justify="right")
    t1.add_column("Chunk Dec (MB/s)", justify="right")
    t1.add_column("Base Dec (MB/s)", justify="right")
    t1.add_column("Chunk RSS (MiB)", justify="right")
    t1.add_column("Base RSS (MiB)", justify="right")
    t1.add_column("RSS Ratio", justify="right")
    t1.add_column("Chunk Ovhd (B)", justify="right")
    t1.add_column("Base Ovhd (B)", justify="right")

    for sz in all_sizes:
        c_enc = [float(r["throughput_mib_s"]) for r in bench_rows
                 if int(r["file_size_bytes"]) == sz and r["op"] == "encrypt-chunked"]
        b_enc = [float(r["throughput_mib_s"]) for r in bench_rows
                 if int(r["file_size_bytes"]) == sz and r["op"] == "encrypt-baseline"]
        c_dec = [float(r["throughput_mib_s"]) for r in bench_rows
                 if int(r["file_size_bytes"]) == sz and r["op"] == "decrypt-chunked"]
        b_dec = [float(r["throughput_mib_s"]) for r in bench_rows
                 if int(r["file_size_bytes"]) == sz and r["op"] == "decrypt-baseline"]
        c_rss = [float(r["peak_rss_mib"]) for r in bench_rows if int(r["file_size_bytes"]) == sz and "chunked" in r["op"]]
        b_rss = [float(r["peak_rss_mib"]) for r in bench_rows if int(r["file_size_bytes"]) == sz and "baseline" in r["op"]]
        c_ovh = [int(r["overhead_bytes"]) for r in bench_rows if int(r["file_size_bytes"]) == sz and "chunked" in r["op"]]
        b_ovh = [int(r["overhead_bytes"]) for r in bench_rows if int(r["file_size_bytes"]) == sz and "baseline" in r["op"]]

        sz_str = format_size(sz)
        c_enc_s = f"{statistics.median(c_enc):.1f}" if c_enc else "N/A"
        b_enc_s = f"{statistics.median(b_enc):.1f}" if b_enc else "SKIP"
        c_dec_s = f"{statistics.median(c_dec):.1f}" if c_dec else "N/A"
        b_dec_s = f"{statistics.median(b_dec):.1f}" if b_dec else "SKIP"
        c_rss_s = f"{statistics.median(c_rss):.1f}" if c_rss else "N/A"
        b_rss_s = f"{statistics.median(b_rss):.1f}" if b_rss else "SKIP"
        c_ovh_s = f"{int(statistics.median(c_ovh))}" if c_ovh else "N/A"
        b_ovh_s = f"{int(statistics.median(b_ovh))}" if b_ovh else "SKIP"

        if c_rss and b_rss and statistics.median(c_rss) > 0:
            ratio_s = f"{statistics.median(b_rss) / statistics.median(c_rss):.2f}x"
        else:
            ratio_s = "N/A"

        t1.add_row(sz_str, c_enc_s, b_enc_s, c_dec_s, b_dec_s, c_rss_s, b_rss_s, ratio_s, c_ovh_s, b_ovh_s)

    console.print()
    console.print(t1)

    # Table 2: Memory Scaling Verification
    t2 = Table(
        title="[bold cyan]Memory Scaling Verification: Chunked vs Baseline[/bold cyan]",
        show_header=True,
        header_style="bold green",
    )
    t2.add_column("File Size", justify="right")
    t2.add_column("Chunked Peak RSS (MiB)", justify="right")
    t2.add_column("Baseline Peak RSS (MiB)", justify="right")
    t2.add_column("Argon2 Floor", justify="center")
    t2.add_column("Scaling Behavior Observed", justify="left")

    chunked_sizes = sorted({
        int(r["file_size_bytes"])
        for r in bench_rows
        if "chunked" in r["op"]
    })
    baseline_sizes = sorted({
        int(r["file_size_bytes"])
        for r in bench_rows
        if "baseline" in r["op"]
    })

    if len(chunked_sizes) < 2:
        chunk_scaling = "n/a (needs >= 2 sizes)"
    else:
        c_min_sz = chunked_sizes[0]
        c_max_sz = chunked_sizes[-1]
        c_min_rss = statistics.median([
            float(r["peak_rss_mib"])
            for r in bench_rows
            if int(r["file_size_bytes"]) == c_min_sz and "chunked" in r["op"]
        ])
        c_max_rss = statistics.median([
            float(r["peak_rss_mib"])
            for r in bench_rows
            if int(r["file_size_bytes"]) == c_max_sz and "chunked" in r["op"]
        ])
        c_growth = ((c_max_rss - c_min_rss) / max(c_min_rss, 1e-6)) * 100.0
        c_sign = "+" if c_growth >= 0 else ""
        c_range = f"over {format_size(c_min_sz)}..{format_size(c_max_sz)}"
        if c_growth < 15.0:
            chunk_scaling = f"FLAT ({c_sign}{c_growth:.1f}% {c_range})"
        else:
            chunk_scaling = f"GROWING ({c_sign}{c_growth:.1f}%)"

    if len(baseline_sizes) < 2:
        base_scaling = "n/a (needs >= 2 sizes)"
    else:
        b_min_sz = baseline_sizes[0]
        b_max_sz = baseline_sizes[-1]
        b_min_rss = statistics.median([
            float(r["peak_rss_mib"])
            for r in bench_rows
            if int(r["file_size_bytes"]) == b_min_sz and "baseline" in r["op"]
        ])
        b_max_rss = statistics.median([
            float(r["peak_rss_mib"])
            for r in bench_rows
            if int(r["file_size_bytes"]) == b_max_sz and "baseline" in r["op"]
        ])
        b_growth = ((b_max_rss - b_min_rss) / max(b_min_rss, 1e-6)) * 100.0
        b_sign = "+" if b_growth >= 0 else ""
        b_range = f"over {format_size(b_min_sz)}..{format_size(b_max_sz)}"
        if b_growth < 15.0:
            base_scaling = f"FLAT ({b_sign}{b_growth:.1f}% {b_range})"
        else:
            base_scaling = f"GROWING ({b_sign}{b_growth:.1f}%)"

    for sz in all_sizes:
        c_rss = [float(r["peak_rss_mib"]) for r in bench_rows if int(r["file_size_bytes"]) == sz and "chunked" in r["op"]]
        b_rss = [float(r["peak_rss_mib"]) for r in bench_rows if int(r["file_size_bytes"]) == sz and "baseline" in r["op"]]
        sz_str = format_size(sz)
        c_rss_s = f"{statistics.median(c_rss):.1f} MiB" if c_rss else "N/A"
        b_rss_s = f"{statistics.median(b_rss):.1f} MiB" if b_rss else "OOM-SKIP"

        b_desc = base_scaling if b_rss else "skipped (OOM guard)"
        behavior = f"Chunked {chunk_scaling}; Baseline {b_desc}"
        t2.add_row(sz_str, c_rss_s, b_rss_s, "~64 MiB", behavior)

    console.print()
    console.print(t2)
    console.print()


def generate_plots(rows: list[dict], out_dir: Path) -> None:
    """Render and save the three specified Matplotlib benchmark PNGs."""
    import statistics

    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out_dir.mkdir(parents=True, exist_ok=True)
    bench_rows = [r for r in rows if r["status"] == "ok" and r["phase"] == "bench"]
    if not bench_rows:
        return

    # 1. throughput_vs_chunk.png (x = chunk size, lines per file size, encrypt and decrypt)
    fig, ax = plt.subplots(figsize=(8, 5))
    sizes = sorted({int(r["file_size_bytes"]) for r in bench_rows})
    for sz in sizes:
        sz_str = format_size(sz)
        # Encrypt
        enc_points = {}
        for r in bench_rows:
            if int(r["file_size_bytes"]) == sz and r["op"] == "encrypt-chunked":
                chk = int(r["chunk_size_bytes"])
                enc_points.setdefault(chk, []).append(float(r["throughput_mib_s"]))
        if enc_points:
            x_vals = sorted(enc_points.keys())
            y_vals = [statistics.median(enc_points[x]) for x in x_vals]
            x_labels = [format_size(x) for x in x_vals]
            ax.plot(x_labels, y_vals, marker="o", linestyle="-", label=f"{sz_str} Encrypt")

        # Decrypt
        dec_points = {}
        for r in bench_rows:
            if int(r["file_size_bytes"]) == sz and r["op"] == "decrypt-chunked":
                chk = int(r["chunk_size_bytes"])
                dec_points.setdefault(chk, []).append(float(r["throughput_mib_s"]))
        if dec_points:
            x_vals = sorted(dec_points.keys())
            y_vals = [statistics.median(dec_points[x]) for x in x_vals]
            x_labels = [format_size(x) for x in x_vals]
            ax.plot(x_labels, y_vals, marker="s", linestyle="--", label=f"{sz_str} Decrypt")

    ax.set_title("Throughput vs Chunk Size (Streaming AES-GCM)")
    ax.set_xlabel("Chunk Size")
    ax.set_ylabel("Data-Phase Throughput (MiB/s)")
    ax.grid(True, linestyle=":", alpha=0.6)
    ax.legend()
    fig.tight_layout()
    p1 = out_dir / "throughput_vs_chunk.png"
    fig.savefig(p1, dpi=150)
    plt.close(fig)

    # 2. peak_rss_vs_size.png (x = file size, chunked vs baseline lines with Argon2 floor annotated)
    fig, ax = plt.subplots(figsize=(8, 5))
    all_sizes = sorted({int(r["file_size_bytes"]) for r in bench_rows})
    x_labels = [format_size(s) for s in all_sizes]

    chunked_rss_pts = []
    baseline_rss_pts = []
    baseline_x_labels = []

    for s in all_sizes:
        c_vals = [float(r["peak_rss_mib"]) for r in bench_rows if int(r["file_size_bytes"]) == s and "chunked" in r["op"]]
        chunked_rss_pts.append(statistics.median(c_vals) if c_vals else None)

        b_vals = [float(r["peak_rss_mib"]) for r in bench_rows if int(r["file_size_bytes"]) == s and "baseline" in r["op"]]
        if b_vals:
            baseline_rss_pts.append(statistics.median(b_vals))
            baseline_x_labels.append(format_size(s))

    if chunked_rss_pts:
        ax.plot(x_labels, chunked_rss_pts, marker="o", color="blue", linewidth=2, label="Chunked (Streaming)")
    if baseline_rss_pts:
        ax.plot(baseline_x_labels, baseline_rss_pts, marker="^", color="red", linewidth=2, label="Baseline (Whole-file)")

    # Annotate Argon2 floor (~64 MiB)
    ax.axhline(64.0, color="green", linestyle="--", alpha=0.8, label="Argon2id Floor (~64 MiB)")
    ax.text(
        0,
        66.0,
        "Argon2id Floor (~64 MiB)",
        color="green",
        fontsize=9,
        fontweight="bold",
    )

    ax.set_title("Peak Resident Set Size (RSS) vs File Size")
    ax.set_xlabel("File Size")
    ax.set_ylabel("Peak RSS (MiB)")
    ax.grid(True, linestyle=":", alpha=0.6)
    ax.legend()
    fig.tight_layout()
    p2 = out_dir / "peak_rss_vs_size.png"
    fig.savefig(p2, dpi=150)
    plt.close(fig)

    # 3. overhead_vs_chunk.png (ciphertext overhead bytes vs chunk size)
    fig, ax = plt.subplots(figsize=(8, 5))
    for sz in sizes:
        sz_str = format_size(sz)
        ovh_pts = {}
        for r in bench_rows:
            if int(r["file_size_bytes"]) == sz and r["op"] == "encrypt-chunked":
                chk = int(r["chunk_size_bytes"])
                ovh_pts.setdefault(chk, []).append(int(r["overhead_bytes"]))
        if ovh_pts:
            x_vals = sorted(ovh_pts.keys())
            y_vals = [int(statistics.median(ovh_pts[x])) for x in x_vals]
            x_labels_ovh = [format_size(x) for x in x_vals]
            ax.plot(x_labels_ovh, y_vals, marker="o", label=f"{sz_str} Container Overhead")

    ax.set_title("Ciphertext Overhead vs Chunk Size")
    ax.set_xlabel("Chunk Size")
    ax.set_ylabel("Overhead (Bytes)")
    ax.grid(True, linestyle=":", alpha=0.6)
    ax.legend()
    fig.tight_layout()
    p3 = out_dir / "overhead_vs_chunk.png"
    fig.savefig(p3, dpi=150)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Main Campaign Orchestrator
# ---------------------------------------------------------------------------


def append_csv_row(csv_path: Path, row: dict) -> None:
    """Append one record to results.csv with per-row flush and fsync."""
    write_header = not csv_path.exists()
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        if write_header:
            writer.writeheader()
        writer.writerow(row)
        f.flush()
        os.fsync(f.fileno())


def read_existing_csv(csv_path: Path) -> tuple[set[tuple[str, int, int, int, str]], list[dict]]:
    """Read existing results.csv rows for resuming."""
    seen: set[tuple[str, int, int, int, str]] = set()
    records: list[dict] = []
    if not csv_path.exists():
        return seen, records

    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            records.append(r)
            try:
                key = (
                    r["op"],
                    int(r["file_size_bytes"]),
                    int(r["chunk_size_bytes"]),
                    int(r["trial"]),
                    r["phase"],
                )
                seen.add(key)
            except (ValueError, KeyError):
                continue
    return seen, records


def run_worker_subproc(
    op: str,
    source: Path,
    dest: Path,
    chunk_size: int,
) -> dict:
    """Launch worker in its own subprocess and pass password on stdin."""
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker",
        op,
        "--source",
        str(source),
        "--dest",
        str(dest),
        "--chunk-size",
        str(chunk_size),
    ]

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stdout_txt, stderr_txt = proc.communicate(
        input=BENCHMARK_PASSWORD.decode("utf-8") + "\n"
    )

    if proc.returncode != 0 and not stdout_txt.strip():
        return {
            "status": "failed",
            "error": stderr_txt.strip() or f"Subprocess exited with code {proc.returncode}",
            "kdf_seconds": 0.0,
            "elapsed_seconds": 0.0,
            "data_seconds": 0.0,
            "throughput_mib_s": 0.0,
            "gross_throughput_mib_s": 0.0,
            "peak_rss_bytes": 0,
            "peak_rss_mib": 0.0,
            "cpu_seconds": 0.0,
            "cpu_percent": 0.0,
            "container_size_bytes": 0,
            "overhead_bytes": 0,
            "sha256": "",
        }

    try:
        return json.loads(stdout_txt.strip())
    except json.JSONDecodeError as err:
        return {
            "status": "failed",
            "error": f"Invalid JSON output: {stdout_txt.strip()[:200]} ({err})",
            "kdf_seconds": 0.0,
            "elapsed_seconds": 0.0,
            "data_seconds": 0.0,
            "throughput_mib_s": 0.0,
            "gross_throughput_mib_s": 0.0,
            "peak_rss_bytes": 0,
            "peak_rss_mib": 0.0,
            "cpu_seconds": 0.0,
            "cpu_percent": 0.0,
            "container_size_bytes": 0,
            "overhead_bytes": 0,
            "sha256": "",
        }


def generate_input_file(path: Path, size_bytes: int) -> str:
    """Generate plaintext input file once using 1 MiB os.urandom blocks and return its SHA-256."""
    path.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    block_size = 1024 * 1024
    written = 0

    with open(path, "wb") as f:
        while written < size_bytes:
            to_write = min(block_size, size_bytes - written)
            chunk = os.urandom(to_write)
            f.write(chunk)
            h.update(chunk)
            written += len(chunk)

    return h.hexdigest()


def main() -> None:
    # If invoked with --worker, branch into worker mode immediately
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        run_worker()
        return

    parser = argparse.ArgumentParser(description="SecureStream benchmark campaign runner")
    parser.add_argument("--sizes", default="100MB,500MB,1GB,2GB,5GB")
    parser.add_argument("--chunks", default="256KB,1MB,4MB,8MB,16MB")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--out", default="benchmarks/results")
    parser.add_argument("--work", default="bench_data")
    parser.add_argument("--allow-baseline-2gb", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--keep-data", action="store_true")
    parser.add_argument("--skip-baseline-above", default="1GB")
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()

    # Smoke test preset overrides
    if args.smoke:
        sizes = [parse_size("32MB")]
        chunks = [parse_size("1MB")]
        trials = 1
        warmup = 0 if "--warmup" not in sys.argv else args.warmup
    else:
        sizes = [parse_size(s) for s in args.sizes.split(",") if s.strip()]
        chunks = [parse_size(c) for c in args.chunks.split(",") if c.strip()]
        trials = args.trials
        warmup = args.warmup

    skip_baseline_above = (
        parse_size("2GB")
        if args.allow_baseline_2gb and args.skip_baseline_above == "1GB"
        else parse_size(args.skip_baseline_above)
    )

    out_dir = Path(args.out)
    work_dir = Path(args.work)
    results_csv = out_dir / "results.csv"

    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    # Collect and write machine environment info
    collect_machine_info(work_dir, out_dir)

    # Handle resume logic
    seen_keys: set[tuple[str, int, int, int, str]] = set()
    all_rows: list[dict] = []
    if args.resume:
        seen_keys, all_rows = read_existing_csv(results_csv)
    elif results_csv.exists():
        results_csv.unlink()

    # Pre-build trial phases: warmup trials followed by measured trials
    trial_plan: list[tuple[str, int]] = []
    for w in range(warmup):
        trial_plan.append(("warmup", w))
    for t in range(trials):
        trial_plan.append(("bench", t))

    total_rows = len(all_rows)
    ok_count = sum(1 for r in all_rows if r.get("status") == "ok")
    skipped_count = sum(1 for r in all_rows if r.get("status") in ("oom-skip", "disk-skip"))
    failed_count = sum(1 for r in all_rows if r.get("status") not in ("ok", "oom-skip", "disk-skip"))

    # Iterate through file sizes
    for size in sizes:
        # Preflight disk space verification: 2.4 * size + 512 MiB
        required_disk = int(2.4 * size + 512 * 1024 * 1024)
        available_disk = shutil.disk_usage(work_dir).free
        if available_disk < required_disk:
            # Emit disk-skip rows for all operations at this size
            for phase, trial_idx in trial_plan:
                for op in ("encrypt-baseline", "decrypt-baseline"):
                    key = (op, size, 0, trial_idx, phase)
                    if key not in seen_keys:
                        skip_row = {
                            "timestamp": datetime.now(UTC).isoformat(),
                            "op": op,
                            "phase": phase,
                            "file_size_bytes": size,
                            "chunk_size_bytes": 0,
                            "trial": trial_idx,
                            "status": "disk-skip",
                            "kdf_seconds": "",
                            "elapsed_seconds": "",
                            "data_seconds": "",
                            "throughput_mib_s": "",
                            "gross_throughput_mib_s": "",
                            "peak_rss_bytes": "",
                            "peak_rss_mib": "",
                            "cpu_seconds": "",
                            "cpu_percent": "",
                            "container_size_bytes": "",
                            "overhead_bytes": "",
                            "integrity_ok": "True",
                            "error": _disk_shortfall_reason(available_disk, required_disk),
                        }
                        append_csv_row(results_csv, skip_row)
                        all_rows.append(skip_row)
                        seen_keys.add(key)
                        total_rows += 1
                        skipped_count += 1

                for chunk in chunks:
                    for op in ("encrypt-chunked", "decrypt-chunked"):
                        key = (op, size, chunk, trial_idx, phase)
                        if key not in seen_keys:
                            skip_row = {
                                "timestamp": datetime.now(UTC).isoformat(),
                                "op": op,
                                "phase": phase,
                                "file_size_bytes": size,
                                "chunk_size_bytes": chunk,
                                "trial": trial_idx,
                                "status": "disk-skip",
                                "kdf_seconds": "",
                                "elapsed_seconds": "",
                                "data_seconds": "",
                                "throughput_mib_s": "",
                                "gross_throughput_mib_s": "",
                                "peak_rss_bytes": "",
                                "peak_rss_mib": "",
                                "cpu_seconds": "",
                                "cpu_percent": "",
                                "container_size_bytes": "",
                                "overhead_bytes": "",
                                "integrity_ok": "True",
                                "error": _disk_shortfall_reason(available_disk, required_disk),
                            }
                            append_csv_row(results_csv, skip_row)
                            all_rows.append(skip_row)
                            seen_keys.add(key)
                            total_rows += 1
                            skipped_count += 1
            continue

        # Generate single input file for this size
        plain_file = work_dir / f"bench_{size}.bin"
        input_sha256 = generate_input_file(plain_file, size)

        # Baseline runs (whole-file AES-GCM)
        if size > skip_baseline_above:
            # Skip baseline due to host memory constraints
            for phase, trial_idx in trial_plan:
                for op in ("encrypt-baseline", "decrypt-baseline"):
                    key = (op, size, 0, trial_idx, phase)
                    if key not in seen_keys:
                        skip_row = {
                            "timestamp": datetime.now(UTC).isoformat(),
                            "op": op,
                            "phase": phase,
                            "file_size_bytes": size,
                            "chunk_size_bytes": 0,
                            "trial": trial_idx,
                            "status": "oom-skip",
                            "kdf_seconds": "",
                            "elapsed_seconds": "",
                            "data_seconds": "",
                            "throughput_mib_s": "",
                            "gross_throughput_mib_s": "",
                            "peak_rss_bytes": "",
                            "peak_rss_mib": "",
                            "cpu_seconds": "",
                            "cpu_percent": "",
                            "container_size_bytes": "",
                            "overhead_bytes": "",
                            "integrity_ok": "True",
                            "error": _baseline_limit_reason(size, skip_baseline_above),
                        }
                        append_csv_row(results_csv, skip_row)
                        all_rows.append(skip_row)
                        seen_keys.add(key)
                        total_rows += 1
                        skipped_count += 1
        else:
            base_container = work_dir / f"container_baseline_{size}.sstb"
            base_recovered = work_dir / f"recovered_baseline_{size}.bin"

            for phase, trial_idx in trial_plan:
                # 1. Baseline Encrypt
                enc_key = ("encrypt-baseline", size, 0, trial_idx, phase)
                if enc_key not in seen_keys:
                    enc_res = run_worker_subproc(
                        "encrypt-baseline", plain_file, base_container, size
                    )
                    st = enc_res.get("status", "failed")
                    row = {
                        "timestamp": datetime.now(UTC).isoformat(),
                        "op": "encrypt-baseline",
                        "phase": phase,
                        "file_size_bytes": size,
                        "chunk_size_bytes": 0,
                        "trial": trial_idx,
                        "status": st,
                        "kdf_seconds": f"{enc_res.get('kdf_seconds', 0.0):.6f}",
                        "elapsed_seconds": f"{enc_res.get('elapsed_seconds', 0.0):.6f}",
                        "data_seconds": f"{enc_res.get('data_seconds', 0.0):.6f}",
                        "throughput_mib_s": f"{enc_res.get('throughput_mib_s', 0.0):.2f}",
                        "gross_throughput_mib_s": f"{enc_res.get('gross_throughput_mib_s', 0.0):.2f}",
                        "peak_rss_bytes": enc_res.get("peak_rss_bytes", 0),
                        "peak_rss_mib": f"{enc_res.get('peak_rss_mib', 0.0):.2f}",
                        "cpu_seconds": f"{enc_res.get('cpu_seconds', 0.0):.4f}",
                        "cpu_percent": f"{enc_res.get('cpu_percent', 0.0):.1f}",
                        "container_size_bytes": enc_res.get("container_size_bytes", 0),
                        "overhead_bytes": enc_res.get("overhead_bytes", 0),
                        "integrity_ok": "True",
                        "error": enc_res.get("error", ""),
                    }
                    append_csv_row(results_csv, row)
                    all_rows.append(row)
                    seen_keys.add(enc_key)
                    total_rows += 1
                    if st == "ok":
                        ok_count += 1
                    else:
                        failed_count += 1

                # 2. Baseline Decrypt
                dec_key = ("decrypt-baseline", size, 0, trial_idx, phase)
                if dec_key not in seen_keys:
                    dec_res = run_worker_subproc(
                        "decrypt-baseline", base_container, base_recovered, size
                    )
                    st = dec_res.get("status", "failed")
                    integrity_ok = dec_res.get("sha256") == input_sha256
                    if not integrity_ok and st == "ok":
                        st = "failed"
                        dec_res["error"] = "Digest mismatch after decrypt-baseline"

                    row = {
                        "timestamp": datetime.now(UTC).isoformat(),
                        "op": "decrypt-baseline",
                        "phase": phase,
                        "file_size_bytes": size,
                        "chunk_size_bytes": 0,
                        "trial": trial_idx,
                        "status": st,
                        "kdf_seconds": f"{dec_res.get('kdf_seconds', 0.0):.6f}",
                        "elapsed_seconds": f"{dec_res.get('elapsed_seconds', 0.0):.6f}",
                        "data_seconds": f"{dec_res.get('data_seconds', 0.0):.6f}",
                        "throughput_mib_s": f"{dec_res.get('throughput_mib_s', 0.0):.2f}",
                        "gross_throughput_mib_s": f"{dec_res.get('gross_throughput_mib_s', 0.0):.2f}",
                        "peak_rss_bytes": dec_res.get("peak_rss_bytes", 0),
                        "peak_rss_mib": f"{dec_res.get('peak_rss_mib', 0.0):.2f}",
                        "cpu_seconds": f"{dec_res.get('cpu_seconds', 0.0):.4f}",
                        "cpu_percent": f"{dec_res.get('cpu_percent', 0.0):.1f}",
                        "container_size_bytes": dec_res.get("container_size_bytes", 0),
                        "overhead_bytes": dec_res.get("overhead_bytes", 0),
                        "integrity_ok": str(integrity_ok),
                        "error": dec_res.get("error", ""),
                    }
                    append_csv_row(results_csv, row)
                    all_rows.append(row)
                    seen_keys.add(dec_key)
                    total_rows += 1
                    if st == "ok":
                        ok_count += 1
                    else:
                        failed_count += 1

                    if base_recovered.exists():
                        base_recovered.unlink()

                    if not integrity_ok:
                        print(f"FATAL: Baseline integrity check failed for size {size}!")
                        sys.exit(1)

            if not args.keep_data and base_container.exists():
                base_container.unlink()

        # Chunked Streaming runs
        for chunk in chunks:
            chunk_container = work_dir / f"container_chunked_{size}_{chunk}.secure"
            chunk_recovered = work_dir / f"recovered_chunked_{size}_{chunk}.bin"

            for phase, trial_idx in trial_plan:
                # 1. Chunked Encrypt
                enc_key = ("encrypt-chunked", size, chunk, trial_idx, phase)
                if enc_key not in seen_keys:
                    enc_res = run_worker_subproc(
                        "encrypt-chunked", plain_file, chunk_container, chunk
                    )
                    st = enc_res.get("status", "failed")
                    row = {
                        "timestamp": datetime.now(UTC).isoformat(),
                        "op": "encrypt-chunked",
                        "phase": phase,
                        "file_size_bytes": size,
                        "chunk_size_bytes": chunk,
                        "trial": trial_idx,
                        "status": st,
                        "kdf_seconds": f"{enc_res.get('kdf_seconds', 0.0):.6f}",
                        "elapsed_seconds": f"{enc_res.get('elapsed_seconds', 0.0):.6f}",
                        "data_seconds": f"{enc_res.get('data_seconds', 0.0):.6f}",
                        "throughput_mib_s": f"{enc_res.get('throughput_mib_s', 0.0):.2f}",
                        "gross_throughput_mib_s": f"{enc_res.get('gross_throughput_mib_s', 0.0):.2f}",
                        "peak_rss_bytes": enc_res.get("peak_rss_bytes", 0),
                        "peak_rss_mib": f"{enc_res.get('peak_rss_mib', 0.0):.2f}",
                        "cpu_seconds": f"{enc_res.get('cpu_seconds', 0.0):.4f}",
                        "cpu_percent": f"{enc_res.get('cpu_percent', 0.0):.1f}",
                        "container_size_bytes": enc_res.get("container_size_bytes", 0),
                        "overhead_bytes": enc_res.get("overhead_bytes", 0),
                        "integrity_ok": "True",
                        "error": enc_res.get("error", ""),
                    }
                    append_csv_row(results_csv, row)
                    all_rows.append(row)
                    seen_keys.add(enc_key)
                    total_rows += 1
                    if st == "ok":
                        ok_count += 1
                    else:
                        failed_count += 1

                # 2. Chunked Decrypt
                dec_key = ("decrypt-chunked", size, chunk, trial_idx, phase)
                if dec_key not in seen_keys:
                    dec_res = run_worker_subproc(
                        "decrypt-chunked", chunk_container, chunk_recovered, chunk
                    )
                    st = dec_res.get("status", "failed")
                    integrity_ok = dec_res.get("sha256") == input_sha256
                    if not integrity_ok and st == "ok":
                        st = "failed"
                        dec_res["error"] = "Digest mismatch after decrypt-chunked"

                    row = {
                        "timestamp": datetime.now(UTC).isoformat(),
                        "op": "decrypt-chunked",
                        "phase": phase,
                        "file_size_bytes": size,
                        "chunk_size_bytes": chunk,
                        "trial": trial_idx,
                        "status": st,
                        "kdf_seconds": f"{dec_res.get('kdf_seconds', 0.0):.6f}",
                        "elapsed_seconds": f"{dec_res.get('elapsed_seconds', 0.0):.6f}",
                        "data_seconds": f"{dec_res.get('data_seconds', 0.0):.6f}",
                        "throughput_mib_s": f"{dec_res.get('throughput_mib_s', 0.0):.2f}",
                        "gross_throughput_mib_s": f"{dec_res.get('gross_throughput_mib_s', 0.0):.2f}",
                        "peak_rss_bytes": dec_res.get("peak_rss_bytes", 0),
                        "peak_rss_mib": f"{dec_res.get('peak_rss_mib', 0.0):.2f}",
                        "cpu_seconds": f"{dec_res.get('cpu_seconds', 0.0):.4f}",
                        "cpu_percent": f"{dec_res.get('cpu_percent', 0.0):.1f}",
                        "container_size_bytes": dec_res.get("container_size_bytes", 0),
                        "overhead_bytes": dec_res.get("overhead_bytes", 0),
                        "integrity_ok": str(integrity_ok),
                        "error": dec_res.get("error", ""),
                    }
                    append_csv_row(results_csv, row)
                    all_rows.append(row)
                    seen_keys.add(dec_key)
                    total_rows += 1
                    if st == "ok":
                        ok_count += 1
                    else:
                        failed_count += 1

                    if chunk_recovered.exists():
                        chunk_recovered.unlink()

                    if not integrity_ok:
                        print(f"FATAL: Chunked integrity check failed for size {size}, chunk {chunk}!")
                        sys.exit(1)

            if not args.keep_data and chunk_container.exists():
                chunk_container.unlink()

        # Delete plaintext input file after finishing all runs for this size
        if not args.keep_data and plain_file.exists():
            plain_file.unlink()

    # Post-campaign Reporting
    render_summary_tables(all_rows)
    generate_plots(all_rows, out_dir)

    # Print artifact paths
    print(f"Results CSV: {results_csv.resolve()}")
    print(f"Machine metadata: {(out_dir / 'machine.json').resolve()}")
    print(f"Plots: {(out_dir / 'throughput_vs_chunk.png').resolve()}")
    print(f"       {(out_dir / 'peak_rss_vs_size.png').resolve()}")
    print(f"       {(out_dir / 'overhead_vs_chunk.png').resolve()}")

    # Final summary status line
    print(
        f"CAMPAIGN COMPLETE rows={total_rows} ok={ok_count} skipped={skipped_count} failed={failed_count}"
    )

    sys.exit(0 if failed_count == 0 else 1)


if __name__ == "__main__":
    main()
