#!/usr/bin/env python3
"""Regenerate the submission deck's cycle captures from one genuine SecureStream run.

Every PNG in ``docs/deck/assets/cycle/`` is produced here, from the real code paths the CLI
uses — ``run_encrypt``, ``run_send``, ``run_receive`` and ``run_decrypt`` from
``securestream.terminal.interface`` — captured through a recording Rich console at 96 columns.
Nothing is mocked: the container is real, the transfer is a real TCP transfer over loopback,
the digests are computed from the files on disk, and the tamper case is a real byte flip that
the real decryptor rejects.

How a capture becomes a PNG:

1. the real function renders into a ``Console(record=True, force_terminal=True)`` writing to a
   string buffer (nothing touches the terminal);
2. ``Console.export_svg()`` turns those recorded segments into the same SVG a terminal would
   draw — the ``@font-face`` CDN reference is stripped so the file renders offline;
3. headless Chrome rasterises the SVG at 2x, because the deck must not depend on a browser
   extension or a screenshot tool being installed;
4. Pillow trims the uniform border and adds padding so the panel sits nicely inside a slide.

Usage:
    py tools/capture_cycle.py [--keep-svg] [--quiet]
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import random
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from PIL import Image, ImageChops
from rich.console import Console
from rich.terminal_theme import SVG_EXPORT_THEME

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "docs" / "deck" / "assets" / "cycle"
WORK = ROOT / ".render" / "cycle"

sys.path.insert(0, str(ROOT))

from securestream.core.errors import AuthError, NetworkError  # noqa: E402
from securestream.crypto.container import HEADER_LEN, Header  # noqa: E402
from securestream.terminal.interface import (  # noqa: E402
    print_error_panel,
    run_decrypt,
    run_encrypt,
    run_receive,
    run_send,
)

#: The single artefact this cycle moves. 24 MiB is big enough to show chunking (24 records at
#: the 1 MiB default) and small enough that the whole cycle runs in a few seconds.
SUBJECT = "Annual-Report.pdf"
SUBJECT_BYTES = 24 << 20
CHUNK_SIZE = 1 << 20
PASSWORD = "field-notes-2019-lantern"
COLUMNS = 96

CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]

FACTS: dict[str, object] = {}


# --------------------------------------------------------------------------- rendering


class CaptureConsole(Console):
    """A recording console that can answer a prompt and snapshot itself at that moment.

    ``make_approver`` asks ``console.input(...)``, so interception here is what lets slide 8
    show the offer panel *and* the approval prompt exactly as a user sees them, while the
    transfer that follows is snapshotted separately in :meth:`on_input`.
    """

    def __init__(self, *, answers: list[str] | None = None, on_input: Callable[[], None] | None = None) -> None:
        super().__init__(
            file=io.StringIO(),
            record=True,
            force_terminal=True,
            width=COLUMNS,
            color_system="truecolor",
            highlight=False,
            legacy_windows=False,
            emoji=False,
        )
        self._answers = list(answers or [])
        self._on_input = on_input

    def input(
        self,
        prompt: object = "",
        *,
        markup: bool = True,
        emoji: bool = True,
        password: bool = False,
        stream: object = None,
    ) -> str:
        self.print(prompt, markup=markup, emoji=emoji, end="")
        answer = self._answers.pop(0) if self._answers else ""
        self.print(answer)
        if self._on_input is not None:
            self._on_input()
        return answer


def _svg_text(console: Console, title: str) -> str:
    """Export recorded segments as SVG with a fully local font stack.

    ``title`` is empty for every capture: the deck draws its own window chrome, and a second
    title bar from Rich would sit directly under it.
    """
    svg = console.export_svg(title=title, theme=SVG_EXPORT_THEME)
    svg = re.sub(r"@font-face \{.*?\}\s*\n", "", svg, flags=re.DOTALL)
    return svg.replace(
        "font-family: Fira Code, monospace;",
        'font-family: "Cascadia Mono", "Cascadia Code", Consolas, "DejaVu Sans Mono", monospace;',
    )


def _chrome() -> str:
    for candidate in CHROME_CANDIDATES:
        if Path(candidate).is_file():
            return candidate
    raise SystemExit("no Chrome or Edge binary found for SVG rasterisation")


def _rasterise(svg_path: Path, png_path: Path) -> float:
    """Render an SVG to a 2x PNG with a headless browser, returning its chrome height."""
    svg = svg_path.read_text(encoding="utf-8")
    box = re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', svg)
    if box is None:
        raise SystemExit(f"unexpected SVG header in {svg_path}")
    width = math.ceil(float(box.group(1)))
    height = math.ceil(float(box.group(2)))
    # Rich draws a little window chrome (three dots) above the text. The deck supplies its own
    # frame, so the offset of the text group is exactly how much to crop away.
    translate = re.search(r'<g transform="translate\([\d.]+, ([\d.]+)\)"', svg)
    chrome = float(translate.group(1)) if translate else 0.0

    profile = WORK / "chrome-profile"
    profile.mkdir(parents=True, exist_ok=True)
    argv = [
        _chrome(),
        "--headless=new",
        "--disable-gpu",
        "--hide-scrollbars",
        "--no-first-run",
        "--no-default-browser-check",
        f"--user-data-dir={profile}",
        "--force-device-scale-factor=2",
        f"--window-size={width},{height}",
        f"--screenshot={png_path}",
        svg_path.as_uri(),
    ]
    result = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if not png_path.is_file():
        raise SystemExit(f"rasterisation failed for {svg_path.name}: {result.stderr[-400:]}")
    return chrome


def _trim(png_path: Path, chrome: float = 0.0, pad: int = 28) -> None:
    """Drop the browser's blank border and Rich's window chrome, then re-pad evenly."""
    with Image.open(png_path) as image:
        image = image.convert("RGB")
        if chrome:
            image = image.crop((0, int(chrome * 2), image.width, image.height))
        background = image.getpixel((0, 0))
        difference = ImageChops.difference(image, Image.new("RGB", image.size, background))
        bbox = difference.getbbox()
        if bbox is None:  # a blank frame would mean an empty capture; keep it visible
            return
        left = max(bbox[0] - pad, 0)
        top = max(bbox[1] - pad, 0)
        right = min(bbox[2] + pad, image.width)
        bottom = min(bbox[3] + pad, image.height)
        image.crop((left, top, right, bottom)).save(png_path, "PNG", optimize=True)


def save(console: Console, name: str, *, keep_svg: bool) -> Path:
    """Export the console's recorded output so far, then clear it."""
    ASSETS.mkdir(parents=True, exist_ok=True)
    svg_path = WORK / f"{name}.svg"
    png_path = ASSETS / f"{name}.png"
    svg_path.write_text(_svg_text(console, ""), encoding="utf-8")
    chrome = _rasterise(svg_path, png_path)
    _trim(png_path, chrome)
    if not keep_svg:
        svg_path.unlink(missing_ok=True)
    return png_path


# --------------------------------------------------------------------------- fixtures


def _deterministic_file(path: Path, size: int) -> Path:
    if path.is_file() and path.stat().st_size == size:
        return path
    blob = random.Random(20260501).randbytes(size)
    path.write_bytes(blob)
    return path


def _stdin_with(text: str):
    """Feed a password line to the real ``read_password`` without a terminal."""

    class _Patch:
        def __enter__(self) -> None:
            self._real = sys.stdin
            sys.stdin = io.StringIO(text + "\n")

        def __exit__(self, *_exc: object) -> None:
            sys.stdin = self._real

    return _Patch()


def _free_port() -> int:
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _run(argv: list[str]) -> str:
    return subprocess.run(argv, capture_output=True, text=True, cwd=str(ROOT), timeout=300).stdout.strip()


# --------------------------------------------------------------------------- the cycle


def capture_environment(keep_svg: bool) -> None:
    console = CaptureConsole()
    console.print("[bold]$ py -V[/bold]")
    console.print(_run([sys.executable, "-V"]))
    console.print("[bold]$ py -m securestream --version[/bold]")
    console.print(_run([sys.executable, "-m", "securestream", "--version"]))
    version = _run([sys.executable, "-m", "pip", "show", "securestream"])
    for line in version.splitlines():
        if line.startswith(("Name:", "Version:")):
            console.print(line)
    console.print("[bold]$ python -c \"import cryptography; print('AES-256-GCM:', cryptography.__version__)\"[/bold]")
    import cryptography

    console.print(f"AES-256-GCM: {cryptography.__version__}")
    print(f"capture: {save(console, '01-environment', keep_svg=keep_svg).name}")


def capture_gate(keep_svg: bool) -> None:
    console = CaptureConsole()
    console.print("[bold]$ py -m pytest -m critical -q[/bold]")
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-m", "critical", "-q"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=900,
    )
    tail = [line for line in result.stdout.splitlines() if line.strip()]
    for line in tail:
        console.print(line.rstrip(), markup=False)
    console.print(f"exit code: {result.returncode}")
    print(f"capture: {save(console, '02-gate', keep_svg=keep_svg).name}")


def capture_encrypt(source: Path, container: Path, keep_svg: bool) -> None:
    console = CaptureConsole()
    console.print(f"[bold]$ securestream encrypt {SUBJECT} --chunk-size 1M[/bold]")
    with _stdin_with(PASSWORD):
        result = run_encrypt(source, container, CHUNK_SIZE, True, False, console)
    FACTS["plaintext_bytes"] = result.plaintext_size
    FACTS["container_bytes"] = result.container_size
    FACTS["chunk_count"] = result.chunk_count
    print(f"capture: {save(console, '03-encrypt', keep_svg=keep_svg).name}")


def capture_container(container: Path, keep_svg: bool) -> None:
    data = container.read_bytes()
    header = Header.parse(data[:HEADER_LEN])
    record = header.chunk_size + 16
    console = CaptureConsole()
    console.print(f"[bold]$ securestream … header of {SUBJECT}.secure[/bold]  ({len(data):,} bytes total)")
    for offset in range(0, HEADER_LEN, 16):
        block = data[offset : offset + 16]
        hexes = " ".join(f"{byte:02x}" for byte in block)
        ascii_view = "".join(chr(b) if 32 <= b < 127 else "." for b in block)
        console.print(f"{offset:04x}  {hexes:<47}  {ascii_view}", markup=False)
    console.print()
    console.print(f"magic            {data[:4]!r}")
    console.print(f"original_size    {header.original_size:,} bytes ({header.original_size / (1 << 20):.1f} MiB)")
    console.print(f"chunk_size       {header.chunk_size:,} bytes")
    console.print(f"chunk_count      {header.chunk_count:,}")
    console.print(f"kdf              argon2id {header.kdf.memory_kib} KiB / t={header.kdf.time_cost} / p={header.kdf.parallelism}")
    console.print(f"salt             {header.salt.hex()}")
    console.print(f"nonce_prefix     {header.nonce_prefix.hex()}")
    console.print(f"wrapped_dek      {len(header.wrapped_dek)} bytes")
    console.print()
    console.print(
        f"size check       {HEADER_LEN} header + {header.chunk_count} x ({header.chunk_size:,} + 16) "
        f"= {HEADER_LEN + header.chunk_count * record:,} bytes",
        markup=False,
    )
    console.print(f"records sized as {record:,} bytes; every one carries its own GCM tag", markup=False)
    print(f"capture: {save(console, '04-container', keep_svg=keep_svg).name}")


def capture_transfer(container: Path, incoming: Path, keep_svg: bool) -> Path:
    """Run the real receiver and sender against each other over loopback."""
    port = _free_port()
    received: dict[str, object] = {}

    def snapshot_offer() -> None:
        print(f"capture: {save(receiver_console, '05-offer', keep_svg=keep_svg).name}")

    receiver_console = CaptureConsole(answers=["y"], on_input=snapshot_offer)

    def receive() -> None:
        try:
            received["result"] = run_receive("127.0.0.1", port, incoming, False, receiver_console)
        except BaseException as err:  # noqa: BLE001 - surfaced after the join
            received["error"] = err

    receiver_console.print(f"[bold]$ securestream receive --port {port} --out ./incoming[/bold]")
    thread = threading.Thread(target=receive, daemon=True)
    thread.start()

    sender_console = CaptureConsole()
    sender_console.print(f"[bold]$ securestream send {SUBJECT}.secure 127.0.0.1 {port}[/bold]")
    sent = None
    last: Exception | None = None
    for _ in range(200):  # the receiver binds asynchronously; retry the honest way
        try:
            sent = run_send(container, "127.0.0.1", port, sender_console)
            break
        except NetworkError as err:
            last = err
            time.sleep(0.05)
    if sent is None:
        raise SystemExit(f"sender never reached the receiver: {last}")
    print(f"capture: {save(sender_console, '06-send', keep_svg=keep_svg).name}")

    thread.join(timeout=60)
    if "error" in received:
        raise SystemExit(f"receiver failed: {received['error']}")
    print(f"capture: {save(receiver_console, '07-receive', keep_svg=keep_svg).name}")

    result = received["result"]
    FACTS["sent_sha256"] = sent.sha256  # type: ignore[union-attr]
    FACTS["received_bytes"] = getattr(result, "bytes_received", 0)
    FACTS["received_path"] = str(getattr(result, "path", ""))
    return Path(getattr(result, "path"))


def capture_decrypt(received: Path, recovered: Path, keep_svg: bool) -> None:
    console = CaptureConsole()
    console.print(f"[bold]$ securestream decrypt incoming/{received.name} -o {SUBJECT}[/bold]")
    with _stdin_with(PASSWORD):
        result = run_decrypt(received, recovered, True, False, console)
    original = WORK / SUBJECT
    left, right = _sha256(original), _sha256(recovered)
    FACTS["original_sha256"] = left
    FACTS["recovered_sha256"] = right
    FACTS["digests_match"] = left == right
    console.print()
    console.print(f"[bold]$ sha256sum {SUBJECT}[/bold]                 (sender)")
    console.print(f"{left}  {SUBJECT}", markup=False)
    console.print("[bold]$ sha256sum incoming-decrypted copy[/bold]     (receiver)")
    console.print(f"{right}  {SUBJECT}", markup=False)
    console.print(f"identical: {result.plaintext_size == original.stat().st_size and left == right}", markup=False)
    print(f"capture: {save(console, '08-decrypt', keep_svg=keep_svg).name}")


def capture_tamper(container: Path, keep_svg: bool) -> None:
    tampered = WORK / "tampered.secure"
    blob = bytearray(container.read_bytes())
    blob[HEADER_LEN + 4096] ^= 0x01  # one bit inside record 0's ciphertext
    tampered.write_bytes(bytes(blob))
    out = WORK / "tampered.out"

    console = CaptureConsole()
    console.print(f"[bold]$ python -c \"flip one bit of {SUBJECT}.secure\"[/bold]")
    console.print(f"byte {HEADER_LEN + 4096:,} (record 0, ciphertext) flipped; size unchanged", markup=False)
    console.print(f"[bold]$ securestream decrypt tampered.secure -o tampered.out[/bold]")
    exit_code = 0
    try:
        with _stdin_with(PASSWORD):
            run_decrypt(tampered, out, True, False, console)
    except AuthError as err:
        exit_code = err.exit_code
        FACTS["tamper_chunk_index"] = err.chunk_index
        print_error_panel(err, console)
    except Exception as err:  # noqa: BLE001 - any other failure must still be shown
        exit_code = getattr(err, "exit_code", 1)
        print_error_panel(err, console)

    leftovers = sorted(p.name for p in WORK.glob("tampered.out*"))
    console.print()
    console.print("[bold]$ ls tampered.out*[/bold]")
    console.print(", ".join(leftovers) if leftovers else "(no output file, no .part leftover)", markup=False)
    console.print(f"exit code: {exit_code}", markup=False)
    FACTS["tamper_exit_code"] = exit_code
    print(f"capture: {save(console, '09-tamper', keep_svg=keep_svg).name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Regenerate the deck's cycle captures.")
    parser.add_argument("--keep-svg", action="store_true", help="Keep the intermediate SVGs in .render/cycle/")
    parser.add_argument("--quiet", action="store_true", help="Suppress the per-frame summary")
    args = parser.parse_args(argv)

    WORK.mkdir(parents=True, exist_ok=True)
    ASSETS.mkdir(parents=True, exist_ok=True)
    # Run the cycle from the scratch directory so the captured panels show short, readable
    # relative paths instead of the author's absolute checkout path.
    os.chdir(WORK)
    for stale in [*Path(".").glob("*.secure"), *Path("incoming").glob("*"), *Path(".").glob("tampered.out*")]:
        if stale.is_file():
            stale.unlink()
    source = _deterministic_file(Path(SUBJECT), SUBJECT_BYTES)
    container = Path(f"{SUBJECT}.secure")
    incoming = Path("incoming")
    incoming.mkdir(exist_ok=True)
    recovered = incoming / SUBJECT

    capture_environment(args.keep_svg)
    capture_gate(args.keep_svg)
    capture_encrypt(source, container, args.keep_svg)
    capture_container(container, args.keep_svg)
    received = capture_transfer(container, incoming, args.keep_svg)
    capture_decrypt(received, recovered, args.keep_svg)
    capture_tamper(container, args.keep_svg)

    FACTS["subject"] = SUBJECT
    FACTS["subject_bytes"] = SUBJECT_BYTES
    FACTS["chunk_size"] = CHUNK_SIZE
    facts_path = ASSETS.parent / "facts.json"
    facts_path.write_text(json.dumps(FACTS, indent=2) + "\n", encoding="utf-8")
    if not args.quiet:
        print(f"\nfacts written to {facts_path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
