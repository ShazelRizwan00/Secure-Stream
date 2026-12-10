"""Terminal interface and CLI dispatcher for SecureStream.

Why this module exists and architecture:
=========================================
SecureStream isolates cryptographic core primitives from presentation concerns.
This module provides the complete user-facing command-line surface:
1. Subcommand dispatch for 'encrypt' and 'decrypt' using standard library argparse.
2. Interactive terminal menu with dynamic numbering driven by an extensible ActionRegistry.
3. Strict exit code mapping (0 success, 2 crypto/format, 3 network, 4 usage, 130 interrupt).
4. Security-critical password handling: zeroing mutable bytearrays, double confirmation for
   encryption, refusing interactive prompts on pipes unless --password-stdin is declared.
5. Retro cybersecurity terminal aesthetic via Rich panels, tables, and progress without
   timing-distorting animations, falling back to 10% rate-limited plain-text lines under pipes.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from rich.console import Console
from rich.progress import TaskID
from rich.text import Text

from securestream import __version__
from securestream.core import (
    Phase,
    ProgressEvent,
    ProgressSink,
    Rejected,
    SecureStreamError,
    UsageError,
    peak_rss,
)
from securestream.crypto.container import DEFAULT_CHUNK_SIZE
from securestream.crypto.decrypt import DecryptResult, decrypt_file
from securestream.crypto.encrypt import EncryptResult, encrypt_file
from securestream.crypto.key_manager import zero
from securestream.network.receiver import Offer, ReceiveResult, receive_once
from securestream.network.sender import SendResult, send_file
from securestream.terminal.formatting import format_size
from securestream.terminal.theme import (
    UIMode,
    detect_mode,
    make_progress,
    render_banner,
    render_error_panel,
    render_menu,
    render_splash,
    render_stats_panel,
)

__all__ = [
    "ActionRegistry", "MenuEntry", "MenuHandler", "build_parser", "create_default_registry",
    "default_decrypt_path", "format_size", "main", "parse_chunk_size", "print_decrypt_panel",
    "print_encrypt_panel", "print_error_panel", "print_receive_panel", "print_send_panel",
    "progress_reporter", "read_password", "run_decrypt", "run_encrypt", "run_menu",
    "run_receive", "run_send",
]


def is_tty(stream: object = sys.stdin) -> bool:
    """Return whether stream is connected to an interactive TTY."""
    try:
        if not getattr(stream, "isatty", lambda: False)():
            return False
        if sys.platform == "win32":
            import ctypes
            import msvcrt
            fn = getattr(stream, "fileno", None)
            if fn is None:
                return False
            m = ctypes.c_ulong()
            return bool(ctypes.windll.kernel32.GetConsoleMode(msvcrt.get_osfhandle(fn()), ctypes.byref(m)))
        return True
    except Exception:
        return False


#: Set by :func:`main` from the global ``--plain`` flag. The CLI is single-threaded, and
#: every render helper resolves its mode through :func:`_mode`, so one module flag keeps
#: the public helper signatures (and the tests that call them) unchanged.
_FORCED_PLAIN = False


def _mode(console: Console) -> UIMode:
    """Resolve presentation capabilities for this console and the global plain flag."""
    return detect_mode(console, plain=_FORCED_PLAIN)


def parse_chunk_size(spec: str | int) -> int:
    """Parse chunk size specification into bytes (rejecting non-powers of 2 in 4096..16 MiB)."""
    if isinstance(spec, int):
        val = spec
    else:
        s = spec.strip().lower()
        if not s:
            raise UsageError("chunk size specification cannot be empty")
        mult = 1
        for suf, m in (("mib", 1048576), ("mb", 1048576), ("m", 1048576),
                       ("kib", 1024), ("kb", 1024), ("k", 1024), ("b", 1)):
            if s.endswith(suf):
                s = s[: -len(suf)]
                mult = m
                break
        try:
            val = int(s.strip()) * mult
        except ValueError:
            raise UsageError(
                f"invalid chunk size '{spec}': must be a power of two within 4096..16 MiB "
                "(4096 to 16777216 bytes)"
            ) from None

    if val < 4096 or val > 16 * 1024 * 1024 or (val & (val - 1)) != 0:
        raise UsageError(
            f"invalid chunk size '{spec}': must be a power of two within 4096..16 MiB "
            "(4096 to 16777216 bytes)"
        )
    return val


def default_decrypt_path(container: Path | str) -> Path:
    """Default output path for container: strips trailing .secure, else appends .out."""
    s = str(container)
    return Path(s[: -len(".secure")] if s.endswith(".secure") else s + ".out")


def read_password(*, password_stdin: bool, confirm: bool) -> bytearray:
    """Read password into a mutable bytearray buffer."""
    if password_stdin:
        line = sys.stdin.readline()
        if not line:
            raise UsageError("no password provided on standard input")
        if line.endswith("\r\n"):
            line = line[:-2]
        elif line.endswith("\n") or line.endswith("\r"):
            line = line[:-1]
        if not line:
            raise UsageError("password cannot be empty")
        return bytearray(line.encode("utf-8"))

    if not is_tty(sys.stdin):
        raise UsageError("standard input is not a TTY; use --password-stdin to provide password")

    import getpass

    p1 = getpass.getpass("Enter password: ")
    if not p1:
        raise UsageError("password cannot be empty")
    if confirm:
        p2 = getpass.getpass("Confirm password: ")
        if p1 != p2:
            raise UsageError("passwords do not match")
    return bytearray(p1.encode("utf-8"))


#: Sample the (relatively expensive) peak-RSS counter every N progress events.
#: ``peak_rss()`` measured 21.7 us per call and allocates a ``psutil`` object each time on
#: Windows; per-event sampling cost ~0.11 s of pure measurement on a 5120-chunk file.
_PEAK_SAMPLE_EVERY = 32


@contextmanager
def progress_reporter(
    console: Console, *, is_tty: bool, mode: UIMode | None = None
) -> Iterator[ProgressSink]:
    """Yield a ProgressSink for an interactive display or rate-limited plain lines."""
    resolved = mode or _mode(console)
    if not (is_tty and resolved.elaborate):
        last_ten_pct, saw_kdf = -1, False

        def non_tty_sink(event: ProgressEvent) -> None:
            nonlocal last_ten_pct, saw_kdf
            if event.phase == Phase.KDF and not saw_kdf:
                saw_kdf = True
                console.print("[kdf] deriving key...", markup=False)
            elif event.phase in (Phase.ENCRYPT, Phase.DECRYPT, Phase.SEND, Phase.RECEIVE):
                total = event.total or 0
                pct = int(event.fraction * 100) if event.fraction is not None else (100 if event.done >= total else 0)
                ten_pct = pct // 10
                if ten_pct > last_ten_pct and ten_pct > 0:
                    last_ten_pct = ten_pct
                    console.print(
                        f"[{event.phase.value}] {ten_pct * 10}% ({format_size(event.done)} / {format_size(total)})",
                        markup=False,
                    )

        yield non_tty_sink
    else:
        labels = {
            Phase.ENCRYPT: "ENCRYPTING",
            Phase.DECRYPT: "DECRYPTING",
            Phase.SEND: "SENDING",
            Phase.RECEIVE: "RECEIVING",
        }
        progress = make_progress(console, resolved)
        started = False
        kdf_task: TaskID | None = None
        main_task: TaskID | None = None
        chunks = 0
        peak_text = format_size(peak_rss())

        def ensure_started() -> None:
            nonlocal started
            if not started:
                progress.start()
                started = True

        def tty_sink(event: ProgressEvent) -> None:
            nonlocal kdf_task, main_task, chunks, peak_text
            if event.phase == Phase.KDF and kdf_task is None:
                ensure_started()
                peak_text = format_size(peak_rss())
                kdf_task = progress.add_task("deriving key", total=None, chunks=0, peak=peak_text)
                return
            if event.phase not in labels:
                return
            if kdf_task is not None:
                progress.remove_task(kdf_task)
                kdf_task = None
            chunks += 1
            if chunks % _PEAK_SAMPLE_EVERY == 1:
                peak_text = format_size(peak_rss())
            fields = {"chunks": chunks, "peak": peak_text}
            if main_task is None:
                ensure_started()
                main_task = progress.add_task(
                    labels[event.phase], total=event.total or 0, completed=event.done, **fields
                )
            else:
                progress.update(main_task, completed=event.done, **fields)

        try:
            yield tty_sink
        finally:
            if started:
                progress.stop()


def _throughput_mib_s(size_bytes: int, elapsed: float) -> float:
    return (size_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0


def print_encrypt_panel(r: EncryptResult, console: Console, mode: UIMode | None = None) -> None:
    """Print the completion panel for encryption."""
    render_stats_panel(
        console,
        "ENCRYPTION COMPLETE",
        [
            ("Source", str(r.source)),
            ("Destination", str(r.destination)),
            ("Plaintext size", format_size(r.plaintext_size)),
            ("Container size", format_size(r.container_size)),
            ("Chunk size", format_size(r.chunk_size)),
            ("Chunk count", f"{r.chunk_count:,}"),
            ("Elapsed", f"{r.elapsed_seconds:.3f} s"),
            ("Throughput", f"{_throughput_mib_s(r.plaintext_size, r.elapsed_seconds):.2f} MiB/s"),
            ("Peak RSS", format_size(peak_rss())),
        ],
        mode or _mode(console),
    )


def print_decrypt_panel(r: DecryptResult, console: Console, mode: UIMode | None = None) -> None:
    """Print the completion panel for decryption."""
    render_stats_panel(
        console,
        "DECRYPTION COMPLETE",
        [
            ("Container", str(r.source)),
            ("Output", str(r.destination)),
            ("Recovered size", format_size(r.plaintext_size)),
            ("Chunk count", f"{r.chunk_count:,}"),
            ("Elapsed", f"{r.elapsed_seconds:.3f} s"),
            ("Throughput", f"{_throughput_mib_s(r.plaintext_size, r.elapsed_seconds):.2f} MiB/s"),
            ("Peak RSS", format_size(peak_rss())),
        ],
        mode or _mode(console),
    )


def print_send_panel(r: SendResult, console: Console, mode: UIMode | None = None) -> None:
    """Print the completion panel for sending a file."""
    render_stats_panel(
        console,
        "TRANSFER COMPLETE",
        [
            ("Peer", f"{r.peer[0]}:{r.peer[1]}"),
            ("File", str(r.path)),
            ("Bytes sent", f"{r.bytes_sent:,} ({format_size(r.bytes_sent)})"),
            ("Elapsed", f"{r.elapsed_seconds:.3f} s"),
            ("Throughput", f"{_throughput_mib_s(r.bytes_sent, r.elapsed_seconds):.2f} MiB/s"),
        ],
        mode or _mode(console),
    )


def print_receive_panel(r: ReceiveResult, console: Console, mode: UIMode | None = None) -> None:
    """Print the completion panel for receiving a file."""
    short_hash = r.sha256[:16] + "..." if len(r.sha256) > 16 else r.sha256
    render_stats_panel(
        console,
        "TRANSFER RECEIVED",
        [
            ("Peer", f"{r.peer[0]}:{r.peer[1]}"),
            ("Saved path", str(r.path)),
            ("Bytes received", f"{r.bytes_received:,} ({format_size(r.bytes_received)})"),
            ("Elapsed", f"{r.elapsed_seconds:.3f} s"),
            ("Throughput", f"{_throughput_mib_s(r.bytes_received, r.elapsed_seconds):.2f} MiB/s"),
            ("SHA-256", short_hash),
        ],
        mode or _mode(console),
    )


def make_approver(auto_yes: bool, console: Console) -> Callable[[Offer], bool]:
    """Create an approval callback for incoming transfer offers."""
    def approve(offer: Offer) -> bool:
        if auto_yes:
            console.print("[yellow]Auto-accepting transfer (--yes declared: approval bypassed).[/yellow]")
            return True

        short_sha = offer.sha256[:16] + "..." if len(offer.sha256) > 16 else offer.sha256
        render_stats_panel(
            console,
            "INCOMING TRANSFER OFFER",
            [
                ("Peer address", f"{offer.peer[0]}:{offer.peer[1]}"),
                ("Offered name", offer.name),
                ("Total size", format_size(offer.size)),
                ("SHA-256", short_sha),
                ("Original size", format_size(offer.header.original_size)),
                ("Chunk size", format_size(offer.header.chunk_size)),
                ("Chunk count", f"{offer.header.chunk_count:,}"),
            ],
            _mode(console),
            tone="accent",
            glyph=False,
        )

        if is_tty(sys.stdin) and sys.platform != "win32":
            try:
                import termios
                termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
            except Exception:
                pass

        try:
            prompt = Text("Accept this transfer? [y/N]: ", style="bold yellow")
            ans = console.input(prompt).strip().lower()
        except EOFError:
            return False
        return ans in ("y", "yes")

    return approve


def run_send(file_path: Path, host: str, port: int, console: Console) -> SendResult:
    """Execute container file transfer to peer."""
    with progress_reporter(console, is_tty=is_tty(sys.stdout) and is_tty(sys.stdin)) as sink:
        result = send_file(host, port, file_path, progress=sink)
    print_send_panel(result, console)
    return result


def run_receive(
    bind: str, port: int, destination_dir: Path, auto_yes: bool, console: Console
) -> ReceiveResult | None:
    """Execute receiving a container file from peer."""
    approver = make_approver(auto_yes, console)
    console.print(Text(f"Listening on {bind}:{port} (saving to {destination_dir.resolve()})...", style="dim"))
    try:
        with progress_reporter(console, is_tty=is_tty(sys.stdout) and is_tty(sys.stdin)) as sink:
            result = receive_once(
                bind=bind,
                port=port,
                destination_dir=destination_dir,
                approve=approver,
                progress=sink,
            )
        print_receive_panel(result, console)
        return result
    except Rejected:
        console.print("[yellow]Transfer was declined.[/yellow]")
        return None


def print_error_panel(err: BaseException, console: Console, mode: UIMode | None = None) -> None:
    """Print a failure panel displaying error details without a traceback."""
    render_error_panel(console, err, mode or _mode(console))


def run_encrypt(
    source: Path,
    destination: Path,
    chunk_size: int,
    password_stdin: bool,
    overwrite: bool,
    console: Console,
    durable: bool = True,
) -> EncryptResult:
    """Execute file encryption, managing password buffers and UI progress."""
    pw: bytearray | None = None
    try:
        pw = read_password(password_stdin=password_stdin, confirm=True)
        with progress_reporter(console, is_tty=is_tty(sys.stdout) and is_tty(sys.stdin)) as sink:
            r = encrypt_file(
                source,
                destination,
                password=bytes(pw),
                chunk_size=chunk_size,
                overwrite=overwrite,
                progress=sink,
                durable=durable,
            )
        print_encrypt_panel(r, console)
        return r
    finally:
        if pw is not None:
            zero(pw)


def run_decrypt(
    source: Path,
    destination: Path,
    password_stdin: bool,
    overwrite: bool,
    console: Console,
    durable: bool = True,
) -> DecryptResult:
    """Execute file decryption, managing password buffers and UI progress."""
    pw: bytearray | None = None
    try:
        pw = read_password(password_stdin=password_stdin, confirm=False)
        with progress_reporter(console, is_tty=is_tty(sys.stdout) and is_tty(sys.stdin)) as sink:
            r = decrypt_file(
                source,
                destination,
                password=bytes(pw),
                overwrite=overwrite,
                progress=sink,
                durable=durable,
            )
        print_decrypt_panel(r, console)
        return r
    finally:
        if pw is not None:
            zero(pw)


MenuHandler = Callable[[Console], None]


@dataclass(frozen=True, slots=True)
class MenuEntry:
    """An action entry within the interactive menu."""

    title: str
    handler: MenuHandler


class ActionRegistry:
    """Registry of interactive menu actions allowing subsequent modules to add features."""

    def __init__(self) -> None:
        self._entries: list[MenuEntry] = []

    def register(self, title: str, handler: MenuHandler) -> None:
        """Register an action to be displayed in the interactive menu."""
        self._entries.append(MenuEntry(title=title, handler=handler))

    @property
    def entries(self) -> list[MenuEntry]:
        """Return registered entries in registration order."""
        return list(self._entries)


def _check_overwrite(dest: Path, console: Console) -> bool:
    if not dest.exists():
        return False
    prompt = Text(f"{dest} already exists. Overwrite? [y/N]: ", style="bold yellow")
    ans = console.input(prompt).strip().lower()
    if ans != "y":
        raise UsageError(f"{dest} already exists; refusing to overwrite")
    return True


def _handle_encrypt_menu(console: Console) -> None:
    src_str = console.input("[bold cyan]Source file path: [/bold cyan]").strip().strip('\'"')
    if not src_str:
        return
    source = Path(src_str)
    dest_prompt = Text(f"Destination file [{source}.secure]: ", style="bold cyan")
    dest_str = console.input(dest_prompt).strip().strip('\'"')
    destination = Path(dest_str) if dest_str else Path(f"{source}.secure")
    spec = console.input("[bold cyan]Chunk size [1M]: [/bold cyan]").strip()
    chunk_size = parse_chunk_size(spec) if spec else DEFAULT_CHUNK_SIZE
    run_encrypt(source, destination, chunk_size, False, _check_overwrite(destination, console), console)


def _handle_decrypt_menu(console: Console) -> None:
    src_str = console.input("[bold cyan]Container file path: [/bold cyan]").strip().strip('\'"')
    if not src_str:
        return
    source = Path(src_str)
    default_dest = default_decrypt_path(source)
    dest_prompt = Text(f"Destination file [{default_dest}]: ", style="bold cyan")
    dest_str = console.input(dest_prompt).strip().strip('\'"')
    destination = Path(dest_str) if dest_str else default_dest
    run_decrypt(source, destination, False, _check_overwrite(destination, console), console)


def _handle_send_menu(console: Console) -> None:
    file_str = console.input("[bold cyan]Container file path: [/bold cyan]").strip().strip('\'"')
    if not file_str:
        return
    host = console.input("[bold cyan]Destination host [127.0.0.1]: [/bold cyan]").strip()
    if not host:
        host = "127.0.0.1"
    port_str = console.input("[bold cyan]Destination port [45999]: [/bold cyan]").strip()
    try:
        port = int(port_str) if port_str else 45999
    except ValueError:
        raise UsageError(f"invalid port number: {port_str}") from None
    run_send(Path(file_str), host, port, console)


def _handle_receive_menu(console: Console) -> None:
    bind = console.input("[bold cyan]Bind address [0.0.0.0]: [/bold cyan]").strip()
    if not bind:
        bind = "0.0.0.0"
    port_str = console.input("[bold cyan]Listen port [45999]: [/bold cyan]").strip()
    try:
        port = int(port_str) if port_str else 45999
    except ValueError:
        raise UsageError(f"invalid port number: {port_str}") from None
    dest_dir_str = console.input("[bold cyan]Destination directory [.]: [/bold cyan]").strip().strip('\'"')
    dest_dir = Path(dest_dir_str) if dest_dir_str else Path(".")
    run_receive(bind, port, dest_dir, auto_yes=False, console=console)


def create_default_registry() -> ActionRegistry:
    """Create the ActionRegistry populated with core v1.0.0 actions."""
    registry = ActionRegistry()
    registry.register("Encrypt File", _handle_encrypt_menu)
    registry.register("Decrypt File", _handle_decrypt_menu)
    registry.register("Send File", _handle_send_menu)
    registry.register("Receive File", _handle_receive_menu)
    return registry


def run_menu(registry: ActionRegistry, console: Console, mode: UIMode | None = None) -> int:
    """Render the banner and framed menu, dispatching choices until exit."""
    resolved = mode or _mode(console)
    render_splash(console, resolved)
    while True:
        render_banner(console, __version__, resolved)
        entries = registry.entries
        action_map: dict[str, MenuHandler] = {}
        for index, entry in enumerate(entries, start=1):
            action_map[str(index)] = entry.handler
            if entry.title:
                # Accelerator: first letter of the title, in either case.
                action_map.setdefault(entry.title[0].lower(), entry.handler)
                action_map.setdefault(entry.title[0].upper(), entry.handler)
        render_menu(console, [entry.title for entry in entries], "Exit", resolved)

        try:
            choice = console.input("\nselect > ").strip()
        except EOFError:
            return 0

        if not choice:
            continue
        if choice.isdigit() and int(choice) == len(entries) + 1:
            return 0
        handler = action_map.get(choice) or action_map.get(choice.lower())
        if handler is None:
            console.print("unknown selection - pick a number from the menu")
            console.print()
            continue
        try:
            handler(console)
        except SecureStreamError as err:
            print_error_panel(err, console, resolved)
        console.print()


class SecureStreamParser(argparse.ArgumentParser):
    """Custom ArgumentParser that maps CLI errors to UsageError."""

    def error(self, message: str) -> NoReturn:
        raise UsageError(message)


def build_parser() -> argparse.ArgumentParser:
    """Construct the command-line argument parser."""
    parser = SecureStreamParser(prog="securestream", description="SECURESTREAM: chunked authenticated encryption.")
    parser.add_argument("-V", "--version", action="version", version=f"SECURESTREAM v{__version__}")
    parser.add_argument(
        "--plain",
        action="store_true",
        help="Force plain output: no colour, no animation, ASCII-safe glyphs",
    )
    sub = parser.add_subparsers(dest="subcommand")

    enc = sub.add_parser("encrypt", help="Encrypt a file into a secure container")
    enc.add_argument("file", metavar="FILE", help="Plaintext source file")
    enc.add_argument("-o", "--output", metavar="OUT", help="Output container file path (default: FILE.secure)")
    enc.add_argument("--chunk-size", metavar="SPEC", help="Plaintext chunk size (e.g. 1M, 64K; default: 1M)")
    dec = sub.add_parser("decrypt", help="Decrypt a container file to plaintext")
    dec.add_argument("container", metavar="CONTAINER", help="Secure container file")
    dec.add_argument("-o", "--output", metavar="OUT", help="Output plaintext path (default: strips .secure)")

    for p in (enc, dec):
        p.add_argument("--password-stdin", action="store_true", help="Read password from standard input")
        p.add_argument("--overwrite", action="store_true", help="Overwrite destination file if it exists")
        p.add_argument(
            "--no-fsync",
            action="store_true",
            help=(
                "Skip the final fsync (faster, but a power loss can leave the output file "
                "stale or zeroed; the atomic rename still holds so a partial file is never visible)"
            ),
        )

    snd = sub.add_parser("send", help="Send a secure container file over the network")
    snd.add_argument("file", metavar="FILE", help="Secure container file (.secure)")
    snd.add_argument("host", metavar="HOST", help="Destination host or IP address")
    snd.add_argument("port", metavar="PORT", type=int, help="Destination TCP port")

    rcv = sub.add_parser("receive", help="Receive a secure container file over the network")
    rcv.add_argument("--bind", metavar="ADDR", default="0.0.0.0", help="Address to bind to (default: 0.0.0.0)")
    rcv.add_argument("--port", metavar="N", type=int, default=45999, help="TCP port to listen on (default: 45999)")
    rcv.add_argument("--out", metavar="DIR", help="Destination directory (default: current directory)")
    rcv.add_argument("-y", "--yes", action="store_true", help="Auto-accept transfer without prompting")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Main CLI entry point returning process exit status code."""
    global _FORCED_PLAIN

    parser = build_parser()
    argv_list = sys.argv[1:] if argv is None else argv
    # Resolve the global presentation flag before the consoles are built, so colour
    # capability is fixed once for every subsequent panel and prompt.
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--plain", action="store_true")
    known, _ = pre.parse_known_args(argv_list)
    _FORCED_PLAIN = bool(known.plain)
    no_color = _FORCED_PLAIN or "NO_COLOR" in os.environ
    console = Console(no_color=no_color)
    console_err = Console(stderr=True, no_color=no_color)

    try:
        args = parser.parse_args(sys.argv[1:] if argv is None else argv)

        if args.subcommand is None:
            if not is_tty(sys.stdin):
                parser.print_help(sys.stdout)
                raise UsageError("interactive menu requires a TTY; specify a subcommand (e.g. encrypt, decrypt)")
            registry = create_default_registry()
            return run_menu(registry, console)

        if args.subcommand == "encrypt":
            src, dst = Path(args.file), Path(args.output) if args.output else Path(f"{args.file}.secure")
            cs = parse_chunk_size(args.chunk_size) if args.chunk_size else DEFAULT_CHUNK_SIZE
            run_encrypt(
                src,
                dst,
                cs,
                args.password_stdin,
                args.overwrite,
                console,
                durable=not args.no_fsync,
            )
            return 0

        if args.subcommand == "decrypt":
            src, dst = Path(args.container), Path(args.output) if args.output else default_decrypt_path(args.container)
            run_decrypt(
                src,
                dst,
                args.password_stdin,
                args.overwrite,
                console,
                durable=not args.no_fsync,
            )
            return 0

        if args.subcommand == "send":
            file_path = Path(args.file)
            run_send(file_path, args.host, args.port, console)
            return 0

        if args.subcommand == "receive":
            out_dir = Path(args.out) if args.out else Path.cwd()
            run_receive(args.bind, args.port, out_dir, args.yes, console)
            return 0

        raise UsageError(f"unknown subcommand '{args.subcommand}'")

    except SystemExit as err:
        return int(err.code) if isinstance(err.code, int) else 0
    except KeyboardInterrupt:
        console_err.print("[bold red]Aborted.[/bold red]")
        return 130
    except SecureStreamError as err:
        print_error_panel(err, console_err)
        return err.exit_code
