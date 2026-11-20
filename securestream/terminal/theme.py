"""Visual identity for the SecureStream terminal interface.

Every colour, box style and glyph decision lives here rather than inside a command
handler, for one practical reason: the UI has three very different consumers.

1. An interactive colour TTY on a Unicode console - the intended experience.
2. A pipe, a log file, ``NO_COLOR`` or ``--plain`` - output must stay stable, free of
   ANSI escapes and free of animation, because it is parsed, diffed or timed.
3. A console whose encoding cannot carry box drawing or spinner glyphs (legacy Windows
   code pages) - the same layout must degrade to ASCII instead of raising.

So capability detection happens once (:func:`detect_mode`) and every render helper takes
the resulting :class:`UIMode`. Nothing here imports crypto or network code, and nothing
here animates unless the mode says the caller is an interactive terminal.

Benchmark workers never import this module: they import only the crypto layer, which is
why progress redraws can never distort a measurement.
"""

from __future__ import annotations

import os
import time
from collections.abc import Sequence
from dataclasses import dataclass

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
    TransferSpeedColumn,
)
from rich.table import Table
from rich.text import Text

from securestream.core import AuthError, FormatError, peak_rss
from securestream.terminal.formatting import format_size

__all__ = [
    "BRAND",
    "TAGLINE",
    "Glyphs",
    "UIMode",
    "detect_mode",
    "make_progress",
    "render_banner",
    "render_error_panel",
    "render_menu",
    "render_splash",
    "render_stats_panel",
]

BRAND = "SECURESTREAM"
TAGLINE = (
    "Improving the Efficiency and Security of End-to-End Encryption for Large File Transfers"
)

# Rendered above the brand line on a Unicode console. Kept to three rows so the banner
# cannot push the menu off a small terminal.
WORDMARK_UNICODE = (
    "╔═╗╔═╗╔═╗╦ ╦╦═╗╔═╗╔═╗╔╦╗╦═╗╔═╗╔═╗╔╦╗\n"
    "╚═╗║╣ ║  ║ ║╠╦╝║╣ ╚═╗ ║ ╠╦╝║╣ ╠═╣║║║\n"
    "╚═╝╚═╝╚═╝╚═╝╩╚═╚═╝╚═╝ ╩ ╩╚═╚═╝╩ ╩╩ ╩"
)

#: Semantic style names. Callers refer to meaning, never to a colour.
STYLES: dict[str, str] = {
    "accent": "bold cyan",
    "ok": "bold green",
    "warn": "bold yellow",
    "error": "bold red",
    "muted": "dim",
    "label": "cyan",
    "value": "bold green",
}


@dataclass(frozen=True, slots=True)
class Glyphs:
    """Symbol set for one console capability level."""

    ok: str
    warn: str
    err: str
    bullet: str
    arrow: str

    @classmethod
    def for_unicode(cls, unicode_ok: bool) -> Glyphs:
        if unicode_ok:
            return cls(ok="✓", warn="!", err="✗", bullet="▸", arrow="→")
        return cls(ok="+", warn="!", err="x", bullet=">", arrow="->")


@dataclass(frozen=True, slots=True)
class UIMode:
    """Resolved presentation capabilities for this console invocation."""

    interactive: bool
    color: bool
    unicode: bool
    plain: bool

    @property
    def elaborate(self) -> bool:
        """Whether box-drawing panels, colour and animation are appropriate."""
        return self.interactive and not self.plain

    @property
    def glyphs(self) -> Glyphs:
        return Glyphs.for_unicode(self.unicode)

    def panel_box(self) -> box.Box:
        return box.DOUBLE if self.unicode else box.ASCII

    def menu_box(self) -> box.Box:
        return box.HEAVY if self.unicode else box.ASCII

    def style(self, key: str) -> str:
        """Return the style for a semantic key, or an empty style when colour is off."""
        return STYLES.get(key, "") if self.color else ""


def _encoding_of(console: Console) -> str:
    stream = console.file
    return getattr(stream, "encoding", None) or "utf-8"


def _can_encode(console: Console, sample: str) -> bool:
    try:
        sample.encode(_encoding_of(console))
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def detect_mode(console: Console, *, plain: bool = False) -> UIMode:
    """Resolve capabilities once, from the console, the environment and the flag."""
    interactive = bool(getattr(console, "is_terminal", False))
    no_color = "NO_COLOR" in os.environ
    color = interactive and not plain and not no_color
    unicode_ok = color and _can_encode(console, WORDMARK_UNICODE)
    return UIMode(
        interactive=interactive,
        color=color,
        unicode=unicode_ok,
        plain=plain or no_color or not interactive,
    )


def render_banner(console: Console, version: str, mode: UIMode) -> None:
    """Render the wordmark banner, or a plain two-line header when the mode is plain."""
    brand = Text(f"{BRAND} v{version}", style=mode.style("ok"))
    tagline = Text(TAGLINE, style=mode.style("muted"))
    if mode.unicode and mode.elaborate:
        console.print(Text(WORDMARK_UNICODE, style=mode.style("accent")), highlight=False)
        console.print(brand)
        console.print(tagline, soft_wrap=True)
        return
    console.print(brand)
    console.print(tagline, soft_wrap=True)


def render_splash(console: Console, mode: UIMode) -> None:
    """Short boot sequence, only on an interactive colour terminal.

    Kept to three lines at a fixed ~40 ms cadence: long enough to feel deliberate, far too
    short to be mistaken for progress, and skipped entirely when the mode is plain.
    """
    if not (mode.elaborate and mode.color):
        return
    for line in (
        f"[{mode.style('muted')}]init  · crypto core AES-256-GCM[/]",
        f"[{mode.style('muted')}]init  · kdf Argon2id 64 MiB[/]",
        f"[{mode.style('ok')}]ready · {BRAND.lower()} terminal[/]",
    ):
        console.print(line)
        time.sleep(0.04)


def render_menu(
    console: Console, entries: Sequence[str], exit_label: str, mode: UIMode
) -> None:
    """Render the framed action menu with numbers, accelerators and a footer hint."""
    glyph = mode.glyphs
    body = Text()
    for index, title in enumerate(entries, start=1):
        accelerator = title[0].upper() if title else "?"
        body.append(f"  [{index}] ", style=mode.style("accent"))
        body.append(f"{title}", style=mode.style("ok"))
        body.append(f"   ({accelerator})\n", style=mode.style("muted"))
    exit_key = str(len(entries) + 1)
    body.append(f"  [{exit_key}] ", style=mode.style("accent"))
    body.append(f"{exit_label}\n", style=mode.style("warn"))

    console.print(
        Panel(
            body,
            title=f"{glyph.bullet} actions",
            title_align="left",
            border_style=mode.style("accent") or "none",
            box=mode.menu_box(),
            expand=False,
        )
    )
    console.print(
        Text(
            f"{glyph.arrow} number or accelerator letter, Enter to confirm",
            style=mode.style("muted"),
        )
    )


def render_stats_panel(
    console: Console,
    title: str,
    rows: Sequence[tuple[str, str]],
    mode: UIMode,
    *,
    tone: str = "ok",
    glyph: bool = True,
) -> None:
    """Render an aligned key/value result panel in the requested semantic tone."""
    table = Table.grid(padding=(0, 2))
    table.add_column(style=mode.style("label"), justify="right", no_wrap=True)
    table.add_column(style=mode.style("value"), overflow="fold")
    for label, value in rows:
        table.add_row(label, value)

    resolved_tone = tone if tone in STYLES else "ok"
    mark = mode.glyphs.ok if (glyph and resolved_tone == "ok") else ""
    heading = f"{mark} {title}".strip() if mark else title
    console.print(
        Panel(
            table,
            title=heading,
            title_align="center",
            border_style=mode.style(resolved_tone) or "none",
            box=mode.panel_box(),
            expand=False,
        )
    )


def render_error_panel(console: Console, err: BaseException, mode: UIMode) -> None:
    """Render a failure panel, naming the failing chunk or header field when known."""
    lines = [Text(str(err), style=mode.style("error"))]
    if isinstance(err, AuthError) and err.chunk_index is not None:
        lines.append(Text(f"chunk index: {err.chunk_index}", style=mode.style("warn")))
    elif isinstance(err, FormatError) and err.field is not None:
        lines.append(Text(f"field name: {err.field}", style=mode.style("warn")))

    mark = mode.glyphs.err if mode.unicode else ""
    console.print(
        Panel(
            Group(*lines),
            title=f"{mark} ERROR".strip(),
            title_align="center",
            border_style=mode.style("error") or "none",
            box=mode.panel_box(),
            expand=False,
        )
    )


def make_progress(console: Console, mode: UIMode) -> Progress:
    """Build the interactive progress display with rate, elapsed, chunk and memory fields."""
    return Progress(
        SpinnerColumn(style=mode.style("accent")),
        TextColumn(
            f"[{mode.style('accent')}]{{task.description}}"
            if mode.color
            else "{task.description}"
        ),
        BarColumn(
            bar_width=None,
            style=mode.style("accent") or "bar.back",
            complete_style=mode.style("ok") or "bar.complete",
        ),
        TaskProgressColumn(),
        DownloadColumn(),
        TransferSpeedColumn(),
        TimeElapsedColumn(),
        TextColumn("chunks {task.fields[chunks]}", style=mode.style("muted")),
        TextColumn("peak {task.fields[peak]}", style=mode.style("muted")),
        console=console,
        transient=False,
    )
