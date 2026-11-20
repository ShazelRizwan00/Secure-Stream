"""Headless render tests for the terminal design.

The interesting UI behaviour is what happens with *no* terminal: pipes, logs,
``NO_COLOR`` and ``--plain`` must stay stable, while an interactive console gets the
banner, framed menu and coloured panels. Rich's recording console lets both be asserted
without a TTY, which is the only way this can run in CI.

Two consoles are used throughout:
- *plain*: ``StringIO`` without ``force_terminal`` - what a pipe produces.
- *interactive*: ``force_terminal=True`` - what a real terminal produces.
"""

from __future__ import annotations

from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console

from securestream import __version__
from securestream.core import AuthError, FormatError
from securestream.crypto.encrypt import EncryptResult
from securestream.terminal import theme
from securestream.terminal.interface import print_encrypt_panel
from securestream.terminal.theme import detect_mode

ENTRIES = ["Encrypt File", "Decrypt File", "Send File", "Receive File"]
ANSI = "\x1b"


def _console(*, terminal: bool) -> Console:
    return Console(file=StringIO(), width=100, force_terminal=terminal, color_system="truecolor")


def _capture(fn) -> str:
    """Run ``fn(console)`` and return everything it printed."""
    console = _console(terminal=False)
    fn(console)
    stream = console.file
    assert isinstance(stream, StringIO)
    return stream.getvalue()


def _capture_terminal(fn) -> str:
    console = _console(terminal=True)
    fn(console)
    stream = console.file
    assert isinstance(stream, StringIO)
    return stream.getvalue()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """A developer shell with NO_COLOR set must not change these results."""
    monkeypatch.delenv("NO_COLOR", raising=False)


def test_interactive_mode_is_elaborate_and_unicode() -> None:
    mode = detect_mode(_console(terminal=True))
    assert mode.interactive is True
    assert mode.elaborate is True
    assert mode.unicode is True
    assert mode.glyphs.ok == "✓"


def test_banner_shows_wordmark_brand_and_version() -> None:
    out = _capture_terminal(lambda c: theme.render_banner(c, __version__, detect_mode(c)))
    assert "SECURESTREAM" in out
    assert f"v{__version__}" in out
    assert "End-to-End Encryption" in out
    assert "╔" in out  # the Unicode wordmark actually rendered


def test_banner_degrades_without_unicode() -> None:
    console = _console(terminal=False)
    mode = detect_mode(console)
    theme.render_banner(console, __version__, mode)
    stream = console.file
    assert isinstance(stream, StringIO)
    out = stream.getvalue()
    assert "SECURESTREAM" in out
    assert "╔" not in out
    assert ANSI not in out


def test_menu_numbers_every_action_and_puts_exit_last() -> None:
    out = _capture_terminal(
        lambda c: theme.render_menu(c, ENTRIES, "Exit", detect_mode(c))
    )
    for index in range(1, len(ENTRIES) + 1):
        assert f"[{index}]" in out
    exit_key = f"[{len(ENTRIES) + 1}]"
    assert exit_key in out
    assert out.index(exit_key) > out.index(f"[{len(ENTRIES)}]")
    assert out.index("Exit") > out.index(ENTRIES[-1])
    assert "accelerator" in out


def test_error_panel_names_header_field() -> None:
    err = FormatError("container size mismatch", field="total_size")
    out = _capture(lambda c: theme.render_error_panel(c, err, detect_mode(c)))
    assert "ERROR" in out
    assert "total_size" in out
    assert ANSI not in out


def test_error_panel_names_chunk_index() -> None:
    err = AuthError("authentication failed for chunk 3", chunk_index=3)
    out = _capture(lambda c: theme.render_error_panel(c, err, detect_mode(c)))
    assert "chunk index: 3" in out


def test_success_panel_reports_throughput_and_memory(tmp_path: Path) -> None:
    result = EncryptResult(
        source=tmp_path / "in.bin",
        destination=tmp_path / "in.bin.secure",
        plaintext_size=4 * 1024 * 1024,
        container_size=4 * 1024 * 1024 + 64,
        chunk_size=1024 * 1024,
        chunk_count=4,
        elapsed_seconds=0.5,
    )
    out = _capture(lambda c: print_encrypt_panel(result, c))
    assert "ENCRYPTION COMPLETE" in out
    assert "Throughput" in out
    assert "MiB/s" in out
    assert "Peak RSS" in out
    assert "4" in out  # chunk count present


def test_plain_mode_emits_no_ansi_escapes() -> None:
    def render_all(console: Console) -> None:
        mode = detect_mode(console)
        theme.render_banner(console, __version__, mode)
        theme.render_menu(console, ENTRIES, "Exit", mode)
        theme.render_stats_panel(
            console, "ENCRYPTION COMPLETE", [("Throughput", "1.00 MiB/s")], mode
        )
        theme.render_error_panel(console, FormatError("bad", field="magic"), mode)

    out = _capture(render_all)
    assert ANSI not in out
    assert "SECURESTREAM" in out


def test_no_color_env_forces_plain_and_skips_splash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    mode = detect_mode(_console(terminal=True))
    assert mode.plain is True
    assert mode.elaborate is False
    # A plain mode splash must render nothing at all (and must not sleep).
    out = _capture_terminal(lambda c: theme.render_splash(c, detect_mode(c)))
    assert out == ""


def test_splash_is_silent_when_not_interactive() -> None:
    out = _capture(lambda c: theme.render_splash(c, detect_mode(c)))
    assert out == ""


def test_plain_flag_wins_over_a_terminal() -> None:
    console = _console(terminal=True)
    mode = detect_mode(console, plain=True)
    assert mode.plain is True
    assert mode.color is False
    assert mode.elaborate is False
