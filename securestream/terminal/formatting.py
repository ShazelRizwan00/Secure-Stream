"""Presentation helpers with no Rich or crypto dependency.

Kept separate from both `interface.py` and `theme.py` so the theme can format values
without importing the command layer (which imports the theme), and so tests can assert on
formatting alone.
"""

from __future__ import annotations

__all__ = ["format_size"]


def format_size(size_bytes: int | float) -> str:
    """Format a byte count as B, KiB, MiB or GiB with one decimal place."""
    val = float(size_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(val) < 1024.0 or unit == "GiB":
            return f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} GiB"
