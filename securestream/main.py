"""Command-line entry point re-export shim.

Re-exports `main` from `securestream.terminal.interface`.
"""

from __future__ import annotations

import sys

from securestream.terminal.interface import main

__all__ = ["main"]

if __name__ == "__main__":
    sys.exit(main())
