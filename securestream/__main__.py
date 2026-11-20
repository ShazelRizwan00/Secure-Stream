"""Delegation shim so ``py -m securestream`` runs the real CLI.

Having both the console script and ``-m`` execution working means the tool is usable
straight from a source checkout, where no ``.exe`` has been generated yet.
"""

from __future__ import annotations

from securestream.main import main

if __name__ == "__main__":
    raise SystemExit(main())
