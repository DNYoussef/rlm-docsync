"""Compatibility wrapper for direct ``python cli/main.py`` execution."""

from __future__ import annotations

import sys
from pathlib import Path

_PROJECT_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_PROJECT_SRC) not in sys.path:
    sys.path.insert(0, str(_PROJECT_SRC))

from rlm_docsync.cli import main  # noqa: E402


if __name__ == "__main__":
    sys.exit(main())
