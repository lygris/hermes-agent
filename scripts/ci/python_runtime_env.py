#!/usr/bin/env python3
"""CLI compatibility wrapper for the packaged Python runtime resolver."""

from __future__ import annotations

import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.python_runtime_env import (  # noqa: E402
    main,
    resolve_python_shared_library_dir,
)

__all__ = ["main", "resolve_python_shared_library_dir"]


if __name__ == "__main__":
    raise SystemExit(main())
