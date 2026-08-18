#!/usr/bin/env python3
"""Derive the minimal dynamic-library environment for the selected Python.

The canonical test runner deliberately starts pytest under ``env -i``.  Some
Linux Python distributions, including GitHub Actions' setup-python builds,
need their configured ``libpython`` directory in ``LD_LIBRARY_PATH``.  Derive
that directory from the already-selected interpreter instead of forwarding a
caller-controlled library path into the hermetic test environment.
"""

from __future__ import annotations

import sys
import sysconfig
from collections.abc import Mapping
from pathlib import Path
from typing import Any


def resolve_python_shared_library_dir(
    *,
    platform: str = sys.platform,
    config_vars: Mapping[str, Any] | None = None,
    executable: str = sys.executable,
    base_executable: str | None = None,
    base_prefix: str | None = None,
) -> str | None:
    """Return the selected Linux interpreter's verified libpython directory.

    A virtual environment may contain a copied or hard-linked interpreter, so
    its path is not always enough to locate the runtime library.  When the
    resolver is called for the process interpreter, also inspect Python's
    recorded base executable before falling back to compiled ``LIBDIR``.
    """

    if not platform.startswith("linux"):
        return None

    values = config_vars if config_vars is not None else sysconfig.get_config_vars()
    names = (values.get("INSTSONAME"), values.get("LDLIBRARY"))
    safe_names = [
        Path(name_value)
        for name_value in names
        if isinstance(name_value, str)
        and name_value
        and Path(name_value).name == name_value
    ]
    if not safe_names:
        return None

    candidates: list[Path] = []
    try:
        candidates.append(Path(executable).resolve(strict=True).parent.parent / "lib")
    except (OSError, RuntimeError):
        pass
    if executable == sys.executable:
        if base_executable is None:
            base_executable = getattr(sys, "_base_executable", None)
        if base_prefix is None:
            base_prefix = getattr(sys, "base_prefix", None)
    if isinstance(base_executable, str) and base_executable:
        try:
            candidates.append(
                Path(base_executable).resolve(strict=True).parent.parent / "lib"
            )
        except (OSError, RuntimeError):
            pass
    if isinstance(base_prefix, str) and base_prefix:
        candidates.append(Path(base_prefix) / "lib")
    libdir_value = values.get("LIBDIR")
    if isinstance(libdir_value, str) and libdir_value:
        candidates.append(Path(libdir_value))

    seen: set[Path] = set()
    for candidate in candidates:
        try:
            libdir = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if libdir in seen or not libdir.is_dir():
            continue
        # ``LD_LIBRARY_PATH`` uses ':' as its POSIX path separator.  A
        # directory containing it would be emitted as multiple search paths,
        # so fail closed rather than changing the loader search scope.
        if ":" in str(libdir):
            continue
        seen.add(libdir)

        for name in safe_names:
            try:
                library = (libdir / name).resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if library.is_file() and library.parent == libdir:
                return str(libdir)

    return None


def main() -> int:
    library_dir = resolve_python_shared_library_dir(
        base_executable=getattr(sys, "_base_executable", None)
    )
    if library_dir is not None:
        print(library_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
