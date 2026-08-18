"""Derive the minimal dynamic-library environment for a selected Python."""

from __future__ import annotations

import sys
import sysconfig
from collections.abc import Mapping
from pathlib import Path
from typing import Any


def is_python_executable(executable: str) -> bool:
    """Return whether *executable* names a conventional Python launcher."""
    name = Path(str(executable)).name.lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name in {"python", "python3"} or name.startswith("python3.")


def prepend_verified_python_library_path(
    env: Mapping[str, str],
    *,
    executable: str,
    platform: str = sys.platform,
) -> dict[str, str]:
    """Prepend a verified loader directory for the actual Python child.

    Non-Python children are left untouched. An explicitly configured loader
    path is preserved after the verified directory rather than overwritten.
    """
    result = dict(env)
    if not is_python_executable(executable):
        return result
    runtime_dir = resolve_python_shared_library_dir(
        platform=platform,
        executable=executable,
    )
    if runtime_dir is not None:
        existing = result.get("LD_LIBRARY_PATH")
        result["LD_LIBRARY_PATH"] = (
            f"{runtime_dir}:{existing}" if existing else runtime_dir
        )
    return result


def resolve_python_shared_library_dir(
    *,
    platform: str = sys.platform,
    config_vars: Mapping[str, Any] | None = None,
    executable: str = sys.executable,
    base_executable: str | None = None,
    base_prefix: str | None = None,
) -> str | None:
    """Return the selected Linux interpreter's verified libpython directory."""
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
        and ".so" in name_value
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
        # ``LD_LIBRARY_PATH`` uses ':' as its POSIX path separator. Reject a
        # directory containing it rather than widening the loader search scope.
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
