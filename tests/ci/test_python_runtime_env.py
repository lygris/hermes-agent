"""Behavioral tests for the hermetic Python runtime environment."""

from __future__ import annotations

import json
from types import SimpleNamespace
from pathlib import Path

from tools.python_runtime_env import (
    prepend_verified_python_library_path,
    resolve_python_shared_library_dir,
)


def _linux_vars(libdir: Path, library: str = "libpython3.11.so.1.0") -> dict[str, str]:
    return {
        "LIBDIR": str(libdir),
        "INSTSONAME": library,
        "LDLIBRARY": "libpython3.11.so",
    }


def test_returns_verified_setup_python_library_directory(tmp_path: Path) -> None:
    libdir = tmp_path / "python" / "lib"
    libdir.mkdir(parents=True)
    (libdir / "libpython3.11.so.1.0").write_bytes(b"shared-library")

    assert resolve_python_shared_library_dir(
        platform="linux",
        config_vars=_linux_vars(libdir),
        executable=str(tmp_path / "missing-python"),
    ) == str(libdir)


def test_returns_none_when_interpreter_has_no_shared_library(tmp_path: Path) -> None:
    libdir = tmp_path / "python" / "lib"
    libdir.mkdir(parents=True)

    assert (
        resolve_python_shared_library_dir(
            platform="linux",
            config_vars=_linux_vars(libdir),
            executable=str(tmp_path / "missing-python"),
        )
        is None
    )


def test_finds_relocated_setup_python_library_beside_real_executable(
    tmp_path: Path,
) -> None:
    runtime = tmp_path / "runner" / "_work" / "_tool" / "Python" / "3.11.15" / "x64"
    executable = runtime / "bin" / "python3.11"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"python")
    libdir = runtime / "lib"
    libdir.mkdir()
    (libdir / "libpython3.11.so.1.0").write_bytes(b"shared-library")
    compiled_libdir = tmp_path / "compiled-prefix" / "lib"
    compiled_libdir.mkdir(parents=True)
    (compiled_libdir / "libpython3.11.so.1.0").write_bytes(b"stale-library")

    assert resolve_python_shared_library_dir(
        platform="linux",
        config_vars=_linux_vars(compiled_libdir),
        executable=str(executable),
    ) == str(libdir)


def test_finds_library_beside_base_executable_when_venv_interpreter_is_copy(
    tmp_path: Path,
) -> None:
    runtime = tmp_path / "runner" / "_work" / "_tool" / "Python" / "3.11.15" / "x64"
    base_executable = runtime / "bin" / "python3.11"
    base_executable.parent.mkdir(parents=True)
    base_executable.write_bytes(b"python")
    libdir = runtime / "lib"
    libdir.mkdir()
    (libdir / "libpython3.11.so.1.0").write_bytes(b"shared-library")

    venv_executable = tmp_path / "repo" / ".venv" / "bin" / "python"
    venv_executable.parent.mkdir(parents=True)
    venv_executable.write_bytes(b"copied-python")

    assert resolve_python_shared_library_dir(
        platform="linux",
        config_vars=_linux_vars(tmp_path / "compiled-prefix" / "lib"),
        executable=str(venv_executable),
        base_executable=str(base_executable),
    ) == str(libdir)


def test_finds_library_beside_base_prefix_when_base_executable_is_unavailable(
    tmp_path: Path,
) -> None:
    base_prefix = tmp_path / "runner" / "_work" / "_tool" / "Python" / "3.11.15" / "x64"
    libdir = base_prefix / "lib"
    libdir.mkdir(parents=True)
    (libdir / "libpython3.11.so.1.0").write_bytes(b"shared-library")

    venv_executable = tmp_path / "repo" / ".venv" / "bin" / "python"
    venv_executable.parent.mkdir(parents=True)
    venv_executable.write_bytes(b"copied-python")

    assert resolve_python_shared_library_dir(
        platform="linux",
        config_vars=_linux_vars(tmp_path / "compiled-prefix" / "lib"),
        executable=str(venv_executable),
        base_executable=str(tmp_path / "missing-base-python"),
        base_prefix=str(base_prefix),
    ) == str(libdir)


def test_rejects_library_symlink_that_escapes_configured_directory(
    tmp_path: Path,
) -> None:
    libdir = tmp_path / "python" / "lib"
    libdir.mkdir(parents=True)
    outside = tmp_path / "outside-libpython.so"
    outside.write_bytes(b"shared-library")
    (libdir / "libpython3.11.so.1.0").symlink_to(outside)

    assert (
        resolve_python_shared_library_dir(
            platform="linux",
            config_vars=_linux_vars(libdir),
            executable=str(tmp_path / "missing-python"),
        )
        is None
    )


def test_rejects_library_directory_containing_loader_path_separator(
    tmp_path: Path,
) -> None:
    libdir = tmp_path / "python:unsafe" / "lib"
    libdir.mkdir(parents=True)
    (libdir / "libpython3.11.so.1.0").write_bytes(b"shared-library")

    assert (
        resolve_python_shared_library_dir(
            platform="linux",
            config_vars=_linux_vars(libdir),
            executable=str(tmp_path / "missing-python"),
        )
        is None
    )


def test_rejects_static_library_archive(tmp_path: Path) -> None:
    libdir = tmp_path / "python" / "lib"
    libdir.mkdir(parents=True)
    (libdir / "libpython3.11.a").write_bytes(b"static-library")

    assert (
        resolve_python_shared_library_dir(
            platform="linux",
            config_vars=_linux_vars(libdir, library="libpython3.11.a"),
            executable=str(tmp_path / "missing-python"),
        )
        is None
    )


def test_does_not_set_linux_loader_environment_on_other_platforms(
    tmp_path: Path,
) -> None:
    libdir = tmp_path / "python" / "lib"
    libdir.mkdir(parents=True)
    (libdir / "libpython3.11.so.1.0").write_bytes(b"shared-library")

    assert (
        resolve_python_shared_library_dir(
            platform="darwin",
            config_vars=_linux_vars(libdir),
        )
        is None
    )


def test_child_loader_path_is_bound_to_python_and_preserves_explicit_path(
    monkeypatch,
) -> None:
    import tools.python_runtime_env as runtime_env

    monkeypatch.setattr(
        runtime_env,
        "resolve_python_shared_library_dir",
        lambda **kwargs: "/verified/python/lib",
    )

    assert prepend_verified_python_library_path(
        {"LD_LIBRARY_PATH": "/explicit/lib"},
        executable="/opt/bin/python3.11",
    )["LD_LIBRARY_PATH"] == "/verified/python/lib:/explicit/lib"
    assert prepend_verified_python_library_path(
        {"LD_LIBRARY_PATH": "/explicit/lib"},
        executable="/opt/bin/node",
    )["LD_LIBRARY_PATH"] == "/explicit/lib"


def test_alternate_python_metadata_is_used_for_runtime_resolution(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import tools.python_runtime_env as runtime_env

    runtime = tmp_path / "python312"
    executable = runtime / "bin" / "python3.12"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"python")
    libdir = runtime / "lib"
    libdir.mkdir()
    (libdir / "libpython3.12.so.1.0").write_bytes(b"shared-library")
    metadata = {
        "config_vars": {
            "INSTSONAME": "libpython3.12.so.1.0",
            "LDLIBRARY": "libpython3.12.so",
            "LIBDIR": "/stale/python311/lib",
        },
        "base_executable": str(executable),
        "base_prefix": str(runtime),
    }
    monkeypatch.setattr(
        runtime_env.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps(metadata),
        ),
    )

    assert resolve_python_shared_library_dir(
        platform="linux",
        executable=str(executable),
    ) == str(libdir)


def test_alternate_python_probe_receives_explicit_loader_path(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import tools.python_runtime_env as runtime_env

    executable = tmp_path / "python312" / "bin" / "python3.12"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"python")
    libdir = executable.parent.parent / "lib"
    libdir.mkdir()
    (libdir / "libpython3.12.so.1.0").write_bytes(b"shared-library")
    metadata = {
        "config_vars": {
            "INSTSONAME": "libpython3.12.so.1.0",
            "LDLIBRARY": "libpython3.12.so",
            "LIBDIR": "/stale/python311/lib",
        },
        "base_executable": str(executable),
        "base_prefix": str(executable.parent.parent),
    }
    captured = {}
    monkeypatch.setattr(
        runtime_env.subprocess,
        "run",
        lambda *args, **kwargs: (
            captured.update(kwargs)
            or SimpleNamespace(returncode=0, stdout=json.dumps(metadata))
        ),
    )

    result = prepend_verified_python_library_path(
        {"LD_LIBRARY_PATH": "/explicit/lib"},
        executable=str(executable),
    )
    assert result["LD_LIBRARY_PATH"] == f"{libdir}:/explicit/lib"
    assert captured["env"]["LD_LIBRARY_PATH"] == "/explicit/lib"
