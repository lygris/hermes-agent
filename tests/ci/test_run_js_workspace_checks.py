"""Tests for the private-mirror JS workspace check selector."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_PATH = Path(__file__).resolve().parents[2] / "scripts" / "ci" / "run_js_workspace_checks.py"
_spec = importlib.util.spec_from_file_location("run_js_workspace_checks", _PATH)
if _spec is None or _spec.loader is None:
    raise ImportError("Failed to load run_js_workspace_checks.py")
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)


def _names(commands: list[tuple[str, ...]]) -> list[str]:
    return [" ".join(command) for command in commands]


def test_ci_only_pr_changes_do_not_run_every_js_workspace() -> None:
    assert _mod.select_commands([".github/workflows/ci.yaml"], event_name="pull_request") == []


def test_desktop_pr_changes_run_focused_desktop_checks_without_packaging_all() -> None:
    names = _names(_mod.select_commands(["apps/desktop/src/app.tsx"], event_name="pull_request"))

    assert names == [
        "npm run --workspace hermes check:lint",
        "npm run --workspace hermes check:test:ui",
        "npm run --workspace hermes test:desktop:platforms",
    ]
    assert all("test:desktop:all" not in name for name in names)


def test_root_npm_dependency_changes_fail_open_to_lightweight_workspace_suite() -> None:
    names = _names(_mod.select_commands(["package-lock.json"], event_name="pull_request"))

    assert "npm run --workspace web check" in names
    assert "npm run --workspace hermes test:desktop:platforms" in names
    assert all("test:desktop:all" not in name for name in names)


def test_push_events_fail_open_to_lightweight_workspace_suite() -> None:
    names = _names(_mod.select_commands(["README.md"], event_name="push"))

    assert "npm run --workspace @hermes/bootstrap-installer check" in names
    assert "npm run --workspace @hermes/root-tests check" in names
    assert all("test:desktop:all" not in name for name in names)
