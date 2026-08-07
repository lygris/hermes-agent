"""Regression tests for the private-mirror required PR check topology."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_TOPOLOGY = Path(__file__).resolve().parents[2] / "scripts" / "ci" / "check_pr_workflow_topology.py"
_spec = importlib.util.spec_from_file_location("check_pr_workflow_topology", _TOPOLOGY)
if _spec is None or _spec.loader is None:
    raise ImportError("Failed to load check_pr_workflow_topology.py")
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)


def _write_workflow(root: Path, name: str, content: str) -> None:
    path = root / ".github" / "workflows" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_private_mirror_topology_accepts_one_required_ubuntu_job(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "ci.yml",
        """
name: CI
on:
  pull_request:
jobs:
  all-checks-pass:
    name: All required checks pass
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""",
    )
    _write_workflow(
        tmp_path,
        "a2a-plugin.yml",
        """
name: A2A
on:
  push:
    branches: [main]
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""",
    )

    assert _mod.check(tmp_path) == []


def test_private_mirror_topology_rejects_second_pr_workflow(tmp_path: Path) -> None:
    test_private_mirror_topology_accepts_one_required_ubuntu_job(tmp_path)
    _write_workflow(
        tmp_path,
        "extra.yml",
        """
name: Extra
on:
  pull_request:
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - run: echo duplicate
""",
    )

    errors = _mod.check(tmp_path)

    assert any("expected exactly one pull_request workflow" in error for error in errors)


def test_private_mirror_topology_rejects_required_job_rename(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "ci.yml",
        """
name: CI
on:
  pull_request:
jobs:
  all-checks-pass:
    name: Renamed gate
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""",
    )

    errors = _mod.check(tmp_path)

    assert any("required job name must be 'All required checks pass'" in error for error in errors)
