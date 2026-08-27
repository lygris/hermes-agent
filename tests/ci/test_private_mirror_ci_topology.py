"""Focused tests for the private-mirror CI topology checker."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_TOPOLOGY = Path(__file__).resolve().parents[2] / "scripts" / "ci" / "check_pr_workflow_topology.py"
_spec = importlib.util.spec_from_file_location("check_pr_workflow_topology", _TOPOLOGY)
if _spec is None or _spec.loader is None:
    raise ImportError("Failed to load check_pr_workflow_topology.py")
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)

_OSV_LOCKFILES_BLOCK = """
      lockfiles=(
        uv.lock
        package-lock.json
        website/package-lock.json
        plugins/platforms/photon/sidecar/package-lock.json
        scripts/whatsapp-bridge/package-lock.json
        docker/gitnexus/package-lock.json
      )
"""


def _write_workflow(root: Path, name: str, content: str) -> None:
    path = root / ".github" / "workflows" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if name in {"ci.yaml", "osv-scanner.yml"} and "lockfiles=(" not in content:
        content = content.rstrip() + "\n" + _OSV_LOCKFILES_BLOCK
    path.write_text(content, encoding="utf-8")
    if name == "ci.yaml":
        osv = path.parent / "osv-scanner.yml"
        if not osv.exists():
            osv.write_text(
                """
name: OSV Scanner
on:
  push:
    branches: [main]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - run: echo scan
""".rstrip()
                + "\n"
                + _OSV_LOCKFILES_BLOCK,
                encoding="utf-8",
            )


def test_topology_checker_accepts_a2a_without_pr_trigger(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "ci.yaml",
        """
name: CI
on:
  pull_request:
jobs:
  all-checks-pass:
    name: All required checks pass
    runs-on: [self-hosted, Linux, X64, nesseth-org, docker-build]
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


def test_topology_checker_rejects_a2a_pr_trigger(tmp_path: Path) -> None:
    test_topology_checker_accepts_a2a_without_pr_trigger(tmp_path)
    _write_workflow(
        tmp_path,
        "a2a-plugin.yml",
        """
name: A2A
on:
  pull_request:
  push:
    branches: [main]
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - run: echo duplicate
""",
    )

    errors = _mod.check(tmp_path)

    assert any("expected exactly one pull_request-capable workflow" in error for error in errors)
