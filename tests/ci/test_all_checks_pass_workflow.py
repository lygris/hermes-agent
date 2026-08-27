"""Regression tests for the private-mirror required PR check topology."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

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


def test_private_mirror_topology_accepts_one_required_self_hosted_job(tmp_path: Path) -> None:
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


def test_private_mirror_topology_rejects_second_pr_workflow(tmp_path: Path) -> None:
    test_private_mirror_topology_accepts_one_required_self_hosted_job(tmp_path)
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

    assert any("expected exactly one pull_request-capable workflow" in error for error in errors)


@pytest.mark.parametrize(
    "trigger",
    [
        "on:\n  pull_request:",
        "on:\n    pull_request:",
        "on:\n      pull_request:",
        '"on":\n  "pull_request":',
        "on: pull_request",
        "on: [pull_request]",
        "on: [push, pull_request]",
        '"on": [push, "pull_request"]',
        "on:\n  - pull_request",
        'on:\n  - "pull_request"',
        "on:\n    - pull_request",
        "on: pull_request_target",
        "on: [pull_request_target]",
        "on:\n  pull_request_target:",
        "on:\n    pull_request_target:",
        "'on':\n  'pull_request_target':",
        "on:\n  - pull_request_target",
        "on: [push, pull_request_target]",
    ],
)
def test_private_mirror_topology_rejects_duplicate_pr_capable_trigger_shapes(
    tmp_path: Path,
    trigger: str,
) -> None:
    test_private_mirror_topology_accepts_one_required_self_hosted_job(tmp_path)
    _write_workflow(
        tmp_path,
        "extra.yml",
        f"""
name: Extra
{trigger}
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - run: echo duplicate
""",
    )

    errors = _mod.check(tmp_path)

    assert any("expected exactly one pull_request-capable workflow" in error for error in errors)


@pytest.mark.parametrize(
    "trigger",
    [
        "on: push\n# pull_request should not count from comments",
        "on:\n  workflow_run:\n    workflows: [pull_request]",
        "on:\n  push:\njobs:\n  pull_request:\n    runs-on: ubuntu-latest",
    ],
)
def test_private_mirror_topology_ignores_non_pr_trigger_text(
    tmp_path: Path,
    trigger: str,
) -> None:
    test_private_mirror_topology_accepts_one_required_self_hosted_job(tmp_path)
    _write_workflow(
        tmp_path,
        "extra.yml",
        f"""
name: Extra
{trigger}
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""",
    )

    assert _mod.check(tmp_path) == []


def test_private_mirror_topology_fails_closed_on_duplicate_top_level_on(tmp_path: Path) -> None:
    test_private_mirror_topology_accepts_one_required_self_hosted_job(tmp_path)
    _write_workflow(
        tmp_path,
        "extra.yml",
        """
name: Extra
on: push
on: pull_request
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - run: echo ambiguous
""",
    )

    errors = _mod.check(tmp_path)

    assert any("could not parse workflow trigger" in error for error in errors)


def test_private_mirror_topology_ignores_nested_on_text(tmp_path: Path) -> None:
    test_private_mirror_topology_accepts_one_required_self_hosted_job(tmp_path)
    _write_workflow(
        tmp_path,
        "extra.yml",
        """
name: Extra
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
      - name: on: pull_request
        run: echo not a trigger
""",
    )

    assert _mod.check(tmp_path) == []


def test_private_mirror_topology_fails_closed_on_malformed_trigger_yaml(tmp_path: Path) -> None:
    test_private_mirror_topology_accepts_one_required_self_hosted_job(tmp_path)
    _write_workflow(
        tmp_path,
        "extra.yml",
        """
name: Extra
on: [pull_request
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - run: echo malformed
""",
    )

    errors = _mod.check(tmp_path)

    assert any("could not parse workflow trigger" in error for error in errors)


def test_private_mirror_topology_rejects_required_job_rename(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "ci.yaml",
        """
name: CI
on:
  pull_request:
jobs:
  all-checks-pass:
    name: Renamed gate
    runs-on: [self-hosted, Linux, X64, nesseth-org, docker-build]
    steps:
      - run: echo ok
""",
    )

    errors = _mod.check(tmp_path)

    assert any("required job name must be 'All required checks pass'" in error for error in errors)


@pytest.mark.parametrize(
    ("runner", "expected"),
    [
        ("ubuntu-latest", "found None"),
        ("[self-hosted, Linux, X64, nesseth-org]", "found ['self-hosted', 'Linux', 'X64', 'nesseth-org']"),
        (
            "[self-hosted, Linux, X64, ai-ml, generic-build]",
            "found ['self-hosted', 'Linux', 'X64', 'ai-ml', 'generic-build']",
        ),
        (
            "[self-hosted, Linux, X64, nesseth-org, docker-build, generic-build]",
            "found ['self-hosted', 'Linux', 'X64', 'nesseth-org', 'docker-build', 'generic-build']",
        ),
        ("${{ matrix.os }}", "found None"),
    ],
)
def test_private_mirror_topology_rejects_runner_selector_drift(
    tmp_path: Path,
    runner: str,
    expected: str,
) -> None:
    _write_workflow(
        tmp_path,
        "ci.yaml",
        f"""
name: CI
on:
  pull_request:
jobs:
  all-checks-pass:
    name: All required checks pass
    runs-on: {runner}
    steps:
      - run: echo ok
""",
    )

    errors = _mod.check(tmp_path)

    assert any(
        "required job must run on [self-hosted, Linux, X64, nesseth-org, docker-build]" in error
        for error in errors
    )
    assert any(expected in error for error in errors)


def test_private_mirror_topology_rejects_runner_matrix_strategy(tmp_path: Path) -> None:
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
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [self-hosted, ubuntu-latest]
    steps:
      - run: echo ok
""",
    )

    errors = _mod.check(tmp_path)

    assert any(
        "required job must run on [self-hosted, Linux, X64, nesseth-org, docker-build]" in error
        for error in errors
    )
    assert any("required PR job must not define a matrix strategy" in error for error in errors)


def test_private_mirror_topology_rejects_missing_gitnexus_osv_lockfile(tmp_path: Path) -> None:
    test_private_mirror_topology_accepts_one_required_self_hosted_job(tmp_path)
    for workflow in ("ci.yaml", "osv-scanner.yml"):
        path = tmp_path / ".github" / "workflows" / workflow
        path.write_text(
            path.read_text(encoding="utf-8").replace(
                "        docker/gitnexus/package-lock.json\n",
                "",
            ),
            encoding="utf-8",
        )

    errors = _mod.check(tmp_path)

    assert any("docker/gitnexus/package-lock.json" in error for error in errors)


def test_private_mirror_topology_rejects_broadened_osv_lockfile_glob(tmp_path: Path) -> None:
    test_private_mirror_topology_accepts_one_required_self_hosted_job(tmp_path)
    path = tmp_path / ".github" / "workflows" / "ci.yaml"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "        docker/gitnexus/package-lock.json\n",
            "        docker/gitnexus/package-lock.json\n        **/package-lock.json\n",
        ),
        encoding="utf-8",
    )

    errors = _mod.check(tmp_path)

    assert any("unreviewed entries" in error and "**/package-lock.json" in error for error in errors)
