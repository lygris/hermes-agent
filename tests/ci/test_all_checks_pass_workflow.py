"""Regression tests for the required-check aggregate in ``ci.yml``."""

from __future__ import annotations

import json
import os
import re
import subprocess
import textwrap
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def _evaluate_script() -> str:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    match = re.search(
        r"      - name: Evaluate job results\n"
        r".*?        run: \|\n(?P<script>.*?)\n\n  # ─",
        workflow,
        flags=re.DOTALL,
    )
    assert match is not None, "required-check evaluator is missing"
    return textwrap.dedent(match.group("script"))


def _all_checks_needs() -> list[str]:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    match = re.search(
        r"  all-checks-pass:\n"
        r".*?    needs:\n(?P<needs>.*?)\n    if: always\(\)",
        workflow,
        flags=re.DOTALL,
    )
    assert match is not None, "all-checks-pass needs block is missing"
    return [
        line.strip()[2:].strip()
        for line in match.group("needs").splitlines()
        if line.strip().startswith("- ")
    ]


def _run_evaluator(tmp_path: Path, result: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["NEEDS"] = json.dumps({"tests": {"result": result}})
    env["GITHUB_OUTPUT"] = str(tmp_path / "github-output")
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", _evaluate_script()],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


@pytest.mark.parametrize("result", ["success", "skipped"])
def test_required_check_aggregate_accepts_only_safe_results(
    tmp_path: Path, result: str
) -> None:
    completed = _run_evaluator(tmp_path, result)
    assert completed.returncode == 0, completed.stderr


@pytest.mark.parametrize(
    "result", ["failure", "cancelled", "timed_out", "action_required"]
)
def test_required_check_aggregate_rejects_non_success_terminal_results(
    tmp_path: Path, result: str
) -> None:
    completed = _run_evaluator(tmp_path, result)
    assert completed.returncode != 0
    assert f"tests={result}" in completed.stdout


def test_required_check_aggregate_depends_on_docker_image_proof() -> None:
    assert "docker" in _all_checks_needs()
