#!/usr/bin/env python3
"""Verify the downstream private-mirror PR workflow topology.

The mirror intentionally exposes one pull-request Actions lane and one stable
required check context: CI / All required checks pass. This checker fails closed
when another workflow grows a pull_request trigger or the required job is renamed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

EXPECTED_PR_WORKFLOW = "ci.yml"
EXPECTED_JOB_ID = "all-checks-pass"
EXPECTED_JOB_NAME = "All required checks pass"
EXPECTED_RUNNER = "ubuntu-latest"


def _top_level_block(lines: list[str], key: str) -> list[str]:
    start: int | None = None
    for idx, line in enumerate(lines):
        if line == f"{key}:":
            start = idx + 1
            break
    if start is None:
        return []
    end = len(lines)
    for idx in range(start, len(lines)):
        line = lines[idx]
        if line and not line.startswith((" ", "#")) and line.endswith(":"):
            end = idx
            break
    return lines[start:end]


def _event_names(lines: list[str]) -> set[str]:
    on_block = _top_level_block(lines, "on")
    events: set[str] = set()
    for raw in on_block:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw.startswith(" "):
            events.add(stripped.strip("[]'\""))
        elif raw.startswith("  ") and not raw.startswith("    "):
            events.add(stripped.split(":", 1)[0].strip("- ' \""))
    return events


def _job_block(lines: list[str], job_id: str) -> list[str]:
    jobs = _top_level_block(lines, "jobs")
    start: int | None = None
    for idx, line in enumerate(jobs):
        if line == f"  {job_id}:":
            start = idx + 1
            break
    if start is None:
        return []
    end = len(jobs)
    for idx in range(start, len(jobs)):
        line = jobs[idx]
        if line.startswith("  ") and not line.startswith("    ") and line.endswith(":"):
            end = idx
            break
    return jobs[start:end]


def _job_ids(lines: list[str]) -> list[str]:
    ids: list[str] = []
    for line in _top_level_block(lines, "jobs"):
        if line.startswith("  ") and not line.startswith("    ") and line.endswith(":"):
            ids.append(line.strip()[:-1])
    return ids


def _scalar_from_block(block: list[str], key: str) -> str | None:
    prefix = f"    {key}:"
    for line in block:
        if line.startswith(prefix):
            return line.split(":", 1)[1].strip().strip('"\'')
    return None


def check(root: Path) -> list[str]:
    workflows_dir = root / ".github" / "workflows"
    errors: list[str] = []
    workflows = sorted(workflows_dir.glob("*.yml")) + sorted(workflows_dir.glob("*.yaml"))
    if not workflows:
        return [f"{workflows_dir}: no workflow files found"]

    pr_workflows: list[str] = []
    for workflow in workflows:
        lines = workflow.read_text(encoding="utf-8").splitlines()
        events = _event_names(lines)
        if "pull_request" in events or "pull_request_target" in events:
            pr_workflows.append(workflow.name)

    if pr_workflows != [EXPECTED_PR_WORKFLOW]:
        errors.append(
            "expected exactly one pull_request workflow "
            f"[{EXPECTED_PR_WORKFLOW!r}], found {pr_workflows!r}"
        )

    ci_path = workflows_dir / EXPECTED_PR_WORKFLOW
    ci_lines = ci_path.read_text(encoding="utf-8").splitlines()
    job_ids = _job_ids(ci_lines)
    if not job_ids:
        errors.append(f"{ci_path}: jobs must be a mapping")
        return errors

    if job_ids != [EXPECTED_JOB_ID]:
        errors.append(
            f"{ci_path}: expected the only job to be {EXPECTED_JOB_ID!r}, "
            f"found {job_ids!r}"
        )
        return errors

    job = _job_block(ci_lines, EXPECTED_JOB_ID)
    if not job:
        errors.append(f"{ci_path}: {EXPECTED_JOB_ID} job must be a mapping")
        return errors

    job_name = _scalar_from_block(job, "name")
    runner = _scalar_from_block(job, "runs-on")
    if job_name != EXPECTED_JOB_NAME:
        errors.append(
            f"{ci_path}: required job name must be {EXPECTED_JOB_NAME!r}, "
            f"found {job_name!r}"
        )
    if runner != EXPECTED_RUNNER:
        errors.append(
            f"{ci_path}: required job must run on {EXPECTED_RUNNER!r}, "
            f"found {runner!r}"
        )
    if any(line.startswith("    strategy:") for line in job):
        errors.append(f"{ci_path}: required PR job must not define a matrix strategy")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args(argv)

    errors = check(args.root.resolve())
    if errors:
        for error in errors:
            print(f"::error::{error}", file=sys.stderr)
        return 1
    print("PR workflow topology OK: one pull_request workflow, one ubuntu-latest required job")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
