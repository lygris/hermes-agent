#!/usr/bin/env python3
"""Verify the downstream private-mirror PR workflow topology.

The mirror intentionally exposes one pull-request Actions lane and one stable
required check context: CI / All required checks pass. This checker fails closed
when another workflow grows a pull_request-capable trigger or the required job
is renamed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

EXPECTED_PR_WORKFLOW = "ci.yaml"
EXPECTED_JOB_ID = "all-checks-pass"
EXPECTED_JOB_NAME = "All required checks pass"
EXPECTED_RUNNER = ["self-hosted", "Linux", "X64", "nesseth-org", "docker-build"]
EXPECTED_RUNNER_TEXT = "[self-hosted, Linux, X64, nesseth-org, docker-build]"
PR_CAPABLE_EVENTS = {"pull_request", "pull_request_target"}
EXPECTED_OSV_LOCKFILES = [
    "uv.lock",
    "package-lock.json",
    "website/package-lock.json",
    "plugins/platforms/photon/sidecar/package-lock.json",
    "scripts/whatsapp-bridge/package-lock.json",
    "docker/gitnexus/package-lock.json",
]
OSV_LOCKFILE_WORKFLOWS = ("ci.yaml", "osv-scanner.yml")


def _strip_comment(value: str) -> str:
    in_single = False
    in_double = False
    for idx, char in enumerate(value):
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif char == "#" and not in_single and not in_double:
            return value[:idx].rstrip()
    return value.rstrip()


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _split_mapping_line(line: str) -> tuple[str, str] | None:
    stripped = _strip_comment(line).strip()
    if not stripped or stripped.startswith("#") or ":" not in stripped:
        return None
    key, value = stripped.split(":", 1)
    return _unquote(key), value.strip()


def _parse_inline_events(value: str) -> tuple[set[str], str | None]:
    value = _strip_comment(value).strip()
    if not value:
        return set(), None
    if value.startswith("["):
        if not value.endswith("]"):
            return set(), "malformed inline event list"
        inner = value[1:-1].strip()
        if not inner:
            return set(), None
        return {_unquote(item) for item in (part.strip() for part in inner.split(",")) if item}, None
    if any(char in value for char in "[]{}"):
        return set(), "malformed event trigger"
    return {_unquote(value)}, None


def _indent_width(value: str) -> int:
    return len(value) - len(value.lstrip(" "))


def _workflow_events(lines: list[str]) -> tuple[set[str], str | None]:
    on_entries: list[tuple[int, str, int]] = []
    for idx, raw in enumerate(lines):
        if raw.startswith((" ", "\t")):
            continue
        parsed = _split_mapping_line(raw)
        if parsed is None:
            continue
        key, value = parsed
        if key == "on":
            on_entries.append((idx, value, _indent_width(raw)))
    if len(on_entries) > 1:
        return set(), "duplicate top-level on trigger"
    if not on_entries:
        return set(), None

    on_idx, on_value, on_indent = on_entries[0]
    inline_events, error = _parse_inline_events(on_value)
    if error:
        return set(), error
    events = set(inline_events)
    on_start = on_idx + 1 if not inline_events else None
    if on_start is None:
        return events, None

    event_indent: int | None = None
    for raw in lines[on_start:]:
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            return set(), "tabs are not supported in workflow triggers"
        if raw and not raw.startswith((" ", "#")):
            break
        stripped_raw = _strip_comment(raw)
        stripped = stripped_raw.strip()
        if not stripped:
            continue
        indent = _indent_width(raw)
        if indent <= on_indent:
            break
        if event_indent is None:
            event_indent = indent
        elif indent > event_indent:
            continue
        elif indent < event_indent:
            return set(), "ambiguous event indentation"
        if stripped.startswith("-"):
            event = _unquote(stripped[1:].strip())
            if event:
                events.add(event)
            continue
        parsed = _split_mapping_line(stripped)
        if parsed is None:
            return set(), "malformed event mapping"
        key, _value = parsed
        events.add(key)
    return events, None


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
    events, _error = _workflow_events(lines)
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


def _inline_list_from_block(block: list[str], key: str) -> list[str] | None:
    prefix = f"    {key}:"
    for line in block:
        if not line.startswith(prefix):
            continue
        value = _strip_comment(line.split(":", 1)[1]).strip()
        if not value.startswith("[") or not value.endswith("]"):
            return None
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_unquote(part.strip()) for part in inner.split(",") if part.strip()]
    return None


def _shell_array_values(lines: list[str], name: str) -> list[list[str]]:
    arrays: list[list[str]] = []
    for idx, line in enumerate(lines):
        if line.strip() != f"{name}=(":
            continue
        values: list[str] = []
        for raw in lines[idx + 1 :]:
            stripped = _strip_comment(raw).strip()
            if stripped == ")":
                arrays.append(values)
                break
            if not stripped:
                continue
            values.append(_unquote(stripped))
    return arrays


def _check_osv_lockfile_contract(workflow: Path, lines: list[str]) -> list[str]:
    arrays = _shell_array_values(lines, "lockfiles")
    if not arrays:
        return [f"{workflow}: expected an explicit lockfiles=(...) OSV scan list"]

    errors: list[str] = []
    expected = set(EXPECTED_OSV_LOCKFILES)
    for values in arrays:
        actual = set(values)
        missing = sorted(expected - actual)
        unexpected = sorted(actual - expected)
        if missing:
            errors.append(f"{workflow}: OSV lockfile scan list is missing {missing!r}")
        if unexpected:
            errors.append(f"{workflow}: OSV lockfile scan list has unreviewed entries {unexpected!r}")
    return errors


def check(root: Path) -> list[str]:
    workflows_dir = root / ".github" / "workflows"
    errors: list[str] = []
    workflows = sorted(workflows_dir.glob("*.yml")) + sorted(workflows_dir.glob("*.yaml"))
    if not workflows:
        return [f"{workflows_dir}: no workflow files found"]

    pr_workflows: list[str] = []
    for workflow in workflows:
        lines = workflow.read_text(encoding="utf-8").splitlines()
        events, event_error = _workflow_events(lines)
        if event_error:
            errors.append(f"{workflow}: could not parse workflow trigger: {event_error}")
            continue
        if events & PR_CAPABLE_EVENTS:
            pr_workflows.append(workflow.name)

    if pr_workflows != [EXPECTED_PR_WORKFLOW]:
        errors.append(
            "expected exactly one pull_request-capable workflow "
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
    runner = _inline_list_from_block(job, "runs-on")
    if job_name != EXPECTED_JOB_NAME:
        errors.append(
            f"{ci_path}: required job name must be {EXPECTED_JOB_NAME!r}, "
            f"found {job_name!r}"
        )
    if runner != EXPECTED_RUNNER:
        errors.append(
            f"{ci_path}: required job must run on {EXPECTED_RUNNER_TEXT}, "
            f"found {runner!r}"
        )
    if any(line.startswith("    strategy:") for line in job):
        errors.append(f"{ci_path}: required PR job must not define a matrix strategy")

    for workflow_name in OSV_LOCKFILE_WORKFLOWS:
        workflow_path = workflows_dir / workflow_name
        if not workflow_path.exists():
            errors.append(f"{workflow_path}: expected OSV lockfile workflow to exist")
            continue
        workflow_lines = workflow_path.read_text(encoding="utf-8").splitlines()
        errors.extend(_check_osv_lockfile_contract(workflow_path, workflow_lines))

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
    print(
        "PR workflow topology OK: one pull_request-capable workflow, "
        f"one self-hosted required job on {EXPECTED_RUNNER_TEXT}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
