#!/usr/bin/env python3
"""Check added dependency lines for missing upper bounds."""

from __future__ import annotations

import argparse
import re
import subprocess

_DEP_WITH_FLOOR = re.compile(r'"[A-Za-z0-9_.-]+(?:\[[^\]]*\])?>=[ 0-9.]+"')


def _changed_pyproject_lines(base: str, head: str, event: str) -> list[str]:
    if event != "pull_request" or not base or not head:
        return []
    diff = subprocess.run(
        ["git", "diff", f"{base}...{head}", "--", "pyproject.toml"],
        text=True,
        capture_output=True,
        check=False,
    )
    if diff.returncode not in (0, 1):
        raise SystemExit(diff.stderr or diff.stdout)
    return [line[1:] for line in diff.stdout.splitlines() if line.startswith("+") and not line.startswith("+++")]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="")
    parser.add_argument("--event", default="")
    args = parser.parse_args()

    violations: list[str] = []
    for line in _changed_pyproject_lines(args.base, args.head, args.event):
        for match in _DEP_WITH_FLOOR.findall(line):
            if ",<" not in match and "git+" not in match:
                violations.append(match)

    if violations:
        print("::error::PyPI dependencies without upper bounds detected:")
        for violation in violations:
            print(f"::error::{violation}")
        return 1
    print("Dependency upper-bound check OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
