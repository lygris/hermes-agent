#!/usr/bin/env python3
"""Run only the JavaScript/TypeScript workspace checks a PR can affect.

The private mirror has one consolidated PR job, but that job should not inherit
upstream's "run every workspace and desktop packaging check" behavior for every
CI-only change. This helper keeps the JS lane proportional while failing open
for push/non-PR runs and dependency changes.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections.abc import Sequence

Command = tuple[str, ...]

BOOTSTRAP_CHECK: Command = ("npm", "run", "--workspace", "@hermes/bootstrap-installer", "check")
SHARED_CHECK: Command = ("npm", "run", "--workspace", "@hermes/shared", "check")
DESKTOP_LINT: Command = ("npm", "run", "--workspace", "hermes", "check:lint")
DESKTOP_UI_TESTS: Command = ("npm", "run", "--workspace", "hermes", "check:test:ui")
DESKTOP_PLATFORM_TESTS: Command = ("npm", "run", "--workspace", "hermes", "test:desktop:platforms")
TUI_CHECK: Command = ("npm", "run", "--workspace", "hermes-tui", "check")
WEB_CHECK: Command = ("npm", "run", "--workspace", "web", "check")
ROOT_TESTS_CHECK: Command = ("npm", "run", "--workspace", "@hermes/root-tests", "check")

# Intentionally excludes apps/desktop's `test:desktop:all`: that mode builds and
# validates packaged desktop artifacts, which is release/manual coverage rather
# than a required private-mirror PR gate.
ALL_WORKSPACE_CHECKS: tuple[Command, ...] = (
    BOOTSTRAP_CHECK,
    SHARED_CHECK,
    DESKTOP_LINT,
    DESKTOP_UI_TESTS,
    DESKTOP_PLATFORM_TESTS,
    TUI_CHECK,
    WEB_CHECK,
    ROOT_TESTS_CHECK,
)


def _changed_files(base: str | None, head: str | None) -> list[str]:
    if not base or not head:
        return []
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", base, head],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
        )
    except subprocess.CalledProcessError:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _dedupe(commands: Sequence[Command]) -> list[Command]:
    seen: set[Command] = set()
    ret: list[Command] = []
    for command in commands:
        if command not in seen:
            seen.add(command)
            ret.append(command)
    return ret


def select_commands(files: Sequence[str], *, event_name: str) -> list[Command]:
    """Return ordered npm checks for changed JS/TS paths.

    Pull requests run only affected workspaces. Push/manual events and root npm
    dependency changes fail open to the full lightweight workspace suite.
    """

    normalized = [f.strip() for f in files if f.strip()]
    if event_name != "pull_request" or any(f in {"package.json", "package-lock.json"} for f in normalized):
        return list(ALL_WORKSPACE_CHECKS)

    commands: list[Command] = []
    for path in normalized:
        if path.startswith("apps/bootstrap-installer/"):
            commands.append(BOOTSTRAP_CHECK)
        elif path.startswith("apps/shared/"):
            # Shared UI/types feed desktop, TUI, and web packages.
            commands.extend(ALL_WORKSPACE_CHECKS)
        elif path.startswith("apps/desktop/"):
            commands.extend((DESKTOP_LINT, DESKTOP_UI_TESTS, DESKTOP_PLATFORM_TESTS))
        elif path.startswith("ui-tui/"):
            commands.append(TUI_CHECK)
        elif path.startswith("web/"):
            commands.append(WEB_CHECK)
        elif path.startswith("tests-js/"):
            commands.append(ROOT_TESTS_CHECK)

    return _dedupe(commands)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base")
    parser.add_argument("--head")
    parser.add_argument("--event-name", default="pull_request")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    files = _changed_files(args.base, args.head)
    commands = select_commands(files, event_name=args.event_name)

    print("Changed JS-relevant files:")
    for file in files:
        print(f"  {file}")
    if not commands:
        print("No JS/TS workspace checks required for this diff.")
        return 0

    print("Selected JS/TS workspace checks:")
    for command in commands:
        print("  " + " ".join(command))

    if args.dry_run:
        return 0

    for command in commands:
        subprocess.run(command, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
