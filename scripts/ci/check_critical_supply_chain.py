#!/usr/bin/env python3
"""Scan PR diffs for narrow critical supply-chain attack indicators."""

from __future__ import annotations

import argparse
import subprocess


def _run_git(args: list[str]) -> str:
    completed = subprocess.run(
        ["git", *args],
        text=True,
        capture_output=True,
        check=False,
    )
    if completed.returncode not in (0, 1):
        raise SystemExit(completed.stderr or completed.stdout)
    return completed.stdout


def _diff(base: str, head: str, event: str) -> str:
    if event != "pull_request" or not base or not head:
        return ""
    return _run_git(["diff", f"{base}...{head}", "--", ".", ":!uv.lock", ":!*.lock", ":!package-lock.json", ":!yarn.lock"])


def _changed_files(base: str, head: str, event: str) -> list[str]:
    if event != "pull_request" or not base or not head:
        return []
    out = _run_git(["diff", "--diff-filter=d", "--name-only", f"{base}...{head}"])
    return [line.strip() for line in out.splitlines() if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="")
    parser.add_argument("--event", default="")
    args = parser.parse_args()

    diff = _diff(args.base, args.head, args.event)
    files = _changed_files(args.base, args.head, args.event)
    findings: list[str] = []

    pth_files = [path for path in files if path.endswith(".pth")]
    if pth_files:
        findings.append(".pth file added or modified:\n" + "\n".join(pth_files))

    added_lines = [line for line in diff.splitlines() if line.startswith("+")]
    b64_exec = [
        line
        for line in added_lines
        if ("base64.b64decode" in line.lower() or "base64.decodebytes" in line.lower() or "base64.urlsafe_b64decode" in line.lower())
        and ("exec(" in line.lower() or "eval(" in line.lower())
    ]
    if b64_exec:
        findings.append("base64 decode plus exec/eval on added lines:\n" + "\n".join(b64_exec[:10]))

    obfuscated_subprocess = [
        line
        for line in added_lines
        if ("subprocess.run" in line or "subprocess.Popen" in line or "subprocess.call" in line)
        and ("base64" in line.lower() or "\\x" in line.lower() or "chr(" in line.lower())
    ]
    if obfuscated_subprocess:
        findings.append("subprocess with encoded or obfuscated command:\n" + "\n".join(obfuscated_subprocess[:10]))

    setup_hooks = [
        path
        for path in files
        if path in {"setup.py", "setup.cfg", "sitecustomize.py", "usercustomize.py", "__init__.pth"}
    ]
    if setup_hooks:
        findings.append("install/startup hook file added or modified:\n" + "\n".join(setup_hooks))

    if findings:
        for finding in findings:
            print(f"::error::{finding}")
        return 1
    print("Critical supply-chain scan OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
