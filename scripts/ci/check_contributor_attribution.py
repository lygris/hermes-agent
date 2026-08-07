#!/usr/bin/env python3
"""Check PR commit-author emails against the contributor map.

The check fails closed for real human author emails that are not mapped, but
ignores known machine accounts and bot-style noreply addresses. This keeps
release attribution honest without fabricating GitHub usernames for CI agents.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRIBUTOR_EMAILS_DIR = REPO_ROOT / "contributors" / "emails"
RELEASE_PY = REPO_ROOT / "scripts" / "release.py"

IGNORED_EMAIL_PATTERNS = (
    re.compile(r"teknium", re.IGNORECASE),
    re.compile(r"noreply@github\.com\Z", re.IGNORECASE),
    re.compile(r"dependabot", re.IGNORECASE),
    re.compile(r"github-actions", re.IGNORECASE),
    re.compile(r"anthropic\.com\Z", re.IGNORECASE),
    re.compile(r"cursor\.com\Z", re.IGNORECASE),
)

# Machine/agent commit identities that should not be credited as human
# contributors. Do not map these to a GitHub login: that would fabricate
# attribution in release notes.
IGNORED_MACHINE_EMAILS = {
    "codex@nesseth.org",
}

GITHUB_ID_LOGIN_NOREPLY_RE = re.compile(r"\+.*@users\.noreply\.github\.com\Z", re.IGNORECASE)


def run_git(args: list[str]) -> str:
    return subprocess.check_output(
        ["git", *args],
        cwd=REPO_ROOT,
        text=True,
        encoding="utf-8",
    ).strip()


def is_ignored_email(email: str) -> bool:
    if email in IGNORED_MACHINE_EMAILS:
        return True
    if GITHUB_ID_LOGIN_NOREPLY_RE.search(email):
        return True
    return any(pattern.search(email) for pattern in IGNORED_EMAIL_PATTERNS)


def is_mapped_email(email: str) -> bool:
    if (CONTRIBUTOR_EMAILS_DIR / email).is_file():
        return True
    try:
        return f'"{email}"' in RELEASE_PY.read_text(encoding="utf-8")
    except OSError:
        return False


def collect_new_emails(base_ref: str, head_ref: str) -> list[str]:
    merge_base = run_git(["merge-base", base_ref, head_ref])
    raw = run_git(["log", f"{merge_base}..{head_ref}", "--format=%ae", "--no-merges"])
    return sorted({line.strip() for line in raw.splitlines() if line.strip()})


def author_for_email(email: str, head_ref: str) -> str:
    return run_git(["log", head_ref, f"--author={email}", "--format=%an", "-1"])


def build_review_status(missing: list[tuple[str, str]]) -> str:
    detail = "\n".join(f"{email} ({author})" for email, author in missing)
    how_to_fix = (
        "Add a conflict-free contributor mapping file after verifying the GitHub username:\n"
        "```\n"
        "python3 scripts/add_contributor.py <email> <github-username>\n"
        "```\n"
        "To find a public GitHub username for an email when one exists:\n"
        "```\n"
        "gh api 'search/users?q=EMAIL+in:email' --jq '.items[0].login'\n"
        "```\n"
        "If the email belongs to a bot or machine account, add it to the explicit ignored machine-account list instead of mapping it to a human.\n"
    )
    return json.dumps(
        [
            {
                "source": "contributor attribution",
                "results": [
                    {
                        "kind": "action_required",
                        "title": "Unmapped contributor email(s)",
                        "summary": "New contributor email(s) are not in the contributor mapping.",
                        "detail": detail,
                        "how_to_fix": how_to_fix,
                    }
                ],
            }
        ],
        separators=(",", ":"),
    )


def write_output(path: str | None, review_status: str) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"review_status={review_status}\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-ref", default="origin/main")
    parser.add_argument("--head-ref", default="HEAD")
    parser.add_argument("--output")
    args = parser.parse_args()

    emails = collect_new_emails(args.base_ref, args.head_ref)
    if not emails:
        print("No new commits to check.")
        write_output(args.output, "[]")
        return 0

    missing: list[tuple[str, str]] = []
    for email in emails:
        if is_ignored_email(email) or is_mapped_email(email):
            continue
        missing.append((email, author_for_email(email, args.head_ref)))

    if not missing:
        print("✅ All contributor emails are mapped or explicitly ignored.")
        write_output(args.output, "[]")
        return 0

    print("\n⚠️  New contributor email(s) without a mapping:\n")
    for email, author in missing:
        print(f"  {email} ({author})")
    print("\nAdd a mapping file (do NOT edit AUTHOR_MAP in release.py):")
    for email, _author in missing:
        print(f"    python3 scripts/add_contributor.py {email} <github-username>")
    print("\nTo find the GitHub username for an email:")
    print("  gh api 'search/users?q=EMAIL+in:email' --jq '.items[0].login'")
    print("\nIf this is a bot or machine account, add it to IGNORED_MACHINE_EMAILS instead of mapping it to a human.")

    write_output(args.output, build_review_status(missing))
    return 1


if __name__ == "__main__":
    sys.exit(main())
