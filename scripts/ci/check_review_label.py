#!/usr/bin/env python3
"""Read a pull request label through GitHub's REST API without GitHub CLI."""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api-url", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--pull-request", required=True, type=int)
    parser.add_argument("--label", required=True)
    parser.add_argument("--output", required=True, type=Path)
    return parser.parse_args()


def _fetch_labels(*, api_url: str, repository: str, pull_request: int, token: str) -> set[str]:
    quoted_repository = urllib.parse.quote(repository, safe="/")
    url = (
        f"{api_url.rstrip('/')}/repos/{quoted_repository}/issues/{pull_request}/labels"
        "?per_page=100"
    )
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "hermes-review-label-gate",
        },
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        if response.status != 200:
            raise RuntimeError(f"GitHub labels API returned HTTP {response.status}")
        payload = json.load(response)

    if not isinstance(payload, list):
        raise RuntimeError("GitHub labels API returned a non-list payload")

    labels: set[str] = set()
    for item in payload:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise RuntimeError("GitHub labels API returned a malformed label entry")
        labels.add(item["name"])
    return labels


def main() -> int:
    args = _parse_args()
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        print("error: GH_TOKEN is required for the live label check", file=sys.stderr)
        return 2

    try:
        labels = _fetch_labels(
            api_url=args.api_url,
            repository=args.repository,
            pull_request=args.pull_request,
            token=token,
        )
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: unable to read live pull request labels: {exc}", file=sys.stderr)
        return 2

    present = args.label in labels
    with args.output.open("a", encoding="utf-8") as output:
        output.write(f"ci_reviewed={'true' if present else 'false'}\n")
    print(f"{args.label} label {'present' if present else 'missing'}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
