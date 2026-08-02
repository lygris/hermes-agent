#!/usr/bin/env python3
"""Rerun failed jobs for the exact CI run associated with a labeled PR.

This intentionally uses only Python's standard library. Self-hosted runners may
not have the GitHub CLI installed, and a missing ``gh`` must never turn the
``ci-reviewed`` label path into a false successful no-op.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass


class RerunError(RuntimeError):
    """A fail-closed rerun error safe to print to CI logs."""


@dataclass(frozen=True)
class PullRequestHead:
    sha: str
    repo_full_name: str


@dataclass(frozen=True)
class WorkflowRun:
    run_id: int
    status: str
    created_at: str


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api-url", default="https://api.github.com")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--pull-request", required=True, type=int)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--workflow", default="ci.yml")
    parser.add_argument("--wait-seconds", type=int, default=2100)
    parser.add_argument("--poll-interval", type=int, default=15)
    return parser.parse_args()


def _headers(token: str, user_agent: str = "hermes-label-rerun") -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": user_agent,
    }


def _request_json(
    *,
    api_url: str,
    path: str,
    token: str,
    method: str = "GET",
    expected_statuses: Iterable[int] = (200,),
) -> object:
    url = f"{api_url.rstrip('/')}{path}"
    request = urllib.request.Request(url, method=method, headers=_headers(token))
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            if response.status not in set(expected_statuses):
                raise RerunError(f"GitHub API returned HTTP {response.status} for {method} {path}")
            raw = response.read()
    except urllib.error.HTTPError as exc:
        # Do not include response bodies: they can contain diagnostics we do not
        # control. The path never contains credentials.
        raise RerunError(f"GitHub API returned HTTP {exc.code} for {method} {path}") from exc
    except OSError as exc:
        raise RerunError(f"GitHub API request failed for {method} {path}: {exc.__class__.__name__}") from exc

    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RerunError(f"GitHub API returned malformed JSON for {method} {path}") from exc


def _repo_path(repository: str) -> str:
    if repository.count("/") != 1 or not all(repository.split("/")):
        raise RerunError("repository must be in owner/name form")
    return urllib.parse.quote(repository, safe="/")


def _fetch_live_pr_head(*, api_url: str, repository: str, pull_request: int, token: str) -> PullRequestHead:
    repo = _repo_path(repository)
    payload = _request_json(
        api_url=api_url,
        path=f"/repos/{repo}/pulls/{pull_request}",
        token=token,
    )
    if not isinstance(payload, dict):
        raise RerunError("GitHub PR API returned a non-object payload")
    head = payload.get("head")
    if not isinstance(head, dict):
        raise RerunError("GitHub PR API returned a malformed head payload")
    sha = head.get("sha")
    repo_obj = head.get("repo")
    repo_full_name = repo_obj.get("full_name") if isinstance(repo_obj, dict) else None
    if not isinstance(sha, str) or not sha:
        raise RerunError("GitHub PR API returned a malformed head sha")
    if not isinstance(repo_full_name, str) or not repo_full_name:
        raise RerunError("GitHub PR API returned a malformed head repository")
    return PullRequestHead(sha=sha, repo_full_name=repo_full_name)


def _run_is_bound_to_pr(run: dict, *, pull_request: int, head_sha: str, head_repo: str) -> bool:
    if run.get("head_sha") != head_sha:
        return False
    run_repo = run.get("head_repository")
    if not isinstance(run_repo, dict) or run_repo.get("full_name") != head_repo:
        return False

    pull_requests = run.get("pull_requests")
    if not isinstance(pull_requests, list) or not pull_requests:
        return False

    for pr in pull_requests:
        if not isinstance(pr, dict) or pr.get("number") != pull_request:
            continue
        pr_head = pr.get("head")
        if not isinstance(pr_head, dict) or pr_head.get("sha") != head_sha:
            continue
        pr_head_repo = pr_head.get("repo")
        if not isinstance(pr_head_repo, dict) or pr_head_repo.get("full_name") != head_repo:
            continue
        return True
    return False


def _extract_matching_runs(
    payload: object,
    *,
    pull_request: int,
    head_sha: str,
    head_repo: str,
) -> list[WorkflowRun]:
    if not isinstance(payload, dict):
        raise RerunError("GitHub workflow-runs API returned a non-object payload")
    raw_runs = payload.get("workflow_runs")
    if not isinstance(raw_runs, list):
        raise RerunError("GitHub workflow-runs API returned a malformed workflow_runs payload")

    runs: list[WorkflowRun] = []
    for run in raw_runs:
        if not isinstance(run, dict) or not _run_is_bound_to_pr(
            run,
            pull_request=pull_request,
            head_sha=head_sha,
            head_repo=head_repo,
        ):
            continue
        run_id = run.get("id")
        status = run.get("status")
        created_at = run.get("created_at")
        if not isinstance(run_id, int) or not isinstance(status, str) or not isinstance(created_at, str):
            continue
        runs.append(WorkflowRun(run_id=run_id, status=status, created_at=created_at))

    runs.sort(key=lambda item: item.created_at, reverse=True)
    return runs


def _find_latest_ci_run(
    *,
    api_url: str,
    repository: str,
    pull_request: int,
    head_sha: str,
    head_repo: str,
    workflow: str,
    token: str,
) -> WorkflowRun:
    repo = _repo_path(repository)
    workflow_id = urllib.parse.quote(workflow, safe="")
    query = urllib.parse.urlencode({"head_sha": head_sha, "event": "pull_request", "per_page": 10})
    payload = _request_json(
        api_url=api_url,
        path=f"/repos/{repo}/actions/workflows/{workflow_id}/runs?{query}",
        token=token,
    )
    matches = _extract_matching_runs(
        payload,
        pull_request=pull_request,
        head_sha=head_sha,
        head_repo=head_repo,
    )
    if not matches:
        raise RerunError("No matching CI run found for this PR head")
    return matches[0]


def _fetch_run_status(*, api_url: str, repository: str, run_id: int, head_sha: str, token: str) -> str:
    repo = _repo_path(repository)
    payload = _request_json(
        api_url=api_url,
        path=f"/repos/{repo}/actions/runs/{run_id}",
        token=token,
    )
    if not isinstance(payload, dict):
        raise RerunError("GitHub run API returned a non-object payload")
    if payload.get("head_sha") not in (None, head_sha):
        raise RerunError("GitHub run head changed while waiting")
    status = payload.get("status")
    if not isinstance(status, str) or not status:
        raise RerunError("GitHub run API returned a malformed status")
    return status


def _wait_for_completion(
    *,
    api_url: str,
    repository: str,
    run: WorkflowRun,
    head_sha: str,
    token: str,
    wait_seconds: int,
    poll_interval: int,
) -> None:
    if run.status == "completed":
        return
    if wait_seconds <= 0:
        raise RerunError(f"CI run {run.run_id} is still {run.status}; refusing false success")

    deadline = time.monotonic() + wait_seconds
    status = run.status
    print(f"Latest CI run {run.run_id} is {status}; waiting for completion...")
    while time.monotonic() < deadline:
        time.sleep(max(poll_interval, 1))
        status = _fetch_run_status(
            api_url=api_url,
            repository=repository,
            run_id=run.run_id,
            head_sha=head_sha,
            token=token,
        )
        print(f"CI run {run.run_id} status: {status}")
        if status == "completed":
            return
    raise RerunError(f"CI run {run.run_id} is still {status} after waiting; refusing false success")


def _rerun_failed_jobs(*, api_url: str, repository: str, run_id: int, token: str) -> None:
    repo = _repo_path(repository)
    _request_json(
        api_url=api_url,
        path=f"/repos/{repo}/actions/runs/{run_id}/rerun-failed-jobs",
        token=token,
        method="POST",
        expected_statuses=(201, 202),
    )


def main() -> int:
    args = _parse_args()
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        print("error: GH_TOKEN is required for label rerun", file=sys.stderr)
        return 2

    try:
        live_head = _fetch_live_pr_head(
            api_url=args.api_url,
            repository=args.repository,
            pull_request=args.pull_request,
            token=token,
        )
        if live_head.sha != args.head_sha:
            raise RerunError(
                "Live PR head does not match event head; refusing to rerun a stale CI run"
            )

        run = _find_latest_ci_run(
            api_url=args.api_url,
            repository=args.repository,
            pull_request=args.pull_request,
            head_sha=args.head_sha,
            head_repo=live_head.repo_full_name,
            workflow=args.workflow,
            token=token,
        )
        print(f"Latest bound CI run: {run.run_id} (status: {run.status})")
        _wait_for_completion(
            api_url=args.api_url,
            repository=args.repository,
            run=run,
            head_sha=args.head_sha,
            token=token,
            wait_seconds=args.wait_seconds,
            poll_interval=args.poll_interval,
        )
        _rerun_failed_jobs(
            api_url=args.api_url,
            repository=args.repository,
            run_id=run.run_id,
            token=token,
        )
    except (RerunError, ValueError) as exc:
        print(f"error: unable to rerun failed CI jobs: {exc}", file=sys.stderr)
        return 2

    print(f"Rerun requested for failed jobs in CI run {run.run_id}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
