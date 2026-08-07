"""Bounded Kanban recovery controller.

This module is intentionally policy-thin: it reconciles only typed board state
and explicit recovery metadata.  It does not infer authority from free-form
comments, labels, or task prose.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
import re
import time
from typing import Any, Callable, Optional
from urllib import error, parse, request

from hermes_cli import kanban_db as kb

_ALLOWED_SUCCESS_CONCLUSIONS = {"success", "skipped", "neutral"}
_FAILURE_OUTCOMES = {"spawn_failed", "crashed", "timed_out", "stale", "gave_up"}
_GITHUB_PR_RE = re.compile(
    r"^https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/pull/(?P<number>\d+)/?$",
    re.IGNORECASE,
)


@dataclass
class RecoveryAction:
    task_id: str
    action: str
    reason: str
    applied: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "action": self.action,
            "reason": self.reason,
            "applied": self.applied,
            "metadata": self.metadata,
        }


@dataclass
class RecoveryReport:
    dry_run: bool
    actions: list[RecoveryAction] = field(default_factory=list)
    diagnostics: list[RecoveryAction] = field(default_factory=list)
    reclaimed: int = 0
    stale: list[str] = field(default_factory=list)
    crashed: list[str] = field(default_factory=list)
    timed_out: list[str] = field(default_factory=list)
    promoted: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "reclaimed": self.reclaimed,
            "stale": self.stale,
            "crashed": self.crashed,
            "timed_out": self.timed_out,
            "promoted": self.promoted,
            "actions": [a.to_dict() for a in self.actions],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


class GithubReadbackError(RuntimeError):
    """Raised when an exact GitHub PR readback cannot be completed."""


GithubClient = Callable[[str, str, int], dict[str, Any]]
CheckClient = Callable[[str, str, str], list[dict[str, Any]]]


def parse_recovery_metadata(raw: Any) -> dict[str, Any]:
    """Return a typed recovery metadata dict, or {} when absent/invalid."""
    if isinstance(raw, dict):
        meta = raw
    elif isinstance(raw, str) and raw.strip():
        try:
            meta = json.loads(raw)
        except json.JSONDecodeError:
            return {}
    else:
        return {}
    if not isinstance(meta, dict):
        return {}
    try:
        version = int(meta.get("version") or 0)
    except (TypeError, ValueError):
        return {}
    if version != 1:
        return {}
    return meta


def _task_recovery_metadata(row: Any) -> dict[str, Any]:
    try:
        raw = row["recovery_metadata"]
    except Exception:
        raw = None
    return parse_recovery_metadata(raw)


def set_task_recovery_metadata(
    conn,
    task_id: str,
    metadata: Optional[dict[str, Any]],
    *,
    actor: str = "recovery",
) -> bool:
    """Persist explicit typed recovery metadata on a task."""
    now = int(time.time())
    payload = None if metadata is None else json.dumps(metadata, ensure_ascii=False, sort_keys=True)
    with kb.write_txn(conn):
        cur = conn.execute(
            "UPDATE tasks SET recovery_metadata = ? WHERE id = ?",
            (payload, task_id),
        )
        if cur.rowcount != 1:
            return False
        kb._append_event(
            conn,
            task_id,
            "recovery_metadata_updated",
            {
                "actor": actor,
                "cleared": metadata is None,
                "at": now,
                "version": (metadata or {}).get("version") if metadata else None,
            },
        )
    return True


def _allowed(meta: dict[str, Any], action: str) -> bool:
    allowed = meta.get("allowed_actions")
    return isinstance(allowed, list) and action in {str(a) for a in allowed}


def _parse_pr_identity(meta: dict[str, Any]) -> Optional[dict[str, Any]]:
    pr_meta = meta.get("github_pr")
    if not isinstance(pr_meta, dict):
        return None
    owner = str(pr_meta.get("owner") or "").strip()
    repo = str(pr_meta.get("repo") or "").strip()
    number_raw = pr_meta.get("number")
    url = str(pr_meta.get("url") or "").strip()
    if (not owner or not repo or not number_raw) and url:
        match = _GITHUB_PR_RE.match(url)
        if match:
            owner = owner or match.group("owner")
            repo = repo or match.group("repo")
            number_raw = number_raw or match.group("number")
    try:
        number = int(number_raw)
    except (TypeError, ValueError):
        return None
    head_sha = str(pr_meta.get("head_sha") or "").strip()
    if not owner or not repo or number < 1 or not head_sha:
        return None
    return {
        "owner": owner,
        "repo": repo,
        "number": number,
        "head_sha": head_sha,
        "url": url or f"https://github.com/{owner}/{repo}/pull/{number}",
    }


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "hermes-kanban-recovery",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_github_pr(owner: str, repo: str, number: int) -> dict[str, Any]:
    url = f"https://api.github.com/repos/{parse.quote(owner)}/{parse.quote(repo)}/pulls/{number}"
    req = request.Request(url, headers=_github_headers())
    try:
        with request.urlopen(req, timeout=20) as resp:  # nosec B310 - fixed GitHub API URL
            data = json.loads(resp.read().decode("utf-8"))
    except (OSError, error.HTTPError, json.JSONDecodeError) as exc:
        raise GithubReadbackError(f"failed to read GitHub PR {owner}/{repo}#{number}: {exc}") from exc
    if not isinstance(data, dict):
        raise GithubReadbackError(f"GitHub PR {owner}/{repo}#{number} returned non-object JSON")
    return data


def fetch_github_check_runs(owner: str, repo: str, head_sha: str) -> list[dict[str, Any]]:
    url = (
        f"https://api.github.com/repos/{parse.quote(owner)}/{parse.quote(repo)}"
        f"/commits/{parse.quote(head_sha)}/check-runs?per_page=100"
    )
    headers = _github_headers()
    headers["Accept"] = "application/vnd.github+json"
    req = request.Request(url, headers=headers)
    try:
        with request.urlopen(req, timeout=20) as resp:  # nosec B310 - fixed GitHub API URL
            data = json.loads(resp.read().decode("utf-8"))
    except (OSError, error.HTTPError, json.JSONDecodeError) as exc:
        raise GithubReadbackError(f"failed to read check-runs for {owner}/{repo}@{head_sha}: {exc}") from exc
    runs = data.get("check_runs", []) if isinstance(data, dict) else []
    return [r for r in runs if isinstance(r, dict)]


def _exact_pr_readback(
    pr_id: dict[str, Any],
    github_client: Optional[GithubClient],
) -> dict[str, Any]:
    client = github_client or fetch_github_pr
    pr = client(pr_id["owner"], pr_id["repo"], pr_id["number"])
    live_head = str(((pr.get("head") or {}).get("sha")) or "").strip()
    if live_head != pr_id["head_sha"]:
        raise GithubReadbackError(
            "GitHub PR head mismatch: "
            f"expected {pr_id['head_sha']} read {live_head or '<missing>'}"
        )
    return pr


def _checks_passed(
    pr_id: dict[str, Any],
    check_client: Optional[CheckClient],
) -> tuple[bool, dict[str, Any]]:
    client = check_client or fetch_github_check_runs
    runs = client(pr_id["owner"], pr_id["repo"], pr_id["head_sha"])
    if not runs:
        return False, {"check_runs": 0, "failed": ["no check-runs returned"]}
    failed = []
    pending = []
    for run in runs:
        name = run.get("name") or run.get("external_id") or "<unnamed>"
        status = run.get("status")
        conclusion = run.get("conclusion")
        if status != "completed":
            pending.append(str(name))
            continue
        if str(conclusion or "").lower() not in _ALLOWED_SUCCESS_CONCLUSIONS:
            failed.append(f"{name}: {conclusion or status}")
    ok = not failed and not pending
    return ok, {"check_runs": len(runs), "failed": failed, "pending": pending}


def _latest_failure_run(conn, task_id: str) -> Optional[Any]:
    return conn.execute(
        "SELECT * FROM task_runs WHERE task_id = ? AND ended_at IS NOT NULL "
        "ORDER BY ended_at DESC, id DESC LIMIT 1",
        (task_id,),
    ).fetchone()


def _effective_failure_limit(row: Any, default: int) -> int:
    try:
        override = row["max_retries"]
    except Exception:
        override = None
    if override is not None:
        try:
            return max(1, int(override))
        except (TypeError, ValueError):
            return max(1, int(default))
    return max(1, int(default))


def _backoff_delay(failures: int, *, base_seconds: int, max_seconds: int) -> int:
    if failures <= 0 or base_seconds <= 0:
        return 0
    delay = base_seconds * (2 ** max(0, failures - 1))
    return min(delay, max_seconds) if max_seconds > 0 else delay


def _set_backoff_if_needed(
    conn,
    row: Any,
    report: RecoveryReport,
    *,
    dry_run: bool,
    now: int,
    base_seconds: int,
    max_seconds: int,
    failure_limit: int,
) -> None:
    task_id = row["id"]
    if row["status"] != "ready":
        return
    failures = int(row["consecutive_failures"] or 0)
    if failures <= 0 or failures >= _effective_failure_limit(row, failure_limit):
        return
    latest = _latest_failure_run(conn, task_id)
    if latest is None or latest["outcome"] not in _FAILURE_OUTCOMES or latest["ended_at"] is None:
        return
    delay = _backoff_delay(failures, base_seconds=base_seconds, max_seconds=max_seconds)
    if delay <= 0:
        return
    not_before = int(latest["ended_at"]) + delay
    if not_before <= now:
        return
    current = row["recovery_not_before"] if "recovery_not_before" in row.keys() else None
    action = RecoveryAction(
        task_id=task_id,
        action="retry_backoff",
        reason=f"retry deferred until {not_before} after {failures} failure(s)",
        applied=not dry_run,
        metadata={
            "failures": failures,
            "delay_seconds": delay,
            "not_before": not_before,
            "latest_outcome": latest["outcome"],
        },
    )
    report.actions.append(action)
    if dry_run or current == not_before:
        return
    with kb.write_txn(conn):
        conn.execute(
            "UPDATE tasks SET recovery_not_before = ? WHERE id = ? AND status = 'ready'",
            (not_before, task_id),
        )
        kb._append_event(conn, task_id, "recovery_backoff", action.metadata)


def _recovery_ambiguity_recorded(conn, task_id: str, reason: str) -> bool:
    rows = conn.execute(
        "SELECT payload FROM task_events "
        "WHERE task_id = ? AND kind = 'recovery_ambiguous'",
        (task_id,),
    ).fetchall()
    for row in rows:
        try:
            payload = json.loads(row["payload"] or "{}")
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and payload.get("reason") == reason[:500]:
            return True
    return False


def _ambiguous(
    conn,
    report: RecoveryReport,
    task_id: str,
    reason: str,
    *,
    dry_run: bool,
    metadata: Optional[dict[str, Any]] = None,
) -> None:
    concise_reason = reason[:500]
    if not dry_run and _recovery_ambiguity_recorded(conn, task_id, concise_reason):
        return
    action = RecoveryAction(
        task_id=task_id,
        action="blocked_ambiguous",
        reason=concise_reason,
        applied=not dry_run,
        metadata=metadata or {},
    )
    report.diagnostics.append(action)
    if not dry_run:
        task = kb.get_task(conn, task_id)
        if task and task.status in {"ready", "running"}:
            blocked = kb.block_task(
                conn,
                task_id,
                reason=f"recovery-ambiguous: {reason[:450]}",
                kind="needs_input",
            )
            if not blocked:
                return
        with kb.write_txn(conn):
            kb._append_event(
                conn,
                task_id,
                "recovery_ambiguous",
                {"reason": concise_reason, "metadata": metadata or None},
            )


def _materialize_reviewer(
    conn,
    row: Any,
    meta: dict[str, Any],
    report: RecoveryReport,
    *,
    dry_run: bool,
    github_client: Optional[GithubClient],
    check_client: Optional[CheckClient],
) -> None:
    if row["status"] != "blocked" or not _allowed(meta, "materialize_reviewer"):
        return
    review_meta = meta.get("review")
    if not isinstance(review_meta, dict) or not review_meta.get("required"):
        return
    pr_id = _parse_pr_identity(meta)
    if pr_id is None:
        _ambiguous(conn, report, row["id"], "review recovery metadata is missing exact github_pr owner/repo/number/head_sha", dry_run=dry_run)
        return
    reviewer = str(review_meta.get("reviewer_assignee") or "").strip()
    if not reviewer:
        _ambiguous(conn, report, row["id"], "review recovery metadata has no reviewer_assignee", dry_run=dry_run)
        return
    if review_meta.get("require_independent", True) and reviewer == (row["assignee"] or ""):
        _ambiguous(conn, report, row["id"], "reviewer_assignee must differ from author assignee", dry_run=dry_run)
        return
    try:
        from hermes_cli.profiles import profile_exists
        if not profile_exists(reviewer):
            _ambiguous(conn, report, row["id"], f"reviewer profile {reviewer!r} does not exist", dry_run=dry_run)
            return
    except Exception:
        pass
    try:
        pr = _exact_pr_readback(pr_id, github_client)
    except GithubReadbackError as exc:
        _ambiguous(conn, report, row["id"], str(exc), dry_run=dry_run, metadata=pr_id)
        return
    if pr.get("state") != "open":
        return
    checks_meta = meta.get("checks") if isinstance(meta.get("checks"), dict) else {}
    if checks_meta.get("require_passed"):
        ok, check_data = _checks_passed(pr_id, check_client)
        if not ok:
            _ambiguous(
                conn,
                report,
                row["id"],
                "review prerequisites not met: exact-head checks are not all complete/successful",
                dry_run=dry_run,
                metadata=check_data,
            )
            return
    idem = f"recovery:reviewer:{row['id']}:{pr_id['owner']}/{pr_id['repo']}#{pr_id['number']}:{pr_id['head_sha']}"
    existing = conn.execute(
        "SELECT id FROM tasks WHERE idempotency_key = ? AND status != 'archived'",
        (idem,),
    ).fetchone()
    if existing:
        return
    body = "\n".join([
        "Independent exact-head review request materialized by Kanban recovery.",
        "",
        f"Author task: {row['id']}",
        f"PR: {pr_id['url']}",
        f"Exact head SHA: {pr_id['head_sha']}",
        f"Author assignee: {row['assignee'] or '-'}",
        "",
        "Read-only review only. Do not merge, deploy, restart, mutate credentials, or clean branches.",
        "Post a durable verdict comment, then complete this review task.",
    ])
    action = RecoveryAction(
        task_id=row["id"],
        action="materialize_reviewer",
        reason="blocked source card declares an exact open PR that requires independent review",
        applied=not dry_run,
        metadata={"reviewer_assignee": reviewer, "github_pr": pr_id},
    )
    report.actions.append(action)
    if dry_run:
        return
    reviewer_id = kb.create_task(
        conn,
        title=f"Independent review of {pr_id['owner']}/{pr_id['repo']} PR #{pr_id['number']}",
        body=body,
        assignee=reviewer,
        created_by="kanban-recovery",
        priority=int(row["priority"] or 0),
        idempotency_key=idem,
        skills=["github-code-review"],
        max_retries=1,
    )
    action.metadata["review_task_id"] = reviewer_id
    with kb.write_txn(conn):
        kb._append_event(
            conn,
            row["id"],
            "recovery_reviewer_materialized",
            action.metadata,
        )


def _terminalize_pr_card(
    conn,
    row: Any,
    meta: dict[str, Any],
    report: RecoveryReport,
    *,
    dry_run: bool,
    github_client: Optional[GithubClient],
) -> None:
    if not meta.get("source_only") or not _allowed(meta, "terminalize_pr_closed"):
        return
    if row["status"] not in {"todo", "ready", "blocked", "review"}:
        return
    pr_id = _parse_pr_identity(meta)
    if pr_id is None:
        _ambiguous(conn, report, row["id"], "terminal recovery metadata is missing exact github_pr owner/repo/number/head_sha", dry_run=dry_run)
        return
    try:
        pr = _exact_pr_readback(pr_id, github_client)
    except GithubReadbackError as exc:
        _ambiguous(conn, report, row["id"], str(exc), dry_run=dry_run, metadata=pr_id)
        return
    if pr.get("state") != "closed":
        return
    merged = bool(pr.get("merged"))
    action_name = "complete_merged_pr" if merged else "supersede_closed_pr"
    summary = (
        f"Recovery terminalized source-only card after exact GitHub readback: "
        f"{pr_id['url']} is {'merged' if merged else 'closed unmerged'} at head {pr_id['head_sha']}"
    )
    action = RecoveryAction(
        task_id=row["id"],
        action=action_name,
        reason=summary,
        applied=False,
        metadata={
            "github_pr": pr_id,
            "merged": merged,
            "merged_at": pr.get("merged_at"),
            "closed_at": pr.get("closed_at"),
        },
    )
    report.actions.append(action)
    if dry_run:
        return
    if merged:
        changed = kb.complete_task(conn, row["id"], summary=summary, metadata=action.metadata)
    else:
        changed = kb.supersede_task(conn, row["id"], reason=summary, metadata=action.metadata)
    action.applied = bool(changed)
    if not changed:
        action.metadata["mutation_failed"] = True


def _predict_builtin_recovery(conn, report: RecoveryReport, *, now: int, stale_timeout_seconds: int) -> None:
    rows = conn.execute(
        "SELECT id, status, claim_lock, claim_expires, worker_pid, last_heartbeat_at, started_at "
        "FROM tasks WHERE status IN ('running', 'todo', 'blocked')"
    ).fetchall()
    host_prefix = f"{kb._claimer_id().split(':', 1)[0]}:"
    for row in rows:
        if row["status"] == "running":
            if row["claim_expires"] is not None and int(row["claim_expires"]) < now:
                report.actions.append(RecoveryAction(row["id"], "reclaim_expired_claim", "running claim is expired"))
            lock = row["claim_lock"] or ""
            if lock.startswith(host_prefix) and row["worker_pid"] and not kb._pid_alive(row["worker_pid"]):
                kind, code = kb._classify_worker_exit(int(row["worker_pid"]))
                report.actions.append(
                    RecoveryAction(
                        row["id"],
                        "retry_dead_worker",
                        "host-local worker pid is not alive",
                        metadata={"exit_kind": kind, "exit_code": code},
                    )
                )
            if stale_timeout_seconds > 0 and row["started_at"] is not None:
                last_hb = row["last_heartbeat_at"]
                hb_stale = last_hb is None or (now - int(last_hb)) >= 3600
                if (now - int(row["started_at"])) >= stale_timeout_seconds and hb_stale:
                    report.actions.append(RecoveryAction(row["id"], "reclaim_stale_running", "running task exceeded stale heartbeat window"))
        elif row["status"] in {"todo", "blocked"}:
            if row["status"] == "blocked" and kb._has_sticky_block(conn, row["id"]):
                continue
            parents = conn.execute(
                "SELECT t.status FROM tasks t JOIN task_links l ON l.parent_id = t.id WHERE l.child_id = ?",
                (row["id"],),
            ).fetchall()
            if parents and all(p["status"] in ("done", "archived") for p in parents):
                report.actions.append(RecoveryAction(row["id"], "promote_dependency_satisfied", "all parent dependencies are terminal"))


def reconcile_recovery(
    conn,
    *,
    dry_run: bool = True,
    limit: int = 100,
    now: Optional[int] = None,
    stale_timeout_seconds: int = 0,
    failure_limit: int = kb.DEFAULT_FAILURE_LIMIT,
    retry_backoff_base_seconds: int = 60,
    retry_backoff_max_seconds: int = 900,
    github_client: Optional[GithubClient] = None,
    check_client: Optional[CheckClient] = None,
) -> RecoveryReport:
    """Run one bounded recovery reconciliation pass.

    Mutating mode only performs allow-listed actions.  GitHub authority is taken
    solely from explicit ``tasks.recovery_metadata``; comments/prose are ignored.
    """
    now = int(now or time.time())
    report = RecoveryReport(dry_run=dry_run)
    if dry_run:
        _predict_builtin_recovery(conn, report, now=now, stale_timeout_seconds=stale_timeout_seconds)
    else:
        report.reclaimed = kb.release_stale_claims(conn)
        report.stale = kb.detect_stale_running(conn, stale_timeout_seconds=stale_timeout_seconds)
        report.crashed = kb.detect_crashed_workers(conn)
        report.timed_out = kb.enforce_max_runtime(conn)
        report.promoted = kb.recompute_ready(conn, failure_limit=failure_limit)

    rows = conn.execute(
        "SELECT * FROM tasks WHERE status NOT IN ('done', 'archived') ORDER BY priority DESC, created_at ASC LIMIT ?",
        (max(1, int(limit)),),
    ).fetchall()
    for row in rows:
        _set_backoff_if_needed(
            conn,
            row,
            report,
            dry_run=dry_run,
            now=now,
            base_seconds=retry_backoff_base_seconds,
            max_seconds=retry_backoff_max_seconds,
            failure_limit=failure_limit,
        )
        meta = _task_recovery_metadata(row)
        if not meta:
            continue
        _materialize_reviewer(
            conn,
            row,
            meta,
            report,
            dry_run=dry_run,
            github_client=github_client,
            check_client=check_client,
        )
        _terminalize_pr_card(
            conn,
            row,
            meta,
            report,
            dry_run=dry_run,
            github_client=github_client,
        )
    return report
