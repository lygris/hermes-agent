"""Tests for the bounded Kanban recovery controller."""
from __future__ import annotations

import json
from pathlib import Path
import shlex

import pytest

from hermes_cli import kanban as kc
from hermes_cli import kanban_db as kb
from hermes_cli import kanban_recovery as kr


@pytest.fixture
def recovery_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, all_assignees_spawnable) -> Path:
    home = tmp_path / ".hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setenv("HERMES_KANBAN_HOME", str(home))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    kb._INITIALIZED_PATHS.clear()
    kb.init_db()
    return home


def _pr(state="open", head="abc123", merged=False):
    return {
        "state": state,
        "merged": merged,
        "head": {"sha": head},
        "merged_at": "2026-08-03T00:00:00Z" if merged else None,
        "closed_at": "2026-08-03T00:00:00Z" if state == "closed" else None,
    }


def _checks_ok(owner, repo, sha):
    return [{"name": "unit", "status": "completed", "conclusion": "success"}]


def test_recovery_metadata_columns_migrate(recovery_home: Path) -> None:
    with kb.connect() as conn:
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(tasks)")}
    assert "recovery_metadata" in cols
    assert "recovery_not_before" in cols


def test_recovery_metadata_invalid_version_fails_closed() -> None:
    assert kr.parse_recovery_metadata({"version": "not-an-int"}) == {}
    assert kr.parse_recovery_metadata({"version": None}) == {}


def test_review_materialization_requires_typed_exact_pr_metadata(recovery_home: Path) -> None:
    with kb.connect() as conn:
        author = kb.create_task(conn, title="needs review", assignee="author")
        kb.block_task(conn, author, reason="review-required: https://github.com/Nesseth-Inc/hermes-agent/pull/10")
        report = kr.reconcile_recovery(
            conn,
            dry_run=False,
            github_client=lambda *_: _pr(),
            check_client=_checks_ok,
        )
        assert report.actions == []
        assert report.diagnostics == []
        assert kb.child_ids(conn, author) == []

        meta = {
            "version": 1,
            "allowed_actions": ["materialize_reviewer"],
            "github_pr": {
                "owner": "Nesseth-Inc",
                "repo": "hermes-agent",
                "number": 10,
                "head_sha": "abc123",
            },
            "checks": {"require_passed": True},
            "review": {"required": True, "reviewer_assignee": "reviewer", "require_independent": True},
        }
        assert kr.set_task_recovery_metadata(conn, author, meta)
        report = kr.reconcile_recovery(
            conn,
            dry_run=False,
            github_client=lambda *_: _pr(),
            check_client=_checks_ok,
        )
        assert [a.action for a in report.actions] == ["materialize_reviewer"]
        review_task_id = report.actions[0].metadata["review_task_id"]
        review_task = kb.get_task(conn, review_task_id)
        assert review_task is not None
        assert review_task.assignee == "reviewer"
        assert review_task.status == "ready"
        assert "github-code-review" in (review_task.skills or [])

        again = kr.reconcile_recovery(
            conn,
            dry_run=False,
            github_client=lambda *_: _pr(),
            check_client=_checks_ok,
        )
        assert [a.action for a in again.actions if a.action == "materialize_reviewer"] == []


def test_review_materialization_fails_closed_on_head_mismatch(recovery_home: Path) -> None:
    with kb.connect() as conn:
        author = kb.create_task(conn, title="needs review", assignee="author")
        kb.block_task(conn, author, reason="review-required: exact PR")
        kr.set_task_recovery_metadata(conn, author, {
            "version": 1,
            "allowed_actions": ["materialize_reviewer"],
            "github_pr": {
                "owner": "Nesseth-Inc",
                "repo": "hermes-agent",
                "number": 10,
                "head_sha": "expected",
            },
            "review": {"required": True, "reviewer_assignee": "reviewer"},
        })
        report = kr.reconcile_recovery(
            conn,
            dry_run=False,
            github_client=lambda *_: _pr(head="different"),
        )
        assert report.actions == []
        assert report.diagnostics[0].action == "blocked_ambiguous"
        events = [e.kind for e in kb.list_events(conn, author)]
        assert "recovery_ambiguous" in events

        again = kr.reconcile_recovery(
            conn,
            dry_run=False,
            github_client=lambda *_: _pr(head="different"),
        )
        assert again.actions == []
        assert again.diagnostics == []
        assert [e.kind for e in kb.list_events(conn, author)].count("recovery_ambiguous") == 1


def test_source_only_merged_pr_terminalizes_only_with_exact_metadata(recovery_home: Path) -> None:
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="source card", assignee="author")
        kb.add_comment(conn, tid, "author", "PR opened: https://github.com/Nesseth-Inc/hermes-agent/pull/12")
        report = kr.reconcile_recovery(
            conn,
            dry_run=False,
            github_client=lambda *_: _pr(state="closed", merged=True),
        )
        assert report.actions == []
        assert kb.get_task(conn, tid).status == "ready"

        meta = {
            "version": 1,
            "source_only": True,
            "allowed_actions": ["terminalize_pr_closed"],
            "github_pr": {
                "owner": "Nesseth-Inc",
                "repo": "hermes-agent",
                "number": 12,
                "head_sha": "abc123",
            },
        }
        kr.set_task_recovery_metadata(conn, tid, meta)
        report = kr.reconcile_recovery(
            conn,
            dry_run=False,
            github_client=lambda *_: _pr(state="closed", merged=True),
        )
        assert [a.action for a in report.actions] == ["complete_merged_pr"]
        task = kb.get_task(conn, tid)
        assert task.status == "done"
        latest = kb.latest_run(conn, tid)
        assert latest is not None
        assert latest.metadata["merged"] is True


def test_source_only_merged_pr_terminalizes_review_task(recovery_home: Path) -> None:
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="source card", assignee="author")
        with kb.write_txn(conn):
            conn.execute("UPDATE tasks SET status = 'review' WHERE id = ?", (tid,))
        kr.set_task_recovery_metadata(conn, tid, {
            "version": 1,
            "source_only": True,
            "allowed_actions": ["terminalize_pr_closed"],
            "github_pr": {
                "owner": "Nesseth-Inc",
                "repo": "hermes-agent",
                "number": 12,
                "head_sha": "abc123",
            },
        })

        report = kr.reconcile_recovery(
            conn,
            dry_run=False,
            github_client=lambda *_: _pr(state="closed", merged=True),
        )

        assert [a.action for a in report.actions] == ["complete_merged_pr"]
        assert report.actions[0].applied is True
        assert "mutation_failed" not in report.actions[0].metadata
        assert kb.get_task(conn, tid).status == "done"
        latest = kb.latest_run(conn, tid)
        assert latest is not None
        assert latest.metadata["merged"] is True


def test_source_only_closed_unmerged_supersedes(recovery_home: Path) -> None:
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="source card", assignee="author")
        kr.set_task_recovery_metadata(conn, tid, {
            "version": 1,
            "source_only": True,
            "allowed_actions": ["terminalize_pr_closed"],
            "github_pr": {
                "owner": "Nesseth-Inc",
                "repo": "hermes-agent",
                "number": 13,
                "head_sha": "abc123",
            },
        })
        report = kr.reconcile_recovery(
            conn,
            dry_run=False,
            github_client=lambda *_: _pr(state="closed", merged=False),
        )
        assert [a.action for a in report.actions] == ["supersede_closed_pr"]
        assert kb.get_task(conn, tid).status == "archived"
        assert kb.latest_run(conn, tid).outcome == "superseded"


def test_retry_backoff_sets_dispatch_gate(recovery_home: Path) -> None:
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="flaky", assignee="worker", max_retries=3)
        with kb.write_txn(conn):
            conn.execute(
                "UPDATE tasks SET consecutive_failures = 1, last_failure_error = 'boom' WHERE id = ?",
                (tid,),
            )
            kb._synthesize_ended_run(conn, tid, outcome="crashed", error="boom")
        latest = kb.latest_run(conn, tid)
        assert latest is not None
        report = kr.reconcile_recovery(
            conn,
            dry_run=False,
            now=latest.ended_at,
            retry_backoff_base_seconds=60,
            retry_backoff_max_seconds=900,
        )
        assert [a.action for a in report.actions] == ["retry_backoff"]
        row = conn.execute("SELECT recovery_not_before FROM tasks WHERE id = ?", (tid,)).fetchone()
        assert row["recovery_not_before"] == latest.ended_at + 60
        dispatch = kb.dispatch_once(conn, spawn_fn=lambda *a, **k: 123)
        assert dispatch.spawned == []
        assert dispatch.respawn_guarded == [(tid, "recovery_backoff")]


def test_dry_run_does_not_mutate(recovery_home: Path) -> None:
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="source card", assignee="author")
        kr.set_task_recovery_metadata(conn, tid, {
            "version": 1,
            "source_only": True,
            "allowed_actions": ["terminalize_pr_closed"],
            "github_pr": {
                "owner": "Nesseth-Inc",
                "repo": "hermes-agent",
                "number": 12,
                "head_sha": "abc123",
            },
        })
        report = kr.reconcile_recovery(
            conn,
            dry_run=True,
            github_client=lambda *_: _pr(state="closed", merged=True),
        )
        assert report.actions[0].applied is False
        assert kb.get_task(conn, tid).status == "ready"
        assert kb.latest_run(conn, tid) is None


def test_cli_reconcile_recovery_defaults_to_dry_run(recovery_home: Path) -> None:
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="source card", assignee="author")
        kr.set_task_recovery_metadata(conn, tid, {
            "version": 1,
            "source_only": True,
            "allowed_actions": ["terminalize_pr_closed"],
            "github_pr": {
                "owner": "Nesseth-Inc",
                "repo": "hermes-agent",
                "number": 12,
                "head_sha": "abc123",
            },
        })

    out = kc.run_slash("reconcile-recovery --json")
    payload = json.loads(out)
    assert payload["dry_run"] is True
    with kb.connect() as conn:
        task = kb.get_task(conn, tid)
        assert task is not None
        assert task.status == "ready"


def test_cli_recovery_metadata_set_and_clear(recovery_home: Path) -> None:
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="meta target", assignee="author")

    meta = {
        "version": 1,
        "allowed_actions": ["materialize_reviewer"],
        "github_pr": {
            "owner": "Nesseth-Inc",
            "repo": "hermes-agent",
            "number": 99,
            "head_sha": "abc123",
        },
        "review": {"required": True, "reviewer_assignee": "reviewer"},
    }
    set_out = kc.run_slash(f"recovery-metadata {tid} --set {shlex.quote(json.dumps(meta))}")
    assert "Set recovery metadata" in set_out
    with kb.connect() as conn:
        task = kb.get_task(conn, tid)
        assert task is not None
        assert kr.parse_recovery_metadata(task.recovery_metadata)["github_pr"]["number"] == 99

    clear_out = kc.run_slash(f"recovery-metadata {tid} --clear")
    assert "Cleared recovery metadata" in clear_out
    with kb.connect() as conn:
        task = kb.get_task(conn, tid)
        assert task is not None
        assert task.recovery_metadata is None
