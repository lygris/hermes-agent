"""Regression coverage for Kanban supersession / active-PR recovery."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from hermes_cli import kanban_db as kb


@pytest.fixture
def kanban_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    all_assignees_spawnable,
) -> Path:
    home = tmp_path / ".hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    kb._INITIALIZED_PATHS.clear()
    kb.init_db()
    return home


def test_active_pr_guard_terminalizes_stale_duplicate_owner(kanban_home: Path) -> None:
    """A ready card with an existing PR must not emit active_pr forever.

    First tick: visible respawn_guarded diagnostic. Second tick: explicit
    archived/superseded terminal path with metadata and run history.
    """
    pr_url = "https://github.com/NousResearch/hermes-agent/pull/12345"
    spawn_calls = []

    with kb.connect() as conn:
        tid = kb.create_task(conn, title="stale duplicate owner", assignee="worker")
        kb.add_comment(conn, tid, "worker", f"review-required handoff: {pr_url}")

        first = kb.dispatch_once(conn, spawn_fn=lambda *a, **k: spawn_calls.append(a))
        assert first.respawn_guarded == [(tid, "active_pr")]
        assert first.superseded == []
        assert kb.get_task(conn, tid).status == "ready"

        second = kb.dispatch_once(conn, spawn_fn=lambda *a, **k: spawn_calls.append(a))
        assert second.respawn_guarded == []
        assert second.superseded == [tid]
        task = kb.get_task(conn, tid)
        assert task.status == "archived"
        assert "Superseded:" in (task.result or "")

        run = kb.latest_run(conn, tid)
        assert run is not None
        assert run.outcome == "superseded"
        assert run.status == "superseded"
        assert run.metadata is not None
        assert run.metadata["pr_urls"] == [pr_url]

        events = [e for e in kb.list_events(conn, tid) if e.kind == "superseded"]
        assert events
        assert events[-1].payload["metadata"]["reason"] == "active_pr_guard_terminal_limit"

    assert spawn_calls == []


def _latest_pr_comment_timestamp(conn, task_id: str) -> int:
    row = conn.execute(
        "SELECT MAX(created_at) AS ts FROM task_comments WHERE task_id = ?",
        (task_id,),
    ).fetchone()
    return int(row["ts"])


def test_post_pr_same_second_explicit_requeue_allows_amendment_spawn(
    kanban_home: Path,
) -> None:
    """A human requeue after the PR handoff is deterministic authorization.

    It must bypass the active_pr guard so follow-up authorized amendment work is
    not misclassified as duplicate-owner misconduct.
    """
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="authorized amendment", assignee="worker")
        kb.add_comment(
            conn,
            tid,
            "worker",
            "PR opened: https://github.com/NousResearch/hermes-agent/pull/12346",
        )
        # Simulate dashboard/CLI unblock/promote after the PR handoff but in
        # the same integer second.  Ordering must come from durable row order,
        # not strict timestamp `>` comparisons.
        handoff_ts = _latest_pr_comment_timestamp(conn, tid)
        conn.execute(
            "INSERT INTO task_events (task_id, kind, payload, created_at) VALUES (?, 'unblocked', NULL, ?)",
            (tid, handoff_ts),
        )
        conn.commit()

        result = kb.dispatch_once(conn, spawn_fn=lambda *a, **k: 999)
        assert result.respawn_guarded == []
        assert result.superseded == []
        assert result.spawned and result.spawned[0][0] == tid
        task = kb.get_task(conn, tid)
        assert task is not None
        assert task.status == "running"


def test_post_pr_same_second_requeue_order_survives_restart(
    kanban_home: Path,
) -> None:
    """Same-second requeue ordering must be persisted, not process-local."""
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="authorized amendment after restart", assignee="worker")
        kb.add_comment(
            conn,
            tid,
            "worker",
            "PR opened: https://github.com/NousResearch/hermes-agent/pull/12347",
        )
        handoff_ts = _latest_pr_comment_timestamp(conn, tid)
        conn.execute(
            "INSERT INTO task_events (task_id, kind, payload, created_at) VALUES (?, 'unblocked', NULL, ?)",
            (tid, handoff_ts),
        )
        conn.commit()

    with kb.connect() as restarted:
        result = kb.dispatch_once(restarted, spawn_fn=lambda *a, **k: 999)
        assert result.respawn_guarded == []
        assert result.superseded == []
        assert result.spawned and result.spawned[0][0] == tid
        task = kb.get_task(restarted, tid)
        assert task is not None
        assert task.status == "running"


def test_post_pr_same_second_requeue_after_handoff_survives_later_comment(
    kanban_home: Path,
) -> None:
    """A later same-second non-PR comment must not hide an unblock event."""
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="authorized amendment with later note", assignee="worker")
        kb.add_comment(
            conn,
            tid,
            "worker",
            "PR opened: https://github.com/NousResearch/hermes-agent/pull/12357",
        )
        handoff_ts = _latest_pr_comment_timestamp(conn, tid)
        conn.execute(
            "INSERT INTO task_events (task_id, kind, payload, created_at) VALUES (?, 'unblocked', NULL, ?)",
            (tid, handoff_ts),
        )
        later_comment_id = kb.add_comment(conn, tid, "reviewer", "Later same-second note.")
        later_comment_event = conn.execute(
            "SELECT MAX(id) AS event_id FROM task_events WHERE task_id = ? AND kind = 'commented'",
            (tid,),
        ).fetchone()
        conn.execute(
            "UPDATE task_comments SET created_at = ? WHERE id = ?",
            (handoff_ts, later_comment_id),
        )
        conn.execute(
            "UPDATE task_events SET created_at = ? WHERE id = ?",
            (handoff_ts, int(later_comment_event["event_id"])),
        )
        conn.commit()

        result = kb.dispatch_once(conn, spawn_fn=lambda *a, **k: 999)
        assert result.respawn_guarded == []
        assert result.superseded == []
        assert result.spawned and result.spawned[0][0] == tid
        task = kb.get_task(conn, tid)
        assert task is not None
        assert task.status == "running"


def test_same_second_requeue_before_pr_handoff_does_not_authorize_spawn(
    kanban_home: Path,
) -> None:
    """A pre-existing same-second event must not count as post-PR requeue."""
    now = int(time.time())
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="preexisting event", assignee="worker")
        conn.execute(
            "INSERT INTO task_events (task_id, kind, payload, created_at) VALUES (?, 'unblocked', NULL, ?)",
            (tid, now),
        )
        conn.commit()
        kb.add_comment(
            conn,
            tid,
            "worker",
            "PR opened: https://github.com/NousResearch/hermes-agent/pull/12348",
        )
        conn.execute(
            "UPDATE task_comments SET created_at = ? WHERE task_id = ?",
            (now, tid),
        )
        conn.execute(
            "UPDATE task_events SET created_at = ? WHERE task_id = ? AND kind = 'commented'",
            (now, tid),
        )
        conn.commit()

        result = kb.dispatch_once(conn, spawn_fn=lambda *a, **k: 999)
        assert result.respawn_guarded == [(tid, "active_pr")]
        assert result.spawned == []
        task = kb.get_task(conn, tid)
        assert task is not None
        assert task.status == "ready"


def test_review_required_colon_pr_url_is_structured_handoff(
    kanban_home: Path,
) -> None:
    """The conventional review-required: prefix is an active-PR handoff."""
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="review required colon", assignee="worker")
        kb.add_comment(
            conn,
            tid,
            "worker",
            "review-required: https://github.com/NousResearch/hermes-agent/pull/12358",
        )

        result = kb.dispatch_once(conn, spawn_fn=lambda *a, **k: 999)
        assert result.respawn_guarded == [(tid, "active_pr")]
        assert result.spawned == []
        task = kb.get_task(conn, tid)
        assert task is not None
        assert task.status == "ready"


def test_casual_recent_pr_url_comment_does_not_supersede_task(
    kanban_home: Path,
) -> None:
    """A bare PR URL in ordinary discussion is not a structured handoff."""
    with kb.connect() as conn:
        tid = kb.create_task(conn, title="casual pr mention", assignee="worker")
        kb.add_comment(
            conn,
            tid,
            "reviewer",
            "FYI this old discussion may be related: https://github.com/NousResearch/hermes-agent/pull/12349",
        )

        result = kb.dispatch_once(conn, spawn_fn=lambda *a, **k: 999)
        assert result.respawn_guarded == []
        assert result.superseded == []
        assert result.spawned and result.spawned[0][0] == tid
        task = kb.get_task(conn, tid)
        assert task is not None
        assert task.status == "running"
