"""Tests for the kanban dispatcher single-writer lock (issue #35240).

A ``hermes gateway run --replace`` / ``gateway restart`` from a shell on a
systemd/launchd host can leave an orphan dispatcher that escapes the
service cgroup, survives ``systemctl restart``, and becomes a second
long-lived writer on the same ``kanban.db`` — the documented root cause of
multi-writer SQLite WAL corruption. ``dispatch_once`` now wraps each tick in
a non-blocking, board-scoped dispatch lock so two dispatchers can never run
a reclaim/spawn/write tick concurrently. The losing dispatcher returns an
empty ``DispatchResult`` with ``skipped_locked=True`` and does no DB writes.
"""

from __future__ import annotations

from pathlib import Path
import threading

import pytest

from hermes_cli import kanban_db as kb


@pytest.fixture
def kanban_home(tmp_path, monkeypatch):
    home = tmp_path / ".hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setenv("HERMES_KANBAN_HOME", str(home))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    db_path = kb.kanban_db_path(board="default")
    kb._INITIALIZED_PATHS.discard(str(db_path.resolve()))
    kb.init_db()
    return home


@pytest.fixture
def conn(kanban_home):
    with kb.connect() as c:
        yield c




def test_held_lock_skips_the_tick_without_writes(conn):
    """While another holder owns the board lock, dispatch_once must skip and
    must NOT invoke spawn_fn (no DB writes happen on a skipped tick)."""
    kb.create_task(conn, title="t", assignee="w")
    db_path = kb.kanban_db_path(board="default")

    spawn_calls: list = []

    def spy_spawn(task, workspace_path, board=None):
        spawn_calls.append(getattr(task, "id", task))
        return 999999

    # Hold the lock, then attempt a contended tick.
    with kb._dispatch_tick_lock(db_path) as held:
        assert held is True  # we genuinely acquired it
        result = kb.dispatch_once(conn, spawn_fn=spy_spawn)

    assert result.skipped_locked is True
    assert result.spawned == []
    assert spawn_calls == [], "spawn_fn must not run while the tick is locked out"




def test_lock_is_board_scoped(conn):
    """Holding board A's dispatch lock must not block a tick on board B —
    distinct boards have distinct DB files and tick independently."""
    db_default = kb.kanban_db_path(board="default")
    db_other = db_default.with_name("other-board-kanban.db")

    # Two different lock files → both acquirable simultaneously.
    with kb._dispatch_tick_lock(db_default) as held_a:
        assert held_a is True
        with kb._dispatch_tick_lock(db_other) as held_b:
            assert held_b is True, "a lock on a different board must be independent"


def test_pool_dispatch_still_blocks_same_board_empty_config_dispatcher(conn, monkeypatch):
    """Pool-aware ticks must also hold the board lock.

    A gateway with new pool config and an orphan/older dispatcher with an empty
    pool-config snapshot both target the same board. The pool-aware tick needs
    the global pool lock for cross-board capacity, but it must retain the normal
    board lock so the empty-config tick cannot dispatch the same board
    concurrently.
    """
    from hermes_cli import profiles

    monkeypatch.setattr(
        profiles,
        "profile_exists",
        lambda name: name in {"alpha", "beta", "default"},
    )
    t1 = kb.create_task(conn, title="pool-aware", assignee="alpha", priority=10)
    t2 = kb.create_task(conn, title="empty-config", assignee="beta", priority=0)
    entered_spawn = threading.Event()
    release_spawn = threading.Event()
    pool_result = None
    pool_error = None
    board = "default"

    def blocking_spawn(task, workspace_path, board=None):
        entered_spawn.set()
        assert release_spawn.wait(timeout=5), "test timed out waiting to release spawn"
        return 111111

    def run_pool_tick():
        nonlocal pool_result, pool_error
        try:
            with kb.connect_closing(board=board) as pool_conn:
                pool_result = kb.dispatch_once(
                    pool_conn,
                    spawn_fn=blocking_spawn,
                    board=board,
                    max_spawn=1,
                    max_in_progress_pools={
                        "local-gpu": {
                            "profiles": ["alpha", "beta"],
                            "max_in_progress": 2,
                        },
                    },
                )
        except BaseException as exc:
            pool_error = exc
        finally:
            release_spawn.set()

    thread = threading.Thread(target=run_pool_tick)
    thread.start()
    try:
        assert entered_spawn.wait(timeout=5), (
            f"pool-aware tick never reached spawn; result={pool_result!r} "
            f"error={pool_error!r}"
        )
        with kb.connect_closing(board=board) as other_conn:
            empty_result = kb.dispatch_once(
                other_conn,
                spawn_fn=lambda task, workspace_path, board=None: 222222,
                board=board,
            )
    finally:
        release_spawn.set()
        thread.join(timeout=5)

    assert pool_error is None
    assert pool_result is not None
    assert [row[0] for row in pool_result.spawned] == [t1]
    assert empty_result.skipped_locked is True
    assert empty_result.spawned == []

    with kb.connect_closing(board=board) as verify_conn:
        rows = verify_conn.execute(
            "SELECT id, status, worker_pid FROM tasks WHERE id IN (?, ?) ORDER BY id",
            (t1, t2),
        ).fetchall()
    assert [(row["id"], row["status"], row["worker_pid"]) for row in rows] == [
        (t1, "running", 111111),
        (t2, "ready", None),
    ]


