"""Regression tests for #21582 — per-profile concurrency cap in dispatcher.

When ``kanban.max_in_progress_per_profile`` is set, no single profile
gets more than N workers running at once even if the global
``max_in_progress`` cap would allow it. Prevents one profile's local
model / API quota / browser pool from being overwhelmed by a fan-out.
"""
from __future__ import annotations

import os
import sys
import tempfile

import pytest


@pytest.fixture()
def isolated_kanban_home_with_profiles(monkeypatch):
    """Spin up a fresh HERMES_HOME with kanban DB + alpha/beta profiles."""
    test_home = tempfile.mkdtemp(prefix="kanban_per_profile_cap_test_")
    for prof in ("alpha", "beta", "default"):
        os.makedirs(os.path.join(test_home, "profiles", prof), exist_ok=True)
    monkeypatch.setenv("HERMES_HOME", test_home)
    for mod in list(sys.modules.keys()):
        if mod.startswith("hermes_cli") or mod.startswith("hermes_state") or mod == "hermes_constants":
            del sys.modules[mod]
    from hermes_cli import kanban_db
    # These tests exercise explicit profile/pool caps. Isolate them from the
    # host-wide memory-pressure guard so an unrelated CI container's current
    # pressure cannot reduce the requested dispatch budget to one worker.
    monkeypatch.setattr(kanban_db, "_memory_pressure_level", lambda sample=None: "unknown")
    yield kanban_db


def _fake_spawn(*args, **kwargs):
    return 12345




def test_cap_2_balances_two_profiles(isolated_kanban_home_with_profiles):
    """With cap=2: 2 alpha + 2 beta dispatched; remaining 3 alpha + 1 beta
    deferred to skipped_per_profile_capped."""
    kb = isolated_kanban_home_with_profiles
    with kb.connect_closing() as conn:
        kb.create_board(slug="default", name="Test")
        for i in range(5):
            kb.create_task(conn, title=f"a{i}", assignee="alpha")
        for i in range(3):
            kb.create_task(conn, title=f"b{i}", assignee="beta")
    with kb.connect_closing() as conn:
        res = kb.dispatch_once(
            conn, spawn_fn=_fake_spawn, dry_run=True,
            max_in_progress_per_profile=2,
        )
    spawn_assignees = [s[1] for s in res.spawned]
    capped_assignees = [c[1] for c in res.skipped_per_profile_capped]
    assert spawn_assignees.count("alpha") == 2
    assert spawn_assignees.count("beta") == 2
    assert capped_assignees.count("alpha") == 3
    assert capped_assignees.count("beta") == 1




def test_capped_tasks_dispatched_on_subsequent_tick(isolated_kanban_home_with_profiles):
    """A task deferred this tick because its profile was at cap should be
    eligible for dispatch on the next tick (after running tasks complete).
    This verifies the cap is per-tick state, not a permanent block."""
    kb = isolated_kanban_home_with_profiles
    with kb.connect_closing() as conn:
        kb.create_board(slug="default", name="Test")
        ids = [kb.create_task(conn, title=f"a{i}", assignee="alpha") for i in range(3)]

    # First tick: cap=1, only 1 alpha dispatched
    with kb.connect_closing() as conn:
        res1 = kb.dispatch_once(
            conn, spawn_fn=_fake_spawn, dry_run=False,
            max_in_progress_per_profile=1,
        )
    assert len(res1.spawned) == 1
    assert len(res1.skipped_per_profile_capped) == 2

    # Simulate the running task completing — set it back to done so the
    # 'running' count drops
    spawned_id = res1.spawned[0][0]
    with kb.connect_closing() as conn:
        with kb.write_txn(conn):
            conn.execute(
                "UPDATE tasks SET status = 'done', claim_lock = NULL WHERE id = ?",
                (spawned_id,),
            )

    # Second tick: 1 more alpha should now dispatch
    with kb.connect_closing() as conn:
        res2 = kb.dispatch_once(
            conn, spawn_fn=_fake_spawn, dry_run=False,
            max_in_progress_per_profile=1,
        )
    assert len(res2.spawned) == 1
    assert len(res2.skipped_per_profile_capped) == 1
    assert res2.spawned[0][0] != spawned_id  # different task this time



def test_profile_mapping_overrides_scalar_cap(isolated_kanban_home_with_profiles):
    """Per-profile mapping is more specific than the legacy scalar cap.

    alpha gets the mapped cap of 2 while beta falls back to scalar cap=1.
    """
    kb = isolated_kanban_home_with_profiles
    with kb.connect_closing() as conn:
        kb.create_board(slug="default", name="Test")
        for i in range(3):
            kb.create_task(conn, title=f"a{i}", assignee="alpha")
        for i in range(3):
            kb.create_task(conn, title=f"b{i}", assignee="beta")
    with kb.connect_closing() as conn:
        res = kb.dispatch_once(
            conn,
            spawn_fn=_fake_spawn,
            dry_run=True,
            max_in_progress_per_profile=1,
            max_in_progress_by_profile={"alpha": 2},
        )
    spawned = [who for _, who, _ in res.spawned]
    assert spawned.count("alpha") == 2
    assert spawned.count("beta") == 1
    capped = [who for _, who, _ in res.skipped_per_profile_capped]
    assert capped.count("alpha") == 1
    assert capped.count("beta") == 2



def test_pool_cap_enforces_shared_local_gpu_capacity(isolated_kanban_home_with_profiles):
    """Profiles in the same pool share one aggregate cap.

    This is the local-GPU policy: local-work plus local-research must not run
    simultaneously just because they are different profile names.
    """
    kb = isolated_kanban_home_with_profiles
    with kb.connect_closing() as conn:
        kb.create_board(slug="default", name="Test")
        kb.create_task(conn, title="lw", assignee="alpha")
        kb.create_task(conn, title="lr", assignee="beta")
        kb.create_task(conn, title="cp", assignee="default")
    with kb.connect_closing() as conn:
        res = kb.dispatch_once(
            conn,
            spawn_fn=_fake_spawn,
            dry_run=True,
            max_in_progress_pools={
                "local-gpu": {"profiles": ["alpha", "beta"], "max_in_progress": 1},
                "copilot": {"profiles": ["default"], "max_in_progress": 3},
            },
        )
    assert [who for _, who, _ in res.spawned].count("alpha") == 1
    assert [who for _, who, _ in res.spawned].count("default") == 1
    assert len(res.skipped_pool_capped) == 1
    assert res.skipped_pool_capped[0][1:] == ("beta", "local-gpu", 1, 1)



def test_pool_cap_counts_running_workers_across_boards(isolated_kanban_home_with_profiles):
    """A shared pool is global across Kanban boards, not board-local."""
    kb = isolated_kanban_home_with_profiles
    kb.create_board(slug="default", name="Default")
    kb.create_board(slug="second", name="Second")

    with kb.connect_closing(board="default") as conn:
        running = kb.create_task(conn, title="already running", assignee="alpha")
        assert kb.claim_task(conn, running) is not None

    with kb.connect_closing(board="second") as conn:
        waiting = kb.create_task(conn, title="needs shared gpu", assignee="beta")
        res = kb.dispatch_once(
            conn,
            board="second",
            spawn_fn=_fake_spawn,
            dry_run=True,
            max_in_progress_pools={
                "local-gpu": {"profiles": ["alpha", "beta"], "max_in_progress": 1},
            },
        )

    assert res.spawned == []
    assert res.skipped_pool_capped == [(waiting, "beta", "local-gpu", 1, 1)]



def test_pool_cap_precedence_overrides_lower_profile_caps(isolated_kanban_home_with_profiles):
    """Pool membership is the effective cap even when profile caps are lower."""
    kb = isolated_kanban_home_with_profiles
    with kb.connect_closing() as conn:
        kb.create_board(slug="default", name="Test")
        ids = [kb.create_task(conn, title=f"a{i}", assignee="alpha") for i in range(3)]

    with kb.connect_closing() as conn:
        res = kb.dispatch_once(
            conn,
            spawn_fn=_fake_spawn,
            dry_run=True,
            max_in_progress_per_profile=1,
            max_in_progress_by_profile={"alpha": 1},
            max_in_progress_pools={
                "local-gpu": {"profiles": ["alpha"], "max_in_progress": 2},
            },
        )

    assert [task_id for task_id, who, _ in res.spawned if who == "alpha"] == ids[:2]
    assert res.skipped_per_profile_capped == []
    assert res.skipped_pool_capped == [(ids[2], "alpha", "local-gpu", 2, 2)]



def test_review_only_queue_respects_global_in_progress_cap(isolated_kanban_home_with_profiles):
    """Review-column dispatch must not bypass kanban.max_in_progress."""
    kb = isolated_kanban_home_with_profiles
    with kb.connect_closing() as conn:
        kb.create_board(slug="default", name="Test")
        running = kb.create_task(conn, title="running", assignee="alpha")
        review = kb.create_task(conn, title="review", assignee="beta")
        assert kb.claim_task(conn, running) is not None
        with kb.write_txn(conn):
            conn.execute("UPDATE tasks SET status = 'review' WHERE id = ?", (review,))

    with kb.connect_closing() as conn:
        res = kb.dispatch_once(
            conn,
            spawn_fn=_fake_spawn,
            dry_run=True,
            max_in_progress=1,
        )

    assert res.spawned == []



def test_reclaimed_running_task_does_not_consume_pool_capacity(isolated_kanban_home_with_profiles):
    """Expired claims are reclaimed before pool counts are computed."""
    import time

    kb = isolated_kanban_home_with_profiles
    with kb.connect_closing() as conn:
        kb.create_board(slug="default", name="Test")
        old = kb.create_task(conn, title="old", assignee="alpha")
        kb.create_task(conn, title="new", assignee="beta")
        claimed = kb.claim_task(conn, old, ttl_seconds=1)
        assert claimed is not None
        with kb.write_txn(conn):
            conn.execute(
                "UPDATE tasks SET claim_expires = ? WHERE id = ?",
                (int(time.time()) - 60, old),
            )
            conn.execute(
                "UPDATE task_runs SET claim_expires = ? WHERE task_id = ? AND ended_at IS NULL",
                (int(time.time()) - 60, old),
            )

    with kb.connect_closing() as conn:
        res = kb.dispatch_once(
            conn,
            spawn_fn=_fake_spawn,
            dry_run=False,
            max_in_progress_pools={
                "local-gpu": {"profiles": ["alpha", "beta"], "max_in_progress": 1},
            },
        )
    assert res.reclaimed == 1
    assert len(res.spawned) == 1
    assert len(res.skipped_pool_capped) == 1



def test_crashed_running_task_does_not_consume_pool_capacity(isolated_kanban_home_with_profiles, monkeypatch):
    """Crashed workers are reclaimed before pool counts are computed."""
    import subprocess
    import time

    monkeypatch.setenv("HERMES_KANBAN_CRASH_GRACE_SECONDS", "0")
    kb = isolated_kanban_home_with_profiles
    with kb.connect_closing() as conn:
        kb.create_board(slug="default", name="Test")
        old = kb.create_task(conn, title="old", assignee="alpha")
        kb.create_task(conn, title="new", assignee="beta")
        claimed = kb.claim_task(conn, old)
        assert claimed is not None
        dead = subprocess.Popen(["true"])
        dead.wait()
        kb._set_worker_pid(conn, old, dead.pid)
        with kb.write_txn(conn):
            conn.execute(
                "UPDATE tasks SET started_at = ? WHERE id = ?",
                (int(time.time()) - 3600, old),
            )
            conn.execute(
                "UPDATE task_runs SET started_at = ? WHERE task_id = ? AND ended_at IS NULL",
                (int(time.time()) - 3600, old),
            )
        kb._record_worker_exit(dead.pid, 1 << 8)

    with kb.connect_closing() as conn:
        res = kb.dispatch_once(
            conn,
            spawn_fn=_fake_spawn,
            dry_run=False,
            max_in_progress_pools={
                "local-gpu": {"profiles": ["alpha", "beta"], "max_in_progress": 1},
            },
        )
    assert old in res.crashed
    assert len(res.spawned) == 1
    assert len(res.skipped_pool_capped) == 1



def test_unknown_profile_in_cap_config_does_not_block_known_profiles(isolated_kanban_home_with_profiles):
    """Unknown profile names in cap config are diagnostic warnings, not fatal."""
    kb = isolated_kanban_home_with_profiles
    with kb.connect_closing() as conn:
        kb.create_board(slug="default", name="Test")
        kb.create_task(conn, title="known", assignee="alpha")
        kb.create_task(conn, title="unknown", assignee="ghost")
    with kb.connect_closing() as conn:
        res = kb.dispatch_once(
            conn,
            spawn_fn=_fake_spawn,
            dry_run=True,
            max_in_progress_by_profile={"alpha": 1, "ghost": 1},
            max_in_progress_pools={
                "mixed": {"profiles": ["alpha", "ghost"], "max_in_progress": 2},
            },
        )
    assert [who for _, who, _ in res.spawned] == ["alpha"]
    assert res.skipped_nonspawnable
    assert any("unknown profile 'ghost'" in w for w in res.cap_config_warnings)

