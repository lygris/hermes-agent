from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest


def _make_task(kb, *, assignee: str):
    return kb.Task(
        id="t_spawn_tools",
        title="spawn tools",
        body=None,
        assignee=assignee,
        status="running",
        priority=0,
        created_by="test",
        created_at=1,
        started_at=None,
        completed_at=None,
        workspace_kind="dir",
        workspace_path=None,
        claim_lock="lock",
        claim_expires=None,
        tenant=None,
        current_run_id=7,
    )


def test_default_spawn_pins_assignee_profile_cli_toolsets(monkeypatch, tmp_path):
    """Manual profile assignment should keep that profile's CLI tools.

    Regression guard for dispatcher-spawned workers that boot with
    HERMES_KANBAN_TASK: the worker must not collapse to only kanban lifecycle
    tools when the assigned profile's top-level ``toolsets`` is the default
    composite. The spawned CLI gets an explicit --toolsets pin resolved from
    platform_toolsets.cli; model_tools appends task-scoped kanban tools later.
    """
    root = tmp_path / ".hermes"
    profile = root / "profiles" / "elias"
    profile.mkdir(parents=True)
    profile.joinpath("config.yaml").write_text(
        """
platform_toolsets:
  cli:
    - clarify
    - code_execution
    - delegation
    - file
    - memory
    - session_search
    - skills
    - terminal
    - web
toolsets:
  - hermes-cli
agent:
  disabled_toolsets: []
""".lstrip(),
        encoding="utf-8",
    )
    root.joinpath("config.yaml").write_text("toolsets:\n  - kanban\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])

    captured = {}

    class FakeProc:
        pid = 4242

    def fake_popen(cmd, *args, **kwargs):
        captured["cmd"] = list(cmd)
        captured["env"] = dict(kwargs.get("env") or {})
        captured["cwd"] = kwargs.get("cwd")
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    pid = kb._default_spawn(_make_task(kb, assignee="elias"), str(workspace))

    assert pid == 4242
    assert captured["env"]["HERMES_HOME"] == str(profile)
    assert captured["env"]["HERMES_KANBAN_TASK"] == "t_spawn_tools"
    assert "--toolsets" in captured["cmd"]
    pinned = captured["cmd"][captured["cmd"].index("--toolsets") + 1].split(",")
    for required in ("terminal", "web", "file", "skills", "code_execution", "delegation"):
        assert required in pinned


def test_default_spawn_model_override_survives_real_cli_parse(monkeypatch, tmp_path):
    """The dispatcher's pre-``chat`` model flag must reach ``args.model``.

    This is an integration contract between Kanban's worker argv builder and
    the real CLI parser. A parser default once erased the explicit override,
    silently sending the worker to its profile default or fallback instead.
    """
    root = tmp_path / ".hermes"
    (root / "profiles" / "elias").mkdir(parents=True)
    root.joinpath("config.yaml").write_text("{}\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb
    from hermes_cli._parser import build_top_level_parser

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])
    captured = {}

    class FakeProc:
        pid = 4244

    def fake_popen(cmd, *args, **kwargs):
        captured["cmd"] = list(cmd)
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    task = _make_task(kb, assignee="elias")
    task.model_override = "gpt-5.6-sol"
    kb._default_spawn(task, str(workspace))

    parser, _subparsers, _chat_parser = build_top_level_parser()
    # Profile selection is attached by the outer CLI bootstrap rather than
    # build_top_level_parser(); remove that already-validated prefix and parse
    # the worker flags/subcommand through the real shared parser.
    assert captured["cmd"][1:3] == ["-p", "elias"]
    args = parser.parse_args(captured["cmd"][3:])

    assert args.command == "chat"
    assert args.model == "gpt-5.6-sol"
    assert args.query == "work kanban task t_spawn_tools"



def test_default_spawn_repairs_root_created_task_log_before_append(monkeypatch, tmp_path):
    """Root-run dispatchers must not strand logs unreadable to worker profiles.

    A gateway supervisor can run the dispatcher as root and create
    ``kanban/logs/t_*.log`` as root:root 0644. The worker process then runs as
    the hermes UID/GID and needs to append to the same task log on retries.
    Before opening the file for append, the dispatcher should narrowly chown
    that exact task log to the hermes runtime user/group, not broaden modes.
    """
    root = tmp_path / ".hermes"
    profile = root / "profiles" / "elias"
    profile.mkdir(parents=True)
    root.joinpath("config.yaml").write_text("{}\n", encoding="utf-8")
    profile.joinpath("config.yaml").write_text("{}\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])

    chowns: list[tuple[int, int]] = []
    monkeypatch.setattr(kb, "_runtime_hermes_ids", lambda: (10000, 10000))
    monkeypatch.setattr(kb.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(kb.os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))

    class FakeProc:
        pid = 4245

    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: FakeProc())

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    log_dir = root / "kanban" / "logs"
    log_dir.mkdir(parents=True)
    log_path = log_dir / "t_deadbeef.log"
    log_path.write_bytes(b"previous attempt\n")
    log_path.chmod(0o644)

    task = _make_task(kb, assignee="elias")
    task.id = "t_deadbeef"
    pid = kb._default_spawn(task, str(workspace))

    assert pid == 4245
    assert chowns == [(10000, 10000)]
    assert (log_path.stat().st_mode & 0o777) == 0o644


def test_worker_log_final_open_failure_closes_bound_parent_fd(monkeypatch, tmp_path):
    """Root worker-log open must not leak the bound parent fd on final-open refusal."""
    root = tmp_path / ".hermes"
    log_dir = root / "kanban" / "logs"
    log_dir.mkdir(parents=True)
    log_path = log_dir / "t_deadbeef.log"
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb

    monkeypatch.setattr(kb.os, "geteuid", lambda: 0, raising=False)
    root_fd = os.open(str(log_dir), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    closed: list[int] = []
    real_open = kb.os.open
    real_close = kb.os.close

    def fake_open(path, flags, mode=0o777, *, dir_fd=None):
        if path == "t_deadbeef.log" and dir_fd == root_fd:
            raise OSError("synthetic final-open refusal")
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def fake_close(fd):
        if fd == root_fd:
            closed.append(fd)
        return real_close(fd)

    monkeypatch.setattr(kb, "_open_dir_fd_from_root", lambda root_arg, parts: root_fd)
    monkeypatch.setattr(kb.os, "open", fake_open)
    monkeypatch.setattr(kb.os, "close", fake_close)

    try:
        with pytest.raises(OSError, match="synthetic final-open refusal"):
            kb._open_worker_log_for_append(log_path)
    finally:
        if not closed:
            real_close(root_fd)

    assert closed == [root_fd]


def test_default_spawn_fails_closed_on_task_log_parent_swap(monkeypatch, tmp_path):
    """Root dispatcher must not follow swapped kanban/logs parents."""
    root = tmp_path / ".hermes"
    profile = root / "profiles" / "elias"
    profile.mkdir(parents=True)
    root.joinpath("config.yaml").write_text("{}\n", encoding="utf-8")
    profile.joinpath("config.yaml").write_text("{}\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])
    monkeypatch.setattr(kb, "_runtime_hermes_ids", lambda: (10000, 10000))
    monkeypatch.setattr(kb.os, "geteuid", lambda: 0, raising=False)
    chowns: list[tuple[int, int]] = []
    monkeypatch.setattr(kb.os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: None)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    log_dir = root / "kanban" / "logs"
    log_dir.mkdir(parents=True)
    log_path = log_dir / "t_deadbeef.log"
    log_path.write_bytes(b"previous attempt\n")
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    real_root_and_rel = kb._worker_log_root_and_rel

    def swap_logs(path: Path):
        result = real_root_and_rel(path)
        if result is not None and log_dir.is_dir():
            log_dir.rename(root / "kanban" / "logs-real")
            log_dir.symlink_to(attacker, target_is_directory=True)
        return result

    monkeypatch.setattr(kb, "_worker_log_root_and_rel", swap_logs)
    task = _make_task(kb, assignee="elias")
    task.id = "t_deadbeef"

    with pytest.raises(OSError):
        kb._default_spawn(task, str(workspace))

    assert chowns == []

def test_resolve_worker_cli_toolsets_uses_profile_home_not_parent_config(monkeypatch, tmp_path):
    root = tmp_path / ".hermes"
    profile = root / "profiles" / "elias"
    profile.mkdir(parents=True)
    root.joinpath("config.yaml").write_text("platform_toolsets:\n  cli:\n    - kanban\n", encoding="utf-8")
    profile.joinpath("config.yaml").write_text(
        """
platform_toolsets:
  cli:
    - terminal
    - web
toolsets:
  - hermes-cli
""".lstrip(),
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb

    resolved = kb._resolve_worker_cli_toolsets(str(profile))

    assert resolved is not None
    assert "terminal" in resolved
    assert "web" in resolved
    assert "kanban" in resolved  # recovered worker lifecycle surface
    assert resolved != ["kanban"]


def test_default_spawn_honors_profile_disabled_toolsets_before_pinning(monkeypatch, tmp_path):
    """Worker argv must not re-enable MCP servers disabled by the assignee profile."""
    root = tmp_path / ".hermes"
    profile = root / "profiles" / "copilot-work"
    profile.mkdir(parents=True)
    root.joinpath("config.yaml").write_text(
        """
platform_toolsets:
  cli:
    - terminal
mcp_servers:
  local-mcp:
    url: http://root-only.example.invalid/mcp
fallback_model:
  provider: root-legacy
  model: stale-root-fallback
""".lstrip(),
        encoding="utf-8",
    )
    profile.joinpath("config.yaml").write_text(
        """
platform_toolsets:
  cli:
    - terminal
mcp_servers:
  local-mcp:
    url: http://profile-local.example.invalid/mcp
agent:
  # `hermes config set agent.disabled_toolsets '["local-mcp"]'` can leave a
  # JSON-looking scalar in older configs; it must still disable the toolset.
  disabled_toolsets: '["local-mcp"]'
fallback_providers: []
""".lstrip(),
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])
    captured = {}

    class FakeProc:
        pid = 4245

    def fake_popen(cmd, *args, **kwargs):
        captured["cmd"] = list(cmd)
        captured["env"] = dict(kwargs.get("env") or {})
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    pid = kb._default_spawn(_make_task(kb, assignee="copilot-work"), str(workspace))

    assert pid == 4245
    assert captured["env"]["HERMES_HOME"] == str(profile)
    pinned = captured["cmd"][captured["cmd"].index("--toolsets") + 1].split(",")
    assert "terminal" in pinned
    assert "kanban" in pinned
    assert "local-mcp" not in pinned


def test_default_spawn_profile_empty_fallback_chain_does_not_inherit_root_legacy(monkeypatch, tmp_path):
    """The spawned worker's profile HERMES_HOME must keep an empty fallback chain empty."""
    root = tmp_path / ".hermes"
    profile = root / "profiles" / "copilot-work"
    profile.mkdir(parents=True)
    root.joinpath("config.yaml").write_text(
        """
fallback_model:
  provider: root-legacy
  model: stale-root-fallback
platform_toolsets:
  cli:
    - terminal
""".lstrip(),
        encoding="utf-8",
    )
    profile.joinpath("config.yaml").write_text(
        """
fallback_providers: []
platform_toolsets:
  cli:
    - terminal
""".lstrip(),
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb
    from hermes_constants import reset_hermes_home_override, set_hermes_home_override
    from hermes_cli.config import load_config
    from hermes_cli.fallback_config import get_fallback_chain

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])
    captured = {}

    class FakeProc:
        pid = 4246

    def fake_popen(cmd, *args, **kwargs):
        captured["env"] = dict(kwargs.get("env") or {})
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    kb._default_spawn(_make_task(kb, assignee="copilot-work"), str(workspace))

    assert captured["env"]["HERMES_HOME"] == str(profile)
    token = set_hermes_home_override(captured["env"]["HERMES_HOME"])
    try:
        assert get_fallback_chain(load_config()) == []
    finally:
        reset_hermes_home_override(token)


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root bypasses POSIX file permission checks",
)
def test_worker_profile_preflight_reports_unreadable_auth_metadata_only(tmp_path):
    """Preflight must fail closed on unreadable credentials without reading them."""
    from hermes_cli import kanban_db as kb

    profile = tmp_path / ".hermes" / "profiles" / "copilot-work"
    profile.mkdir(parents=True)
    file_body = "credential file body should not appear in diagnostics"
    auth = profile / "auth.json"
    auth.write_text(file_body, encoding="utf-8")
    auth.chmod(0)
    try:
        err = kb._worker_profile_preflight_error("copilot-work", str(profile))
    finally:
        auth.chmod(0o600)

    assert err is not None
    assert "auth.json" in err
    assert "uid=" in err and "gid=" in err and "mode=0o0" in err
    assert file_body not in err


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root bypasses POSIX file permission checks",
)
def test_default_spawn_refuses_unreadable_profile_before_popen(monkeypatch, tmp_path):
    """A doomed worker should be recorded as spawn_failed, not launched."""
    root = tmp_path / ".hermes"
    profile = root / "profiles" / "copilot-work"
    profile.mkdir(parents=True)
    profile.joinpath("config.yaml").write_text("platform_toolsets:\n  cli:\n    - terminal\n", encoding="utf-8")
    auth = profile / "auth.json"
    auth.write_text('{"providers": {}}\n', encoding="utf-8")
    auth.chmod(0)
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])

    def fail_popen(*_args, **_kwargs):
        raise AssertionError("Popen must not run after profile preflight failure")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    try:
        with pytest.raises(RuntimeError) as exc:
            kb._default_spawn(
                _make_task(kb, assignee="copilot-work"),
                str(workspace),
            )
    finally:
        auth.chmod(0o600)

    msg = str(exc.value)
    assert "kanban worker profile preflight failed" in msg
    assert "auth.json" in msg


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root bypasses POSIX file permission checks",
)
def test_dispatch_records_profile_preflight_as_spawn_failed(monkeypatch, tmp_path):
    """Dispatcher should surface profile EACCES as a clear spawn failure."""
    from hermes_cli import kanban_db as kb

    root = tmp_path / ".hermes"
    root.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(root))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    kb._INITIALIZED_PATHS.clear()
    kb.init_db()

    profile = root / "profiles" / "copilot-work"
    profile.mkdir(parents=True)
    profile.joinpath("config.yaml").write_text("{}\n", encoding="utf-8")
    auth = profile / "auth.json"
    auth.write_text('{"providers": {}}\n', encoding="utf-8")
    auth.chmod(0)

    try:
        with kb.connect() as conn:
            tid = kb.create_task(conn, title="blocked by profile perms", assignee="copilot-work")
            result = kb.dispatch_once(conn, failure_limit=1)
            task = kb.get_task(conn, tid)
            assert task is not None
            assert result.spawned == []
            assert result.auto_blocked == [tid]
            assert task.status == "blocked"
            assert task.last_failure_error is not None
            assert "profile preflight failed" in task.last_failure_error
            assert "auth.json" in task.last_failure_error
            runs = kb.list_runs(conn, tid)
            assert runs[-1].outcome == "gave_up"
            assert runs[-1].metadata is not None
            assert runs[-1].metadata["trigger_outcome"] == "spawn_failed"
    finally:
        auth.chmod(0o600)
