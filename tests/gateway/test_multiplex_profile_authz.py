"""Regression tests for multiplex profile-aware own-policy authorization."""

from datetime import datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
import asyncio
import threading

import pytest

from agent import secret_scope as ss
from gateway.config import GatewayConfig, Platform, PlatformConfig
from gateway.platforms.base import MessageEvent, MessageType, build_session_key
from gateway.session import SessionEntry, SessionSource


def _clear_auth_env(monkeypatch) -> None:
    for key in (
        "WECOM_ALLOWED_USERS",
        "GATEWAY_ALLOWED_USERS",
        "GATEWAY_ALLOW_ALL_USERS",
        "WECOM_ALLOW_ALL_USERS",
        "DISCORD_ALLOWED_USERS",
        "DISCORD_ALLOW_ALL_USERS",
    ):
        monkeypatch.delenv(key, raising=False)
    ss.set_multiplex_active(False)


@pytest.fixture(autouse=True)
def _reset_secret_scope():
    ss.set_multiplex_active(False)
    yield
    ss.set_multiplex_active(False)


def _make_multiplex_runner(monkeypatch):
    """Runner with default allowlist WeCom and secondary open-policy WeCom."""
    from gateway.run import GatewayRunner

    _clear_auth_env(monkeypatch)

    runner = object.__new__(GatewayRunner)
    runner.config = GatewayConfig(multiplex_profiles=True)

    default_adapter = SimpleNamespace(
        send=AsyncMock(),
        enforces_own_access_policy=True,
        _dm_policy="allowlist",
        _group_policy="pairing",
    )
    secondary_adapter = SimpleNamespace(
        send=AsyncMock(),
        enforces_own_access_policy=True,
        _dm_policy="open",
        _group_policy="open",
    )

    runner.adapters = {Platform.WECOM: default_adapter}
    runner._profile_adapters = {
        "coder": {Platform.WECOM: secondary_adapter},
    }
    runner.pairing_store = MagicMock()
    runner.pairing_store.is_approved.return_value = False
    return runner, default_adapter, secondary_adapter


def test_default_profile_still_trusts_own_allowlist(monkeypatch):
    """Default-profile allowlist trust is unchanged when profile is unstamped."""
    runner, _default_adapter, _secondary_adapter = _make_multiplex_runner(monkeypatch)

    source = SessionSource(
        platform=Platform.WECOM,
        user_id="allowed-user",
        chat_id="dm-chat",
        user_name="allowed-user",
        chat_type="dm",
        profile=None,
    )

    assert runner._is_user_authorized(source) is True


def test_active_profile_stamp_resolves_primary_adapter(monkeypatch):
    """A single-profile gateway stamps its active profile but stores adapters as primary."""
    runner, default_adapter, _secondary_adapter = _make_multiplex_runner(monkeypatch)
    runner._active_profile_name = lambda: "dev"

    assert runner._authorization_adapter(Platform.WECOM, profile="dev") is default_adapter


def test_secondary_allowlist_dm_behavior_ignores_unauthorized(monkeypatch):
    """Unauthorized-DM behavior must read the secondary adapter's dm_policy."""
    runner, _default_adapter, secondary_adapter = _make_multiplex_runner(monkeypatch)
    secondary_adapter._dm_policy = "allowlist"

    assert runner._get_unauthorized_dm_behavior(
        Platform.WECOM,
        profile="coder",
    ) == "ignore"
    assert runner._get_unauthorized_dm_behavior(Platform.WECOM) == "ignore"


def test_adapter_auth_check_stamps_secondary_profile(monkeypatch):
    """The adapter auth-check callback must stamp its own secondary profile.

    Regression for the gap where ``_make_adapter_auth_check`` built a
    profile-less ``SessionSource``, so a secondary adapter's external-context
    authorization (e.g. Slack/Discord thread-reply lookups) silently
    resolved the *active* profile's allowlist scope instead of its own.
    """
    from gateway.run import GatewayRunner

    _clear_auth_env(monkeypatch)

    runner = object.__new__(GatewayRunner)
    runner.config = GatewayConfig(multiplex_profiles=True)

    captured: dict = {}

    def fake_is_user_authorized(source):
        captured["profile"] = source.profile
        return True

    runner._is_user_authorized = fake_is_user_authorized

    check = runner._make_adapter_auth_check(Platform.WECOM, profile_name="coder")
    assert check("some-user", "dm", "dm-chat") is True
    assert captured["profile"] == "coder"


def test_startup_guard_gateway_allow_all_reads_scope_not_environ(monkeypatch):
    """The GATEWAY_ALLOW_ALL_USERS opt-in check inside the startup guard
    must honor the active profile secret scope (#93522): the default
    profile's env-only opt-in must not leak into a secondary profile that
    never opted in, and a secondary profile's own scoped opt-in must be
    honored."""
    from agent import secret_scope
    from gateway.run import _own_policy_open_startup_violation

    _clear_auth_env(monkeypatch)
    cfg = GatewayConfig(multiplex_profiles=True)
    cfg.platforms = {
        Platform.WECOM: PlatformConfig(enabled=True, extra={"dm_policy": "open"}),
    }

    previous_multiplex = secret_scope.is_multiplex_active()
    secret_scope.set_multiplex_active(True)
    monkeypatch.setenv("GATEWAY_ALLOW_ALL_USERS", "true")
    try:
        token = secret_scope.set_secret_scope({"SOMETHING_ELSE": "x"})
        try:
            violation = _own_policy_open_startup_violation(cfg)
        finally:
            secret_scope.reset_secret_scope(token)
        assert violation is not None, "default profile's env opt-in must not leak into the scoped secondary profile"

        token = secret_scope.set_secret_scope({"GATEWAY_ALLOW_ALL_USERS": "true"})
        try:
            violation = _own_policy_open_startup_violation(cfg)
        finally:
            secret_scope.reset_secret_scope(token)
        assert violation is None, "the secondary profile's own scoped opt-in must be honored"
    finally:
        secret_scope.set_multiplex_active(previous_multiplex)


def test_secondary_open_policy_fails_startup_guard(monkeypatch):
    """Secondary profiles must pass the same open-policy startup guard."""
    from gateway.run import _own_policy_open_startup_violation

    _clear_auth_env(monkeypatch)

    secondary_cfg = GatewayConfig(multiplex_profiles=True)
    secondary_cfg.platforms = {
        Platform.WECOM: PlatformConfig(
            enabled=True,
            extra={"dm_policy": "open"},
        ),
    }

    violation = _own_policy_open_startup_violation(secondary_cfg)
    assert violation is not None
    assert "wecom" in violation
    assert "open policy" in violation


def _make_discord_runner(monkeypatch):
    """Runner whose secondary Discord profile reaches env allowlist gates."""
    from gateway.run import GatewayRunner

    _clear_auth_env(monkeypatch)
    runner = object.__new__(GatewayRunner)
    runner.config = GatewayConfig(multiplex_profiles=True)
    runner.adapters = {Platform.DISCORD: SimpleNamespace(send=AsyncMock())}
    runner._profile_adapters = {
        "coder": {Platform.DISCORD: SimpleNamespace(send=AsyncMock())},
    }
    runner.pairing_store = MagicMock()
    runner.pairing_store.is_approved.return_value = False
    return runner


def _discord_dm_source(user_id="user-1", profile="coder"):
    return SessionSource(
        platform=Platform.DISCORD,
        user_id=user_id,
        chat_id="dm-chat",
        user_name=user_id,
        chat_type="dm",
        profile=profile,
    )


def test_secondary_discord_allowlist_does_not_inherit_process_env(monkeypatch):
    """Secondary Discord profiles must not inherit the primary env allowlist."""
    runner = _make_discord_runner(monkeypatch)
    monkeypatch.setenv("DISCORD_ALLOWED_USERS", "user-1")
    ss.set_multiplex_active(True)
    tok = ss.set_secret_scope({})
    try:
        assert runner._is_user_authorized(_discord_dm_source()) is False
    finally:
        ss.reset_secret_scope(tok)


def test_secondary_discord_scoped_allowlist_authorizes(monkeypatch):
    """The secondary profile's own Discord allowlist still authorizes users."""
    runner = _make_discord_runner(monkeypatch)
    monkeypatch.setenv("DISCORD_ALLOWED_USERS", "")
    ss.set_multiplex_active(True)
    tok = ss.set_secret_scope({"DISCORD_ALLOWED_USERS": "user-1"})
    try:
        assert runner._is_user_authorized(_discord_dm_source()) is True
    finally:
        ss.reset_secret_scope(tok)


def test_secondary_discord_allow_all_does_not_inherit_process_env(monkeypatch):
    """Secondary Discord profiles must not inherit primary allow-all flags."""
    runner = _make_discord_runner(monkeypatch)
    monkeypatch.setenv("DISCORD_ALLOW_ALL_USERS", "true")
    ss.set_multiplex_active(True)
    tok = ss.set_secret_scope({})
    try:
        assert runner._is_user_authorized(_discord_dm_source("random-user")) is False
    finally:
        ss.reset_secret_scope(tok)


def _make_busy_discord_runner(monkeypatch, tmp_path):
    """Runner shape for busy-message authz checks."""
    runner = _make_discord_runner(monkeypatch)
    runner._busy_input_mode = "interrupt"
    runner._busy_text_mode = "interrupt"
    runner._draining = False
    runner._sessions = {}
    runner._pending_messages = {}
    runner._busy_ack_ts = {}
    runner.hooks = MagicMock()
    runner.hooks.emit = AsyncMock()
    runner._resolve_profile_home_for_source = lambda source: tmp_path
    return runner


@pytest.mark.asyncio
async def test_busy_auth_scopes_secondary_profile_before_authorization(
    monkeypatch, tmp_path
):
    """Busy follow-up auth must not inherit the primary process env allowlist."""
    runner = _make_busy_discord_runner(monkeypatch, tmp_path)

    source = _discord_dm_source(profile="coder")
    event = MessageEvent(
        text="follow up",
        message_type=MessageType.TEXT,
        source=source,
        message_id="m1",
    )
    session_key = build_session_key(source)
    running_agent = MagicMock()
    runner._session_state(session_key).turn.agent = running_agent
    monkeypatch.setenv("DISCORD_ALLOWED_USERS", "user-1")
    monkeypatch.setenv("HERMES_GATEWAY_BUSY_ACK_ENABLED", "false")
    ss.set_multiplex_active(True)

    handled = await runner._handle_active_session_busy_message(event, session_key)

    assert handled is True
    running_agent.interrupt.assert_not_called()
    assert runner._pending_messages == {}


@pytest.mark.asyncio
async def test_busy_auth_honors_secondary_profile_allowlist(monkeypatch, tmp_path):
    """Busy follow-up auth must still honor the secondary profile's own allowlist."""
    runner = _make_busy_discord_runner(monkeypatch, tmp_path)
    (tmp_path / ".env").write_text("DISCORD_ALLOWED_USERS=user-1\n", encoding="utf-8")

    source = _discord_dm_source(profile="coder")
    event = MessageEvent(
        text="follow up",
        message_type=MessageType.TEXT,
        source=source,
        message_id="m1",
    )
    session_key = build_session_key(source)
    running_agent = MagicMock()
    runner._session_state(session_key).turn.agent = running_agent
    monkeypatch.setenv("DISCORD_ALLOWED_USERS", "primary-user")
    monkeypatch.setenv("HERMES_GATEWAY_BUSY_ACK_ENABLED", "false")
    ss.set_multiplex_active(True)

    handled = await runner._handle_active_session_busy_message(event, session_key)

    assert handled is True
    running_agent.interrupt.assert_called_once_with("follow up")


def _make_auto_resume_discord_runner(monkeypatch, tmp_path):
    """Runner shape for startup auto-resume authz checks."""
    runner = _make_discord_runner(monkeypatch)
    runner._sessions = {}
    runner._background_tasks = set()
    runner._startup_restore_in_progress = False
    runner._resolve_profile_home_for_source = lambda source: tmp_path
    runner._restart_loop_guard_config = lambda: (999, 60)
    runner._run_startup_resume_event = AsyncMock()
    runner._persist_active_agents = MagicMock()
    return runner


def _install_resume_entry(runner, source):
    """Install one fresh resume-pending entry for *source*."""
    session_key = build_session_key(source)
    now = datetime.now()
    runner.session_store = SimpleNamespace(
        _lock=threading.Lock(),
        _entries={
            session_key: SessionEntry(
                session_key=session_key,
                session_id="session-1",
                created_at=now,
                updated_at=now,
                origin=source,
                platform=Platform.DISCORD,
                chat_type="dm",
                resume_pending=True,
                resume_reason="restart_timeout",
                last_resume_marked_at=now,
            )
        },
        _ensure_loaded_locked=lambda: None,
    )


@pytest.mark.asyncio
async def test_auto_resume_auth_scopes_secondary_profile_before_authorization(
    monkeypatch, tmp_path
):
    """Startup auto-resume auth must not inherit the primary process env allowlist."""
    runner = _make_auto_resume_discord_runner(monkeypatch, tmp_path)
    _install_resume_entry(runner, _discord_dm_source(profile="coder"))
    monkeypatch.setenv("DISCORD_ALLOWED_USERS", "user-1")
    ss.set_multiplex_active(True)

    assert runner._schedule_resume_pending_sessions() == 0
    assert runner._run_startup_resume_event.await_count == 0


@pytest.mark.asyncio
async def test_auto_resume_auth_honors_secondary_profile_allowlist(monkeypatch, tmp_path):
    """Startup auto-resume auth must still honor the secondary profile's allowlist."""
    runner = _make_auto_resume_discord_runner(monkeypatch, tmp_path)
    source = _discord_dm_source(profile="coder")
    _install_resume_entry(runner, source)
    (tmp_path / ".env").write_text("DISCORD_ALLOWED_USERS=user-1\n", encoding="utf-8")
    monkeypatch.setenv("DISCORD_ALLOWED_USERS", "primary-user")
    ss.set_multiplex_active(True)

    assert runner._schedule_resume_pending_sessions() == 1
    await asyncio.sleep(0)
    assert runner._run_startup_resume_event.await_count == 1


def test_routed_secondary_auth_does_not_inherit_existing_default_scope(
    monkeypatch, tmp_path
):
    """A routed secondary source must not authorize under an existing default scope."""
    from gateway.run import _profile_runtime_scope

    runner = _make_discord_runner(monkeypatch)
    default_home = tmp_path / "default"
    coder_home = tmp_path / "profiles" / "coder"
    default_home.mkdir(parents=True)
    coder_home.mkdir(parents=True)
    (default_home / ".env").write_text(
        "DISCORD_ALLOWED_USERS=user-1\n",
        encoding="utf-8",
    )
    runner._resolve_profile_home_for_source = lambda source: coder_home
    ss.set_multiplex_active(True)

    with _profile_runtime_scope(default_home):
        assert runner._is_user_authorized(_discord_dm_source(profile="coder")) is False


def test_routed_secondary_auth_uses_its_own_scope_when_default_scope_installed(
    monkeypatch, tmp_path
):
    """A routed secondary source must re-scope and honor its own allowlist."""
    from gateway.run import _profile_runtime_scope

    runner = _make_discord_runner(monkeypatch)
    default_home = tmp_path / "default"
    coder_home = tmp_path / "profiles" / "coder"
    default_home.mkdir(parents=True)
    coder_home.mkdir(parents=True)
    (default_home / ".env").write_text(
        "DISCORD_ALLOWED_USERS=primary-user\n",
        encoding="utf-8",
    )
    (coder_home / ".env").write_text(
        "DISCORD_ALLOWED_USERS=user-1\n",
        encoding="utf-8",
    )
    runner._resolve_profile_home_for_source = lambda source: coder_home
    ss.set_multiplex_active(True)

    with _profile_runtime_scope(default_home):
        assert runner._is_user_authorized(_discord_dm_source(profile="coder")) is True
