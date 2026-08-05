"""Regression tests for multiplex profile-aware own-policy authorization."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from agent import secret_scope as ss
from gateway.config import GatewayConfig, Platform, PlatformConfig
from gateway.session import SessionSource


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
