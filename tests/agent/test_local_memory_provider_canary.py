"""Tests for the local-only memory-provider staging canary."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from unittest.mock import patch

from scripts.local_memory_provider_canary import run_canary


def test_local_memory_provider_canary_is_synthetic_and_bounded(tmp_path):
    output = tmp_path / "report.json"

    report = run_canary(output)

    assert output.exists()
    assert json.loads(output.read_text(encoding="utf-8")) == report
    assert report["local_only"] is True
    assert report["synthetic_only"] is True
    assert report["used_saas_memory_api"] is False
    assert report["modified_production_memory"] is False
    assert {row["candidate"] for row in report["candidates"]} == {
        "honcho_3_0_5_current",
        "honcho_3_0_9_embedding_shim",
        "mem0_oss_tools_only",
        "hindsight_disabled_fixture",
    }
    for candidate in report["candidates"]:
        assert candidate["lookup"]["p95_injected_chars"] <= report["caps"]["total_auto_injection_chars"]
        assert candidate["failure_isolation"]["hard_cap_respected"] is True
        assert candidate["backup_restore"]["backup_exists"] is True
        assert candidate["backup_restore"]["restore_roundtrip_ok"] is True
        assert candidate["tool_count"] >= 4
    assert "Keep production on the current Honcho provider" in report["recommendation"]


def test_honcho_cache_busting_uses_content_digest_not_stale_mtime(tmp_path, monkeypatch):
    """Rapid honcho.json rewrites must bust cache even with unchanged stat mtime."""
    from gateway.run import GatewayRunner

    cfg_path = tmp_path / "honcho.json"
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    GatewayRunner._HONCHO_CACHE_BUSTING_MEMO = {}

    cfg_path.write_text(
        json.dumps({"apiKey": "k", "peerName": "Igor", "pinPeerName": True}),
        encoding="utf-8",
    )
    fixed_ns = time.time_ns()
    original_stat = os.stat(cfg_path)

    class FrozenStat:
        st_mtime_ns = fixed_ns
        st_size = original_stat.st_size

        def __getattr__(self, name):
            return getattr(original_stat, name)

    with patch.object(Path, "stat", autospec=True, return_value=FrozenStat()):
        sig_pinned = GatewayRunner._extract_cache_busting_config({"memory": {"provider": "honcho"}})
        cfg_path.write_text(
            json.dumps({"apiKey": "k", "peerName": "Igor", "pinPeerName": False}),
            encoding="utf-8",
        )
        sig_unpinned = GatewayRunner._extract_cache_busting_config({"memory": {"provider": "honcho"}})

    assert sig_pinned["honcho.pin_peer_name"] is True
    assert sig_unpinned["honcho.pin_peer_name"] is False
