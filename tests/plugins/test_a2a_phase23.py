"""
Streaming / push / anti-loop / task-store tests for the A2A plugin (v1.0).

Tests cover:
- v1.0 SSE StreamResponse format (member-name discrimination, no kind/final)
- message/stream and tasks/subscribe end-to-end against a live server
- Push notification HMAC signing
- Anti-loop ping-pong protection (TurnTracker + live rejection)
- Rate limiting (per-identity sliding window)
- Metrics collection (real latency)
- Task store (idempotent completion, watchers, orphan handling)
- Dynamic Agent Cards from the live tool registry
- Capability-based routing with fan-out (a2a_orchestrate)
- SSRF protection for push callback URLs
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import sqlite3
import socket
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import Future
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from plugins.platforms.a2a import protocol, security, tools


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _make_live_adapter(monkeypatch, reply_fn=None):
    from plugins.platforms.a2a.adapter import A2AAdapter
    from gateway.config import PlatformConfig

    port = _free_port()
    monkeypatch.setenv("A2A_PORT", str(port))
    adapter = A2AAdapter(PlatformConfig(enabled=True))

    async def fake_handle_message(event):
        reply = "ECHO: " + event.text if reply_fn is None else reply_fn(event)
        if reply is not None:
            await adapter.send(event.source.chat_id, reply, metadata={"notify": True})

    adapter.handle_message = fake_handle_message  # type: ignore
    adapter._message_handler = object()
    return adapter, f"http://127.0.0.1:{port}"


def _post_sse(url, body):
    """POST a JSON-RPC request and return the parsed SSE stream as
    (data_payloads, event_names).  Unwraps the JSON-RPC envelope from
    each data frame so callers see bare StreamResponse objects."""
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        raw = r.read().decode("utf-8")
    payloads, events = [], []
    for block in raw.split("\n\n"):
        for line in block.splitlines():
            if line.startswith("event: "):
                events.append(line[len("event:"):].strip())
            elif line.startswith("data: "):
                data = line[len("data: "):].strip()
                if data:
                    obj = json.loads(data)
                    # Unwrap JSON-RPC envelope: {"jsonrpc":"2.0","id":...,"result":{...}}
                    if isinstance(obj, dict) and "jsonrpc" in obj and "result" in obj:
                        payloads.append(obj["result"])
                    else:
                        payloads.append(obj)
            # SSE comment lines (": done") are ignored — not data frames.
    return payloads, events


def _post_json(url, body, headers=None):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **(headers or {})}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())


def _send_body(text, ctx="", method="message/send"):
    return {
        "jsonrpc": "2.0", "id": "1", "method": method,
        "params": {"message": protocol.text_message(protocol.ROLE_USER, text, context_id=ctx)},
    }


class _PushHook:
    def __init__(self, secret: str, statuses: list[int] | None = None):
        self.secret = secret
        self.statuses = statuses if statuses is not None else [204]
        self.received: list[dict] = []
        self.signatures: list[str] = []
        self.event = threading.Event()

        hook = self

        class PushHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
                hook.received.append(body)
                hook.signatures.append(self.headers.get("X-A2A-Signature", ""))
                self.send_response(hook.statuses.pop(0))
                self.end_headers()
                hook.event.set()

            def log_message(self, format, *args):
                return

        self.httpd = HTTPServer(("127.0.0.1", 0), PushHandler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/a2a/callback"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def assert_one_signed_state(self, state: str, *, task_id: str | None = None):
        assert self.event.wait(timeout=5), "push callback never received"
        assert len(self.received) == 1
        payload = self.received[0]
        expected = hmac.new(
            self.secret.encode(),
            json.dumps(payload, sort_keys=True, ensure_ascii=False).encode(),
            hashlib.sha256,
        ).hexdigest()
        assert self.signatures == [expected]
        su = payload["statusUpdate"]
        assert su["status"]["state"] == state
        if task_id is not None:
            assert su["taskId"] == task_id


def _inline_push_body(text: str, callback: str, *, ctx: str = "", task_id: str = "") -> dict:
    params = {
        "message": protocol.text_message(protocol.ROLE_USER, text, context_id=ctx),
        "configuration": {"taskPushNotificationConfig": {"url": callback}},
    }
    if task_id:
        params["message"]["taskId"] = task_id
    return {"jsonrpc": "2.0", "id": "1", "method": "message/send", "params": params}


# ═════════════════════════════════════════════════════════════════════════════
# v1.0 SSE StreamResponse format
# ═════════════════════════════════════════════════════════════════════════════


class TestStreamResponseFormat:
    def test_status_update_shape(self):
        ev = protocol.status_update("task-1", "ctx-1", protocol.STATE_WORKING)
        assert set(ev.keys()) == {"statusUpdate"}
        su = ev["statusUpdate"]
        assert su["taskId"] == "task-1"
        assert su["contextId"] == "ctx-1"
        assert su["status"]["state"] == "TASK_STATE_WORKING"
        assert "kind" not in su and "final" not in su

    def test_status_update_with_message(self):
        ev = protocol.status_update("t", "c", protocol.STATE_INPUT_REQUIRED, "which one?")
        msg = ev["statusUpdate"]["status"]["message"]
        assert msg["role"] == "ROLE_AGENT"
        assert protocol.extract_text(msg) == "which one?"

    def test_artifact_update_shape(self):
        ev = protocol.artifact_update("task-1", "ctx-1", "the result")
        assert set(ev.keys()) == {"artifactUpdate"}
        au = ev["artifactUpdate"]
        assert au["taskId"] == "task-1"
        part = au["artifact"]["parts"][0]
        assert part == {"text": "the result", "mediaType": "text/plain"}
        assert "kind" not in au and "final" not in au

    def test_sse_data_framing(self):
        chunk = protocol.sse_data({"statusUpdate": {"taskId": "t"}})
        assert chunk.startswith("data: ")
        assert chunk.endswith("\n\n")
        # No event-name line: v1.0 discriminates by member presence.
        assert "event:" not in chunk

    def test_sse_data_jsonrpc_envelope(self):
        """A2A v1.0 §9.4: SSE frames must be JSON-RPC-wrapped when req_id is
        provided.  Bare StreamResponse (REST binding) breaks a2a-sdk clients."""
        chunk = protocol.sse_data({"statusUpdate": {"taskId": "t"}}, req_id="42")
        assert chunk.startswith("data: ")
        obj = json.loads(chunk[len("data: "):].strip())
        assert obj["jsonrpc"] == "2.0"
        assert obj["id"] == "42"
        assert "result" in obj
        assert obj["result"]["statusUpdate"]["taskId"] == "t"

    def test_sse_data_no_envelope_without_req_id(self):
        """Without req_id, sse_data falls back to bare payload for legacy callers."""
        chunk = protocol.sse_data({"statusUpdate": {"taskId": "t"}})
        obj = json.loads(chunk[len("data: "):].strip())
        assert "jsonrpc" not in obj
        assert obj["statusUpdate"]["taskId"] == "t"

    def test_sse_done_marker(self):
        """v1.0 signals stream completion by closing the stream.  The done
        marker is an SSE comment (``: done``), not a parseable data frame —
        emitting ``data: {}`` breaks JSON-RPC clients that try to parse it."""
        done = protocol.sse_done()
        assert ": done" in done
        assert "data:" not in done  # no data frame for SDK to parse
        assert done.endswith("\n\n")


@pytest.mark.integration
class TestStreamingEndToEnd:
    def test_message_stream_v1_events(self, monkeypatch):
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        adapter, base = _make_live_adapter(monkeypatch)

        async def run():
            assert await adapter.connect() is True
            payloads, events = await asyncio.to_thread(
                _post_sse, base + "/", _send_body("stream me", method="message/stream"))

            # Discrimination is by member name; every payload is a StreamResponse.
            # v1.0 streaming begins with the current Task (or a direct Message),
            # followed by status/artifact updates until terminal closure.
            for p in payloads:
                assert set(p.keys()) <= {"task", "message", "statusUpdate", "artifactUpdate"}
                assert "kind" not in json.dumps(p)
            assert "task" in payloads[0]
            assert payloads[0]["task"]["status"]["state"] == "TASK_STATE_SUBMITTED"

            states = [p["statusUpdate"]["status"]["state"]
                      for p in payloads if "statusUpdate" in p]
            assert states[0] == "TASK_STATE_WORKING"
            assert "TASK_STATE_WORKING" in states
            assert states[-1] == "TASK_STATE_COMPLETED"
            # No v0.3 'final' flag anywhere; closure is the terminal signal.
            assert all("final" not in p.get("statusUpdate", {}) for p in payloads)

            artifacts = [p["artifactUpdate"] for p in payloads if "artifactUpdate" in p]
            assert len(artifacts) == 1
            assert "ECHO:" in protocol.extract_text(artifacts[0]["artifact"])

            assert events == []  # v1.0: stream closure is the terminal signal, no event frame
            await adapter.disconnect()

        asyncio.run(run())

    def test_tasks_subscribe_replays_terminal_state(self, monkeypatch):
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        adapter, base = _make_live_adapter(monkeypatch)

        async def run():
            assert await adapter.connect() is True
            resp = await asyncio.to_thread(_post_json, base + "/", _send_body("hello"))
            task = resp["result"]

            payloads, events = await asyncio.to_thread(_post_sse, base + "/", {
                "jsonrpc": "2.0", "id": "2", "method": "tasks/subscribe",
                "params": {"taskId": task["id"]},
            })
            states = [p["statusUpdate"]["status"]["state"]
                      for p in payloads if "statusUpdate" in p]
            assert "TASK_STATE_COMPLETED" in states
            artifacts = [p for p in payloads if "artifactUpdate" in p]
            assert artifacts and "ECHO:" in protocol.extract_text(
                artifacts[0]["artifactUpdate"]["artifact"])
            assert events == []  # v1.0: stream closure is the terminal signal, no event frame
            await adapter.disconnect()

        asyncio.run(run())

    @pytest.mark.parametrize("state, reply", [
        (protocol.STATE_INPUT_REQUIRED, "Which repo?"),
        (protocol.STATE_AUTH_REQUIRED, "Please authenticate GitHub"),
    ])
    def test_tasks_subscribe_replays_attention_state_without_waiting(self, monkeypatch, state, reply):
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        monkeypatch.setenv("A2A_REPLY_TIMEOUT", "10")
        adapter, base = _make_live_adapter(monkeypatch)

        async def run():
            assert await adapter.connect() is True
            rec = adapter.tasks.create("task-needs-peer", "ctx-needs-peer", "ip:127.0.0.1")
            adapter.tasks.complete(rec["task_id"], state, reply)
            started = time.monotonic()

            payloads, events = await asyncio.to_thread(_post_sse, base + "/", {
                "jsonrpc": "2.0", "id": "2", "method": "tasks/subscribe",
                "params": {"taskId": rec["task_id"]},
            })

            elapsed = time.monotonic() - started
            states = [p["statusUpdate"]["status"]["state"]
                      for p in payloads if "statusUpdate" in p]
            messages = [protocol.extract_text(p["statusUpdate"]["status"].get("message", {}))
                        for p in payloads if "statusUpdate" in p]
            assert elapsed < 1.0
            assert states == [state]
            assert messages == [reply]
            assert events == []
            await adapter.disconnect()

        asyncio.run(run())

    def test_tasks_subscribe_unknown_task(self, monkeypatch):
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        adapter, base = _make_live_adapter(monkeypatch)

        async def run():
            assert await adapter.connect() is True
            resp = await asyncio.to_thread(_post_json, base + "/", {
                "jsonrpc": "2.0", "id": "2", "method": "tasks/subscribe",
                "params": {"taskId": "ghost"},
            })
            assert resp["error"]["code"] == protocol.ERR_TASK_NOT_FOUND
            await adapter.disconnect()

        asyncio.run(run())

    def test_agent_card_advertises_streaming(self):
        card = protocol.build_agent_card(
            name="test", url="http://localhost:9900/",
            description="test", streaming=True, push_notifications=True,
        )
        assert card["capabilities"]["streaming"] is True
        assert card["capabilities"]["pushNotifications"] is True


# ═════════════════════════════════════════════════════════════════════════════
# Push notification signing
# ═════════════════════════════════════════════════════════════════════════════


class TestPushSigning:
    def test_sign_push_payload_deterministic(self, monkeypatch):
        monkeypatch.setenv("A2A_PUSH_SECRET", "test-secret-123")
        payload = {"statusUpdate": {"taskId": "task-1"}}
        sig = security.sign_push_payload(payload)
        assert sig
        import hashlib
        import hmac as hmac_mod
        expected = hmac_mod.new(
            b"test-secret-123",
            json.dumps(payload, sort_keys=True, ensure_ascii=False).encode(),
            hashlib.sha256,
        ).hexdigest()
        assert sig == expected

    def test_no_secret_means_unsigned(self, monkeypatch):
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        assert security.sign_push_payload({"x": 1}) == ""

    def test_falls_back_to_bearer_token(self, monkeypatch):
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.setenv("A2A_BEARER_TOKEN", "bearer-as-push-secret")
        assert security.sign_push_payload({"x": 1})

    def test_push_secret_file_signs_payload(self, monkeypatch, tmp_path):
        secret_file = tmp_path / "a2a-push-secret"
        secret_file.write_text("push-secret-from-file\n", encoding="utf-8")
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.setenv("A2A_PUSH_SECRET_FILE", str(secret_file))
        payload = {"statusUpdate": {"taskId": "task-file"}}

        sig = security.sign_push_payload(payload)

        import hashlib
        import hmac as hmac_mod
        expected = hmac_mod.new(
            b"push-secret-from-file",
            json.dumps(payload, sort_keys=True, ensure_ascii=False).encode(),
            hashlib.sha256,
        ).hexdigest()
        assert sig == expected

    def test_push_secret_falls_back_to_bearer_token_file(self, monkeypatch, tmp_path):
        bearer_file = tmp_path / "a2a-bearer"
        bearer_file.write_text("bearer-file-secret\n", encoding="utf-8")
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.setenv("A2A_BEARER_TOKEN_FILE", str(bearer_file))

        assert security.get_push_secret() == "bearer-file-secret"
        assert security.sign_push_payload({"x": 1})

    def test_named_push_peer_identity_uses_only_matching_token(self, monkeypatch, tmp_path):
        tokens_file = tmp_path / "peer-tokens"
        tokens_file.write_text("codex-runner:codex-token,other:other-token\n", encoding="utf-8")
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.delenv("A2A_PUSH_SECRET_FILE", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN_FILE", raising=False)
        monkeypatch.setenv("A2A_PEER_TOKENS_FILE", str(tokens_file))
        monkeypatch.setenv("A2A_PUSH_PEER_IDENTITY", "codex-runner")
        payload = {"statusUpdate": {"taskId": "task-named"}}

        sig = security.sign_push_payload(payload)

        import hashlib
        import hmac as hmac_mod
        body = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()
        assert sig == hmac_mod.new(b"codex-token", body, hashlib.sha256).hexdigest()
        assert sig != hmac_mod.new(
            b"codex-runner:codex-token", body, hashlib.sha256
        ).hexdigest()

    def test_peer_tokens_file_without_push_identity_fails_closed(self, monkeypatch, tmp_path):
        tokens_file = tmp_path / "peer-tokens"
        tokens_file.write_text("codex-runner:codex-token\n", encoding="utf-8")
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.delenv("A2A_PUSH_SECRET_FILE", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN_FILE", raising=False)
        monkeypatch.delenv("A2A_PUSH_PEER_IDENTITY", raising=False)
        monkeypatch.setenv("A2A_PEER_TOKENS_FILE", str(tokens_file))

        with pytest.raises(security.A2ASecretFileError):
            security.sign_push_payload({"x": 1})

    def test_inline_peer_tokens_sign_for_selected_identity(self, monkeypatch):
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.delenv("A2A_PUSH_SECRET_FILE", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN_FILE", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS_FILE", raising=False)
        monkeypatch.setenv("A2A_PEER_TOKENS", "codex-runner:codex-token,other:other-token")
        payload = {"statusUpdate": {"taskId": "task-inline"}}

        sig = security.sign_push_payload_for_peer(payload, "codex-runner")

        body = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()
        assert sig == hmac.new(b"codex-token", body, hashlib.sha256).hexdigest()
        assert sig != hmac.new(b"other-token", body, hashlib.sha256).hexdigest()

    def test_outbox_persists_selected_push_peer_for_signing(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.delenv("A2A_PUSH_SECRET_FILE", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN_FILE", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS_FILE", raising=False)
        monkeypatch.setenv("A2A_PEER_TOKENS", "codex-runner:codex-token,other:other-token")
        monkeypatch.setenv("A2A_PUSH_PEER_IDENTITY", "codex-runner")
        store = protocol.TaskStore()
        store.create("task-peer-bound", "ctx-peer-bound", "ip:10.0.0.5")
        store.set_push_config(
            "task-peer-bound",
            "https://example.com/hook",
            peer="ip:10.0.0.5",
            push_peer=security.select_push_peer_identity("ip:10.0.0.5"),
        )
        outbox = store.create_push_outbox("task-peer-bound", {"statusUpdate": {"taskId": "task-peer-bound"}})

        assert outbox is not None
        assert outbox["peer"] == "ip:10.0.0.5"
        assert outbox["push_peer"] == "codex-runner"

    def test_authenticated_peer_overrides_global_push_identity(self, monkeypatch):
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.delenv("A2A_PUSH_SECRET_FILE", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN_FILE", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS_FILE", raising=False)
        monkeypatch.setenv("A2A_PEER_TOKENS", "alice:alice-token,codex-runner:codex-token")
        monkeypatch.setenv("A2A_PUSH_PEER_IDENTITY", "codex-runner")
        payload = {"statusUpdate": {"taskId": "task-alice"}}

        push_peer = security.select_push_peer_identity("alice")
        sig = security.sign_push_payload_for_peer(payload, push_peer)

        body = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()
        assert push_peer == "alice"
        assert sig == hmac.new(b"alice-token", body, hashlib.sha256).hexdigest()
        assert sig != hmac.new(b"codex-token", body, hashlib.sha256).hexdigest()

    def test_authenticated_peer_overrides_global_push_identity_from_token_file(self, monkeypatch, tmp_path):
        tokens_file = tmp_path / "peer-tokens"
        tokens_file.write_text("alice:alice-file-token,codex-runner:codex-file-token\n", encoding="utf-8")
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.delenv("A2A_PUSH_SECRET_FILE", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN_FILE", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        monkeypatch.setenv("A2A_PEER_TOKENS_FILE", str(tokens_file))
        monkeypatch.setenv("A2A_PUSH_PEER_IDENTITY", "codex-runner")
        payload = {"statusUpdate": {"taskId": "task-alice-file"}}

        push_peer = security.select_push_peer_identity("alice")
        sig = security.sign_push_payload_for_peer(payload, push_peer)

        body = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()
        assert push_peer == "alice"
        assert sig == hmac.new(b"alice-file-token", body, hashlib.sha256).hexdigest()
        assert sig != hmac.new(b"codex-file-token", body, hashlib.sha256).hexdigest()

    def test_inline_peer_tokens_without_identity_fail_closed(self, monkeypatch):
        monkeypatch.delenv("A2A_PUSH_SECRET", raising=False)
        monkeypatch.delenv("A2A_PUSH_SECRET_FILE", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_BEARER_TOKEN_FILE", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS_FILE", raising=False)
        monkeypatch.delenv("A2A_PUSH_PEER_IDENTITY", raising=False)
        monkeypatch.setenv("A2A_PEER_TOKENS", "codex-runner:codex-token")

        with pytest.raises(security.A2ASecretFileError):
            security.sign_push_payload({"x": 1})

        with pytest.raises(security.A2ASecretFileError):
            security.sign_push_payload_for_peer({"x": 1}, "")


# ═════════════════════════════════════════════════════════════════════════════
# Anti-loop ping-pong protection
# ═════════════════════════════════════════════════════════════════════════════


class TestAntiLoopProtection:
    def test_track_turn_increments(self):
        turns = protocol.TurnTracker()
        assert turns.track("c1") == 1
        assert turns.track("c1") == 2
        assert turns.track("c1") == 3
        assert turns.track("c2") == 1  # separate context

    def test_reset_turns_clears(self):
        turns = protocol.TurnTracker()
        for _ in range(5):
            turns.track("c1")
        turns.reset("c1")
        assert turns.track("c1") == 1

    def test_max_pingpong_turns_default(self, monkeypatch):
        monkeypatch.delenv("A2A_MAX_PINGPONG_TURNS", raising=False)
        assert protocol.max_pingpong_turns() == 5

    def test_max_pingpong_turns_env_override(self, monkeypatch):
        monkeypatch.setenv("A2A_MAX_PINGPONG_TURNS", "10")
        assert protocol.max_pingpong_turns() == 10
        monkeypatch.setenv("A2A_MAX_PINGPONG_TURNS", "50")
        assert protocol.max_pingpong_turns() == 20  # hard cap
        monkeypatch.setenv("A2A_MAX_PINGPONG_TURNS", "0")
        assert protocol.max_pingpong_turns() == 1  # min 1

    @pytest.mark.integration
    def test_loop_rejected_live(self, monkeypatch):
        """The turn past the limit is REJECTED (v1.0 state), not failed."""
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        monkeypatch.setenv("A2A_MAX_PINGPONG_TURNS", "2")
        adapter, base = _make_live_adapter(monkeypatch)

        async def run():
            assert await adapter.connect() is True
            states = []
            for _ in range(3):
                resp = await asyncio.to_thread(
                    _post_json, base + "/", _send_body("ping", ctx="ctx-pingpong"))
                states.append(resp["result"]["status"]["state"])
            assert states[0] == "TASK_STATE_COMPLETED"
            assert states[1] == "TASK_STATE_COMPLETED"
            assert states[2] == "TASK_STATE_REJECTED"
            await adapter.disconnect()

        asyncio.run(run())


# ═════════════════════════════════════════════════════════════════════════════
# Rate limiting
# ═════════════════════════════════════════════════════════════════════════════


class TestRateLimiting:
    def test_allows_under_limit(self, monkeypatch):
        monkeypatch.setenv("A2A_RATE_LIMIT", "10")
        rl = protocol.RateLimiter()
        for _ in range(10):
            assert rl.allow("peer-1") is True

    def test_blocks_over_limit(self, monkeypatch):
        monkeypatch.setenv("A2A_RATE_LIMIT", "3")
        rl = protocol.RateLimiter()
        assert rl.allow("peer-2") is True
        assert rl.allow("peer-2") is True
        assert rl.allow("peer-2") is True
        assert rl.allow("peer-2") is False  # 4th blocked

    def test_separate_per_identity(self, monkeypatch):
        monkeypatch.setenv("A2A_RATE_LIMIT", "2")
        rl = protocol.RateLimiter()
        assert rl.allow("peer-a") is True
        assert rl.allow("peer-a") is True
        assert rl.allow("peer-a") is False
        assert rl.allow("peer-b") is True  # different bucket
        assert rl.allow("peer-b") is True

    @pytest.mark.integration
    def test_rate_limit_live_returns_429(self, monkeypatch):
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        monkeypatch.setenv("A2A_RATE_LIMIT", "2")
        adapter, base = _make_live_adapter(monkeypatch)

        async def run():
            assert await adapter.connect() is True

            def _burst():
                codes = []
                for _ in range(3):
                    try:
                        _post_json(base + "/", _send_body("hi"))
                        codes.append(200)
                    except urllib.error.HTTPError as e:
                        codes.append(e.code)
                        err = json.loads(e.read().decode())
                        assert err["error"]["code"] == protocol.ERR_RATE_LIMITED
                return codes

            codes = await asyncio.to_thread(_burst)
            assert codes[:2] == [200, 200]
            assert codes[2] == 429
            await adapter.disconnect()

        asyncio.run(run())


# ═════════════════════════════════════════════════════════════════════════════
# Metrics
# ═════════════════════════════════════════════════════════════════════════════


class TestMetrics:
    def test_metrics_snapshot_has_fields(self):
        m = protocol.metrics.snapshot()
        for field in ("uptime_seconds", "inbound_total", "outbound_total",
                      "streams_started", "push_sent", "push_failed",
                      "tasks_completed", "tasks_failed", "anti_loop_triggers",
                      "rate_limit_triggers", "avg_latency_ms"):
            assert field in m

    def test_record_latency_updates_average(self):
        m = protocol.Metrics()
        m.record_latency(0.1)
        m.record_latency(0.3)
        assert 0.19 <= m.avg_latency() <= 0.21

    @pytest.mark.integration
    def test_latency_is_actually_recorded_live(self, monkeypatch):
        """The avg latency metric must be fed by real elapsed time, not a
        hardcoded 0."""
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)

        def slow_reply(event):
            time.sleep(0.05)
            return "done"

        adapter, base = _make_live_adapter(monkeypatch, reply_fn=slow_reply)

        async def run():
            assert await adapter.connect() is True
            before = len(protocol.metrics._latencies)
            await asyncio.to_thread(_post_json, base + "/", _send_body("time me"))
            new = list(protocol.metrics._latencies)[before:]
            assert new and new[-1] >= 0.05
            await adapter.disconnect()

        asyncio.run(run())


# ═════════════════════════════════════════════════════════════════════════════
# Task store
# ═════════════════════════════════════════════════════════════════════════════


class TestTaskStore:
    def test_create_and_get(self):
        store = protocol.TaskStore()
        store.create("t1", "c1", "peer-1")
        rec = store.get("t1")
        assert rec["state"] == protocol.STATE_SUBMITTED
        assert rec["context_id"] == "c1"
        assert rec["peer"] == "peer-1"

    def test_complete_keeps_task_queryable(self):
        store = protocol.TaskStore()
        store.create("t1", "c1", "p")
        store.complete("t1", protocol.STATE_COMPLETED, "the reply")
        rec = store.get("t1")
        assert rec is not None
        assert rec["state"] == protocol.STATE_COMPLETED
        assert rec["reply"] == "the reply"

    def test_complete_is_idempotent(self):
        store = protocol.TaskStore()
        store.create("t1", "c1", "p")
        assert store.complete("t1", protocol.STATE_COMPLETED, "first") is not None
        # Second terminal transition is refused (prevents double-counting).
        assert store.complete("t1", protocol.STATE_FAILED, "second") is None
        assert store.get("t1")["state"] == protocol.STATE_COMPLETED
        assert store.complete("ghost", protocol.STATE_FAILED) is None

    def test_watch_resolves_on_complete(self):
        store = protocol.TaskStore()
        store.create("t1", "c1", "p")
        fut = store.watch("t1")
        assert not fut.done()
        store.complete("t1", protocol.STATE_COMPLETED, "answer")
        assert fut.result(timeout=0) == (protocol.STATE_COMPLETED, "answer")

    def test_watch_terminal_resolves_immediately(self):
        store = protocol.TaskStore()
        store.create("t1", "c1", "p")
        store.complete("t1", protocol.STATE_FAILED, "err")
        fut = store.watch("t1")
        assert fut.result(timeout=0) == (protocol.STATE_FAILED, "err")
        assert store.watch("ghost") is None

    def test_fail_orphans(self):
        store = protocol.TaskStore()
        store.create("t-old", "c1", "p")
        store.create("t-new", "c1", "p")
        old = store._get_scoped("t-old")
        assert old is not None
        old["created_at"] = time.time() - 600
        failed = store.fail_orphans(timeout_seconds=300)
        assert failed == ["t-old"]
        assert store.get("t-old")["state"] == protocol.STATE_FAILED
        assert store.get("t-new")["state"] == protocol.STATE_SUBMITTED
        # Second sweep does nothing (already terminal).
        assert store.fail_orphans(timeout_seconds=300) == []

    def test_live_lease_prevents_300_second_orphan_and_stale_lease_fails_after_restart(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore()
        store.create("live", "ctx-live", "peer")
        store.set_state("live", protocol.STATE_WORKING)
        lease = store.acquire_lease("live", "pid:123", ttl_seconds=3600)
        assert lease is not None
        rec = store._get_scoped("live")
        assert rec is not None
        rec["created_at"] = time.time() - 301
        store._persist_task_locked(rec)

        assert store.fail_orphans(timeout_seconds=300) == []
        assert store.get("live")["state"] == protocol.STATE_WORKING

        restarted = protocol.TaskStore()
        rec = restarted._get_scoped("live")
        assert rec is not None
        rec["lease_deadline"] = time.time() - 1
        restarted._persist_task_locked(rec)

        assert restarted.fail_orphans(timeout_seconds=300) == ["live"]
        assert restarted.get("live")["state"] == protocol.STATE_FAILED

    def test_live_lease_cannot_be_replaced_until_it_expires(self):
        store = protocol.TaskStore()
        store.create("exclusive", "ctx-exclusive", "peer")
        store.set_state("exclusive", protocol.STATE_WORKING)
        first = store.acquire_lease("exclusive", "owner-one", ttl_seconds=30)
        assert first is not None

        assert store.acquire_lease("exclusive", "owner-two", ttl_seconds=30) is None

        with store._lock:
            rec = store._get_scoped("exclusive")
            assert rec is not None
            rec["lease_deadline"] = time.time() - 1
            store._persist_task_locked(rec)
        second = store.acquire_lease("exclusive", "owner-two", ttl_seconds=30)
        assert second is not None
        assert second["generation"] > first["generation"]

    def test_profile_lease_renews_while_waiting_for_forward_lock(self, monkeypatch, tmp_path):
        from gateway.config import PlatformConfig
        from plugins.platforms.a2a.adapter import A2AAdapter

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        adapter = A2AAdapter(PlatformConfig(enabled=True, extra={
            "agents": {"work": {"profile": "work", "tenant": "work", "timeout": 5}}
        }))
        agent = adapter._agents["work"]
        scope = adapter._scope_for_agent(agent)
        task_id = "queued-lock-task"
        adapter.tasks.create(task_id, "ctx-lease", "peer", *scope)
        adapter.tasks.set_state(task_id, protocol.STATE_WORKING)
        lease = adapter.tasks.acquire_lease(task_id, "owner-queued", 1, *scope, peer="peer")
        assert lease is not None

        class FakeProc:
            returncode = 0

            def communicate(self, timeout=None):
                return "profile reply", ""

        monkeypatch.setattr("plugins.platforms.a2a.adapter.subprocess.Popen", lambda *a, **k: FakeProc())
        lock = adapter._forward_lock(("work", "work", "ctx-lease"))
        assert lock.acquire(timeout=0)
        result = {}
        started = threading.Event()

        def run_forward():
            started.set()
            result["value"] = adapter._forward_to_profile(
                agent,
                "peer",
                "ctx-lease",
                "queued work",
                task_id=task_id,
                lease=lease,
            )

        thread = threading.Thread(target=run_forward, daemon=True)
        thread.start()
        assert started.wait(timeout=1)
        time.sleep(1.15)

        assert adapter.tasks.fail_orphans(timeout_seconds=300) == []
        assert adapter.tasks.get(task_id, *scope, peer="peer")["state"] == protocol.STATE_WORKING

        lock.release()
        thread.join(timeout=3)
        assert result["value"] == ("profile reply", protocol.STATE_COMPLETED)

    def test_expired_profile_waiter_does_not_launch_after_lock_release(self, monkeypatch, tmp_path):
        from gateway.config import PlatformConfig
        from plugins.platforms.a2a.adapter import A2AAdapter

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        adapter = A2AAdapter(PlatformConfig(enabled=True, extra={
            "agents": {"work": {"profile": "work", "tenant": "work", "timeout": 5}}
        }))
        agent = adapter._agents["work"]
        scope = adapter._scope_for_agent(agent)
        task_id = "superseded-lock-task"
        adapter.tasks.create(task_id, "ctx-superseded", "peer", *scope)
        adapter.tasks.set_state(task_id, protocol.STATE_WORKING)
        old_lease = adapter.tasks.acquire_lease(task_id, "owner-old", 30, *scope, peer="peer")
        assert old_lease is not None

        launched = threading.Event()

        def unexpected_popen(*args, **kwargs):
            launched.set()
            raise AssertionError("a superseded lease must not launch profile work")

        monkeypatch.setattr("plugins.platforms.a2a.adapter.subprocess.Popen", unexpected_popen)
        lock = adapter._forward_lock(("work", "work", "ctx-superseded"))
        assert lock.acquire(timeout=0)
        result = {}
        entered = threading.Event()

        def run_forward():
            entered.set()
            result["value"] = adapter._forward_to_profile(
                agent,
                "peer",
                "ctx-superseded",
                "queued work",
                task_id=task_id,
                lease=old_lease,
            )

        thread = threading.Thread(target=run_forward, daemon=True)
        thread.start()
        assert entered.wait(timeout=1)
        time.sleep(0.15)
        with adapter.tasks._lock:
            rec = adapter.tasks._get_scoped(task_id, *scope, peer="peer")
            assert rec is not None
            rec["lease_deadline"] = time.time() - 1
            adapter.tasks._persist_task_locked(rec)
        replacement = adapter.tasks.acquire_lease(
            task_id,
            "owner-new",
            30,
            *scope,
            peer="peer",
        )
        assert replacement is not None
        assert replacement["generation"] > old_lease["generation"]

        lock.release()
        thread.join(timeout=3)

        assert not thread.is_alive()
        assert not launched.is_set()
        assert result["value"] == (
            "[task lease expired before profile dispatch]",
            protocol.STATE_FAILED,
        )
        rec = adapter.tasks.get(task_id, *scope, peer="peer")
        assert rec["state"] == protocol.STATE_WORKING
        assert rec["lease_owner"] == "owner-new"
        assert rec["lease_generation"] == replacement["generation"]

    def test_post_heartbeat_profile_dispatch_is_fenced_from_replacement(self, monkeypatch, tmp_path):
        from gateway.config import PlatformConfig
        from plugins.platforms.a2a.adapter import A2AAdapter

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        adapter = A2AAdapter(PlatformConfig(enabled=True, extra={
            "agents": {"work": {"profile": "work", "tenant": "work", "timeout": 5}}
        }))
        agent = adapter._agents["work"]
        scope = adapter._scope_for_agent(agent)
        task_id = "post-heartbeat-fence-task"
        adapter.tasks.create(task_id, "ctx-post-heartbeat", "peer", *scope)
        adapter.tasks.set_state(task_id, protocol.STATE_WORKING)
        old_lease = adapter.tasks.acquire_lease(task_id, "owner-old", 30, *scope, peer="peer")
        assert old_lease is not None

        launched = threading.Event()

        def unexpected_popen(*args, **kwargs):
            launched.set()
            raise AssertionError("a superseded lease must not launch profile work")

        monkeypatch.setattr("plugins.platforms.a2a.adapter.subprocess.Popen", unexpected_popen)
        post_heartbeat = threading.Event()
        resume = threading.Event()
        original_heartbeat = adapter.tasks.heartbeat_lease

        def paused_heartbeat(*args, **kwargs):
            ok = original_heartbeat(*args, **kwargs)
            if threading.current_thread().name == "post-heartbeat-forward":
                post_heartbeat.set()
                assert resume.wait(timeout=3)
            return ok

        monkeypatch.setattr(adapter.tasks, "heartbeat_lease", paused_heartbeat)
        result = {}

        def run_forward():
            result["value"] = adapter._forward_to_profile(
                agent,
                "peer",
                "ctx-post-heartbeat",
                "queued work",
                task_id=task_id,
                lease=old_lease,
            )

        thread = threading.Thread(target=run_forward, name="post-heartbeat-forward", daemon=True)
        thread.start()
        assert post_heartbeat.wait(timeout=2)

        # A concurrent generation cannot replace a still-live worker.
        assert adapter.tasks.acquire_lease(
            task_id,
            "owner-new",
            30,
            *scope,
            peer="peer",
        ) is None

        # Compress a genuine expiry while generation one is paused after its
        # successful heartbeat. Generation two may then acquire, but the
        # atomic admission check must fence generation one before Popen.
        with adapter.tasks._lock:
            rec = adapter.tasks._get_scoped(task_id, *scope, peer="peer")
            assert rec is not None
            rec["lease_deadline"] = time.time() - 1
            adapter.tasks._persist_task_locked(rec)
        replacement = adapter.tasks.acquire_lease(
            task_id,
            "owner-new",
            30,
            *scope,
            peer="peer",
        )
        assert replacement is not None

        resume.set()
        thread.join(timeout=3)

        assert not thread.is_alive()
        assert not launched.is_set()
        assert result["value"] == (
            "[task lease expired before profile dispatch]",
            protocol.STATE_FAILED,
        )
        rec = adapter.tasks.get(task_id, *scope, peer="peer")
        assert rec["state"] == protocol.STATE_WORKING
        assert rec["lease_owner"] == "owner-new"
        assert rec["lease_generation"] == replacement["generation"]

    def test_fail_orphans_uses_lease_compare_and_swap(self):
        store = protocol.TaskStore()
        store.create("race", "ctx-race", "peer")
        store.set_state("race", protocol.STATE_WORKING)
        lease = store.acquire_lease("race", "owner-a", ttl_seconds=1)
        assert lease is not None
        snap = dict(store._get_scoped("race"))
        assert store.heartbeat_lease("race", "owner-a", lease["generation"], ttl_seconds=3600)

        assert store._fail_orphan_snapshot(snap, timeout_seconds=300) is None
        assert store.get("race")["state"] == protocol.STATE_WORKING

    def test_fail_orphans_never_expires_attention_states(self):
        store = protocol.TaskStore()
        store.create("t-submitted", "c1", "p")
        store.create("t-working", "c1", "p")
        store.create("t-input", "c1", "p")
        store.create("t-auth", "c1", "p")
        store.set_state("t-working", protocol.STATE_WORKING)
        store.complete("t-input", protocol.STATE_INPUT_REQUIRED, "Which repo?")
        store.complete("t-auth", protocol.STATE_AUTH_REQUIRED, "Please authenticate")
        for rec in store._tasks.values():
            rec["created_at"] = time.time() - 600

        failed = store.fail_orphans(timeout_seconds=300)

        assert set(failed) == {"t-submitted", "t-working"}
        input_rec = store.get("t-input")
        auth_rec = store.get("t-auth")
        assert input_rec is not None
        assert auth_rec is not None
        assert input_rec["state"] == protocol.STATE_INPUT_REQUIRED
        assert auth_rec["state"] == protocol.STATE_AUTH_REQUIRED

    def test_list_newest_first_with_filters(self):
        store = protocol.TaskStore()
        store.create("t1", "c1", "p")
        store.create("t2", "c2", "p")
        store.create("t3", "c1", "p")
        store.complete("t1", protocol.STATE_COMPLETED)
        recs, _ = store.list(context_id="c1")
        assert [r["task_id"] for r in recs] == ["t3", "t1"]
        recs, _ = store.list(state=protocol.STATE_SUBMITTED)
        assert {r["task_id"] for r in recs} == {"t2", "t3"}

    def test_push_config_lifecycle(self):
        store = protocol.TaskStore()
        store.create("t1", "c1", "p")
        cfg = store.set_push_config("t1", "https://example.com/hook")
        assert cfg["configId"].startswith("cfg-")
        assert cfg["createdAt"]
        assert store.pop_push_url("t1") == "https://example.com/hook"
        assert store.pop_push_url("t1") == ""  # consumed
        assert store.set_push_config("ghost", "https://x/") is None

    def test_sqlite_schema_created_at_configured_path(self, monkeypatch, tmp_path):
        db_path = tmp_path / "nested" / "a2a-tasks.sqlite3"
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(db_path))

        store = protocol.TaskStore()
        store.create("t1", "c1", "p")

        assert db_path.exists()
        con = sqlite3.connect(db_path)
        try:
            assert con.execute("PRAGMA user_version").fetchone()[0] >= 1
            cols = {row[1] for row in con.execute("PRAGMA table_info(a2a_tasks)")}
            assert {"task_id", "context_id", "peer", "agent_slug", "tenant", "state", "reply"} <= cols
        finally:
            con.close()

    def test_sqlite_migrates_existing_minimal_schema(self, monkeypatch, tmp_path):
        db_path = tmp_path / "legacy.sqlite3"
        con = sqlite3.connect(db_path)
        try:
            con.execute(
                "CREATE TABLE a2a_tasks ("
                "task_id TEXT PRIMARY KEY, context_id TEXT NOT NULL, "
                "state TEXT NOT NULL, created_at REAL NOT NULL)"
            )
            con.execute(
                "INSERT INTO a2a_tasks (task_id, context_id, state, created_at) VALUES (?, ?, ?, ?)",
                ("legacy", "ctx-old", protocol.STATE_SUBMITTED, time.time()),
            )
            con.commit()
        finally:
            con.close()
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(db_path))

        store = protocol.TaskStore()

        rec = store.get("legacy")
        assert rec is not None
        assert rec["context_id"] == "ctx-old"
        cfg = store.set_push_config("legacy", "https://example.com/hook")
        assert cfg["configId"].startswith("cfg-")

    def test_default_sqlite_path_uses_hermes_home_not_cwd(self, monkeypatch, tmp_path):
        hermes_home = tmp_path / "hermes-home"
        cwd = tmp_path / "cwd"
        hermes_home.mkdir()
        cwd.mkdir()
        monkeypatch.setenv("HERMES_HOME", str(hermes_home))
        monkeypatch.delenv("A2A_TASK_STORE_PATH", raising=False)
        monkeypatch.chdir(cwd)

        store = protocol.TaskStore()
        store.create("t1", "c1", "p")

        assert (hermes_home / "a2a_tasks.sqlite3").exists()
        assert not (cwd / "a2a_tasks.sqlite3").exists()

    def test_restart_recovers_task_states_scopes_and_push_configs(self, monkeypatch, tmp_path):
        db_path = tmp_path / "tasks.sqlite3"
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(db_path))
        store = protocol.TaskStore()
        store.create("submitted", "ctx-s", "peer-a", "work", "tenant-a")
        store.create("working", "ctx-w", "peer-a", "work", "tenant-a")
        store.set_state("working", protocol.STATE_WORKING)
        store.create("input", "ctx-i", "peer-a", "work", "tenant-a")
        store.complete("input", protocol.STATE_INPUT_REQUIRED, "Need more")
        store.create("auth", "ctx-a", "peer-a", "work", "tenant-a")
        store.complete("auth", protocol.STATE_AUTH_REQUIRED, "Authenticate")
        store.create("done", "ctx-d", "peer-a", "work", "tenant-a")
        cfg = store.set_push_config("done", "https://example.com/hook", "work", "tenant-a", "peer-a")
        store.complete("done", protocol.STATE_COMPLETED, "Finished")

        restarted = protocol.TaskStore()

        assert restarted.get("submitted", "work", "tenant-a", "peer-a")["state"] == protocol.STATE_SUBMITTED
        assert restarted.get("working", "work", "tenant-a", "peer-a")["state"] == protocol.STATE_WORKING
        assert restarted.get("input", "work", "tenant-a", "peer-a")["reply"] == "Need more"
        assert restarted.get("auth", "work", "tenant-a", "peer-a")["state"] == protocol.STATE_AUTH_REQUIRED
        done = restarted.get("done", "work", "tenant-a", "peer-a")
        assert done["state"] == protocol.STATE_COMPLETED
        assert done["context_id"] == "ctx-d"
        assert done["agent_slug"] == "work"
        assert done["tenant"] == "tenant-a"
        restored_cfg = restarted.get_push_config("done", cfg["configId"], "work", "tenant-a", "peer-a")
        assert restored_cfg == cfg

    def test_exact_scope_isolation_survives_restart(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore()
        store.create("same-id-a", "ctx-a", "peer-a", "work", "tenant-a")
        store.complete("same-id-a", protocol.STATE_COMPLETED, "tenant-a reply")

        restarted = protocol.TaskStore()

        assert restarted.get("same-id-a", "work", "tenant-a", "peer-a") is not None
        assert restarted.get("same-id-a", "work", "tenant-b", "peer-a") is None
        assert restarted.get("same-id-a", "research", "tenant-a", "peer-a") is None
        assert restarted.get("same-id-a", "work", "tenant-a", "peer-b") is None

    def test_attention_continuation_after_restart(self, monkeypatch, tmp_path):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        adapter1 = A2AAdapter(PlatformConfig(enabled=True))
        adapter1.tasks.create("task-attn", "ctx-attn", "ip:127.0.0.1", *adapter1._scope_for_agent(adapter1._agents[""]))
        adapter1.tasks.complete("task-attn", protocol.STATE_INPUT_REQUIRED, "Need input")

        adapter2, base = _make_live_adapter(monkeypatch, reply_fn=lambda event: "continued reply")

        async def run():
            assert await adapter2.connect() is True
            msg = protocol.text_message(protocol.ROLE_USER, "here is input", context_id="ctx-attn")
            msg["taskId"] = "task-attn"
            resp = await asyncio.to_thread(_post_json, base + "/", {
                "jsonrpc": "2.0", "id": "continue", "method": "message/send",
                "params": {"message": msg},
            })
            assert resp["result"]["id"] == "task-attn"
            assert resp["result"]["contextId"] == "ctx-attn"
            assert resp["result"]["status"]["state"] == protocol.STATE_COMPLETED
            assert adapter2.tasks.get("task-attn")["reply"] == "continued reply"
            await adapter2.disconnect()

        asyncio.run(run())

    def test_terminal_retention_bound_applies_across_restart(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore()
        for i in range(protocol.TaskStore._MAX_TERMINAL + 5):
            task_id = f"done-{i:03d}"
            store.create(task_id, f"ctx-{i}", "peer")
            store.complete(task_id, protocol.STATE_COMPLETED, f"reply {i}")

        restarted = protocol.TaskStore()
        recs, _, total = restarted.list(state=protocol.STATE_COMPLETED, page_size=100, with_total=True)

        assert total == protocol.TaskStore._MAX_TERMINAL
        assert restarted.get("done-000") is None
        assert restarted.get("done-004") is None
        assert restarted.get("done-005") is not None
        assert recs[0]["task_id"] == "done-504"

    def test_orphan_recovery_after_restart_skips_attention_states(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore()
        for task_id, state in (
            ("submitted", protocol.STATE_SUBMITTED),
            ("working", protocol.STATE_WORKING),
            ("input", protocol.STATE_INPUT_REQUIRED),
            ("auth", protocol.STATE_AUTH_REQUIRED),
        ):
            store.create(task_id, f"ctx-{task_id}", "peer")
            if state == protocol.STATE_WORKING:
                store.set_state(task_id, state)
            elif state in protocol.ATTENTION_STATES:
                store.complete(task_id, state, f"{task_id} needed")
        con = sqlite3.connect(tmp_path / "tasks.sqlite3")
        try:
            con.execute("UPDATE a2a_tasks SET created_at = ?", (time.time() - 600,))
            con.commit()
        finally:
            con.close()

        restarted = protocol.TaskStore()
        failed = restarted.fail_orphans(timeout_seconds=300)

        assert set(failed) == {"submitted", "working"}
        assert restarted.get("input")["state"] == protocol.STATE_INPUT_REQUIRED
        assert restarted.get("auth")["state"] == protocol.STATE_AUTH_REQUIRED

    def test_push_config_survives_failed_delivery_and_success_consumes(self, monkeypatch, tmp_path):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        statuses = []
        received = []

        class PushHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()))
                self.send_response(statuses.pop(0))
                self.end_headers()

            def log_message(self, format, *args):
                return

        httpd = HTTPServer(("127.0.0.1", 0), PushHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        callback = f"http://127.0.0.1:{httpd.server_port}/a2a/callback"
        adapter = A2AAdapter(PlatformConfig(enabled=True))
        adapter.tasks.create("task-push", "ctx-push", "peer")
        adapter.tasks.set_push_config("task-push", callback)

        try:
            statuses.append(500)
            adapter._send_push_notification("task-push", "ctx-push", "failed once", protocol.STATE_COMPLETED)
            assert adapter.tasks.get_push_config("task-push") is not None

            statuses.append(204)
            adapter._send_push_notification("task-push", "ctx-push", "ok now", protocol.STATE_COMPLETED)
            assert adapter.tasks.get_push_config("task-push") is None
            assert len(received) == 2
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_push_outbox_retries_after_restart_and_consumes_exact_config_version(self, monkeypatch, tmp_path):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        statuses = []
        received = []

        class PushHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()))
                self.send_response(statuses.pop(0))
                self.end_headers()

            def log_message(self, format, *args):
                return

        httpd = HTTPServer(("127.0.0.1", 0), PushHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        callback = f"http://127.0.0.1:{httpd.server_port}/a2a/callback"

        try:
            adapter = A2AAdapter(PlatformConfig(enabled=True))
            adapter.tasks.create("task-push-retry", "ctx-push", "peer")
            adapter.tasks.set_push_config("task-push-retry", callback)
            statuses.append(500)
            adapter._send_push_notification("task-push-retry", "ctx-push", "first", protocol.STATE_COMPLETED)
            assert adapter.tasks.get_push_config("task-push-retry") is not None

            # Force the persisted outbox due immediately after a simulated restart.
            con = sqlite3.connect(tmp_path / "tasks.sqlite3")
            try:
                con.execute("UPDATE a2a_push_outbox SET next_attempt_at = 0")
                con.commit()
            finally:
                con.close()
            restarted = A2AAdapter(PlatformConfig(enabled=True))
            statuses.append(204)
            assert restarted.drain_push_outbox() == 1
            assert restarted.tasks.get_push_config("task-push-retry") is None
            assert len(received) == 2

            restarted.tasks.set_push_config("task-push-retry", callback)
            new_cfg = restarted.tasks.peek_push_config("task-push-retry")
            assert new_cfg is not None
            assert restarted.tasks.consume_push_config(
                "task-push-retry",
                config_id="old-cfg",
                config_url=callback,
                config_version=new_cfg["config_version"] - 1,
            ) is False
            assert restarted.tasks.get_push_config("task-push-retry") is not None
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_terminal_completion_and_outbox_enqueue_are_transactional(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore()
        store.create("task-atomic", "ctx-atomic", "peer")
        store.set_push_config("task-atomic", "https://example.com/callback")
        payload = protocol.status_update(
            "task-atomic", "ctx-atomic", protocol.STATE_COMPLETED, "done"
        )

        completed, outbox = store.complete_with_push_outbox(
            "task-atomic", protocol.STATE_COMPLETED, "done", payload
        )

        assert completed is not None
        assert outbox is not None
        restarted = protocol.TaskStore()
        assert restarted.get("task-atomic")["state"] == protocol.STATE_COMPLETED
        due = restarted.due_push_outbox(limit=10)
        assert [row["id"] for row in due] == [outbox["id"]]

    def test_outbox_claim_is_atomic_across_connections(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store1 = protocol.TaskStore()
        store1.create("task-claim", "ctx-claim", "peer")
        store1.set_push_config("task-claim", "https://example.com/callback")
        store1.create_push_outbox(
            "task-claim",
            protocol.status_update("task-claim", "ctx-claim", protocol.STATE_COMPLETED),
        )
        store2 = protocol.TaskStore()

        first = store1.due_push_outbox(limit=10)
        second = store2.due_push_outbox(limit=10)

        assert len(first) == 1
        assert second == []
        assert first[0]["claim_owner"]

    def test_only_claim_owner_can_finalize_and_late_failure_cannot_revert_delivered(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore()
        store.create("task-owner", "ctx-owner", "peer")
        store.set_push_config("task-owner", "https://example.com/callback")
        store.create_push_outbox(
            "task-owner",
            protocol.status_update("task-owner", "ctx-owner", protocol.STATE_COMPLETED),
        )
        claimed = store.due_push_outbox(limit=1)[0]

        assert store.record_push_attempt(
            claimed["id"], success=True, claim_owner="wrong-owner"
        ) is False
        assert store.record_push_attempt(
            claimed["id"], success=True, claim_owner=claimed["claim_owner"]
        ) is True
        assert store.record_push_attempt(
            claimed["id"], success=False, error="late", claim_owner=claimed["claim_owner"]
        ) is False

        con = sqlite3.connect(tmp_path / "tasks.sqlite3")
        try:
            row = con.execute(
                "SELECT delivery_state FROM a2a_push_outbox WHERE id = ?",
                (claimed["id"],),
            ).fetchone()
        finally:
            con.close()
        assert row[0] == "delivered"

    def test_successful_delivery_and_config_consumption_are_atomic(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore()
        store.create("task-consume", "ctx-consume", "peer")
        cfg = store.set_push_config("task-consume", "https://example.com/callback")
        store.create_push_outbox(
            "task-consume",
            protocol.status_update("task-consume", "ctx-consume", protocol.STATE_COMPLETED),
        )
        claimed = store.due_push_outbox(limit=1)[0]

        assert store.record_push_attempt(
            claimed["id"], success=True, claim_owner=claimed["claim_owner"]
        ) is True

        restarted = protocol.TaskStore()
        assert restarted.get_push_config("task-consume", cfg["configId"]) is None
        assert restarted.due_push_outbox(limit=10) == []

    def test_push_retry_horizon_exceeds_old_one_minute_window(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore(push_retry_min_horizon_seconds=15 * 60)
        store.create("task-slow", "ctx-slow", "peer")
        store.set_push_config("task-slow", "https://example.com/callback")
        store.create_push_outbox(
            "task-slow",
            protocol.status_update("task-slow", "ctx-slow", protocol.STATE_COMPLETED),
        )

        retry_at = time.time()
        for attempt in range(5):
            claimed = store.due_push_outbox(now=retry_at, limit=1)[0]
            assert store.record_push_attempt(
                claimed["id"], success=False, error=f"offline {attempt}", claim_owner=claimed["claim_owner"]
            ) is True
            retry_at = claimed["next_attempt_at"] + protocol.TaskStore._push_retry_delay(attempt + 1) + 0.01

        con = sqlite3.connect(tmp_path / "tasks.sqlite3")
        try:
            row = con.execute(
                "SELECT delivery_state, attempts, config_url FROM a2a_push_outbox"
            ).fetchone()
        finally:
            con.close()
        assert row[0] == "pending"
        assert row[1] == 5
        assert row[2] == "https://example.com/callback"
        assert store.get_push_config("task-slow") is not None

    def test_push_retry_survives_restart_and_delivers_exact_persisted_config_once(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore(push_retry_min_horizon_seconds=15 * 60)
        store.create("task-restart", "ctx-restart", "peer")
        cfg = store.set_push_config("task-restart", "https://example.com/callback")
        store.create_push_outbox(
            "task-restart",
            protocol.status_update("task-restart", "ctx-restart", protocol.STATE_COMPLETED),
        )
        first = store.due_push_outbox(limit=1)[0]
        assert store.record_push_attempt(
            first["id"], success=False, error="receiver down", claim_owner=first["claim_owner"]
        ) is True

        restarted = protocol.TaskStore(push_retry_min_horizon_seconds=15 * 60)
        due_after_restart = restarted.due_push_outbox(now=first["next_attempt_at"] + 3, limit=1)
        assert len(due_after_restart) == 1
        claimed = due_after_restart[0]
        assert claimed["config_id"] == cfg["configId"]
        assert claimed["config_version"] == cfg["version"]
        assert claimed["config_url"] == "https://example.com/callback"

        assert restarted.record_push_attempt(
            claimed["id"], success=True, claim_owner=claimed["claim_owner"]
        ) is True
        assert restarted.get_push_config("task-restart", cfg["configId"]) is None
        assert restarted.due_push_outbox(now=first["next_attempt_at"] + 1000, limit=10) == []

        con = sqlite3.connect(tmp_path / "tasks.sqlite3")
        try:
            row = con.execute(
                "SELECT delivery_state, attempts, config_id, config_version FROM a2a_push_outbox"
            ).fetchone()
        finally:
            con.close()
        assert row == ("delivered", 2, cfg["configId"], cfg["version"])

    def test_adapter_validates_source_owned_push_retry_horizon_setting(self, tmp_path):
        from gateway.config import PlatformConfig
        from plugins.platforms.a2a.adapter import A2AAdapter

        low = A2AAdapter(PlatformConfig(enabled=True, extra={"push_retry_min_horizon_seconds": 60}))
        assert low.push_retry_min_horizon_seconds == 15 * 60
        assert low.tasks._push_max_attempts == protocol.TaskStore._push_attempts_for_horizon(15 * 60)
        assert low.tasks.push_retry_horizon_seconds(low.tasks._push_max_attempts) >= 15 * 60

        high = A2AAdapter(PlatformConfig(enabled=True, extra={"push_retry_min_horizon_seconds": 99_999_999}))
        assert high.push_retry_min_horizon_seconds == 24 * 60 * 60
        assert high.tasks.push_retry_horizon_seconds(high.tasks._push_max_attempts) >= 24 * 60 * 60

    def test_replacing_or_deleting_push_config_supersedes_queued_rows(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore()
        store.create("task-replace", "ctx-replace", "peer")
        old_cfg = store.set_push_config("task-replace", "https://example.com/old")
        store.create_push_outbox(
            "task-replace",
            protocol.status_update("task-replace", "ctx-replace", protocol.STATE_COMPLETED),
        )

        store.set_push_config("task-replace", "https://example.com/new")
        due_after_replace = store.due_push_outbox(limit=10)
        assert all(row["config_id"] != old_cfg["configId"] for row in due_after_replace)

        store.create_push_outbox(
            "task-replace",
            protocol.status_update("task-replace", "ctx-replace", protocol.STATE_COMPLETED),
        )
        current = store.get_push_config("task-replace")
        assert current is not None
        assert store.delete_push_config("task-replace", current["configId"])
        assert store.due_push_outbox(limit=10) == []

    def test_max_attempt_dead_letter_redacts_callback_and_releases_terminal_cap(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore()
        store.create("task-dead", "ctx-dead", "peer")
        store.set_push_config("task-dead", "https://example.com/secret-callback")
        store.create_push_outbox(
            "task-dead",
            protocol.status_update("task-dead", "ctx-dead", protocol.STATE_FAILED),
        )

        for attempt in range(store._push_max_attempts):
            claimed = store.due_push_outbox(now=time.time() + 1000, limit=1)[0]
            assert store.record_push_attempt(
                claimed["id"], success=False, error=f"fail {attempt}", claim_owner=claimed["claim_owner"]
            ) is True

        con = sqlite3.connect(tmp_path / "tasks.sqlite3")
        try:
            row = con.execute(
                "SELECT delivery_state, config_url FROM a2a_push_outbox"
            ).fetchone()
        finally:
            con.close()
        assert row == ("failed", "")
        assert store.get_push_config("task-dead") is None
        assert store.due_push_outbox(now=time.time() + 1000, limit=10) == []
        assert store._push_max_attempts < 500

    def test_cancel_terminal_transition_delivers_one_signed_callback(self, monkeypatch, tmp_path):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        monkeypatch.setenv("A2A_PUSH_SECRET", "cancel-secret")
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        hook = _PushHook("cancel-secret")
        try:
            adapter = A2AAdapter(PlatformConfig(enabled=True))
            scope = adapter._scope_for_agent(adapter._agents[""])
            adapter.tasks.create("task-cancel", "ctx-cancel", "peer-cancel", *scope)
            adapter.tasks.set_push_config("task-cancel", hook.url, *scope, peer="peer-cancel")

            resp = adapter._rpc_tasks_cancel("1", {"taskId": "task-cancel"}, peer="peer-cancel")

            assert resp["result"]["status"]["state"] == protocol.STATE_CANCELED
            hook.assert_one_signed_state(protocol.STATE_CANCELED, task_id="task-cancel")
            assert adapter.drain_push_outbox(limit=10) == 0
        finally:
            hook.close()

    def test_empty_rejected_dispatch_delivers_one_signed_callback(self, monkeypatch, tmp_path):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        monkeypatch.setenv("A2A_PUSH_SECRET", "reject-secret")
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        hook = _PushHook("reject-secret")
        try:
            adapter = A2AAdapter(PlatformConfig(enabled=True))

            terminal, pending = adapter._prepare_task(
                _inline_push_body("", hook.url)["params"],
                peer="peer-reject",
            )

            assert pending is None
            assert terminal is not None
            assert terminal["status"]["state"] == protocol.STATE_REJECTED
            hook.assert_one_signed_state(protocol.STATE_REJECTED, task_id=terminal["id"])
            assert adapter.drain_push_outbox(limit=10) == 0
        finally:
            hook.close()

    def test_gateway_not_ready_terminal_transition_delivers_one_signed_callback(self, monkeypatch, tmp_path):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        monkeypatch.setenv("A2A_PUSH_SECRET", "not-ready-secret")
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        hook = _PushHook("not-ready-secret")
        try:
            adapter = A2AAdapter(PlatformConfig(enabled=True))

            terminal, pending = adapter._prepare_task(
                _inline_push_body("work while gateway is not ready", hook.url)["params"],
                peer="peer-not-ready",
            )

            assert pending is None
            assert terminal is not None
            assert terminal["status"]["state"] == protocol.STATE_FAILED
            hook.assert_one_signed_state(protocol.STATE_FAILED, task_id=terminal["id"])
            assert adapter.drain_push_outbox(limit=10) == 0
        finally:
            hook.close()

    def test_dispatch_error_terminal_transition_delivers_one_signed_callback(self, monkeypatch, tmp_path):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig
        import plugins.platforms.a2a.adapter as adapter_mod

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        monkeypatch.setenv("A2A_PUSH_SECRET", "dispatch-secret")
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        hook = _PushHook("dispatch-secret")

        def fail_dispatch(coro, loop):
            coro.close()
            raise RuntimeError("dispatch boom")

        monkeypatch.setattr(adapter_mod.asyncio, "run_coroutine_threadsafe", fail_dispatch)
        loop = None
        try:
            adapter = A2AAdapter(PlatformConfig(enabled=True))
            loop = asyncio.new_event_loop()
            adapter._loop = loop
            adapter._message_handler = adapter.handle_message

            terminal, pending = adapter._prepare_task(
                _inline_push_body("dispatch should fail", hook.url)["params"],
                peer="peer-dispatch",
            )

            assert pending is None
            assert terminal is not None
            assert terminal["status"]["state"] == protocol.STATE_FAILED
            hook.assert_one_signed_state(protocol.STATE_FAILED, task_id=terminal["id"])
            assert adapter.drain_push_outbox(limit=10) == 0
        finally:
            if loop is not None:
                loop.close()
            hook.close()

    def test_local_cancel_before_dispatch_admission_submits_no_work(self, monkeypatch, tmp_path):
        from contextlib import contextmanager
        from gateway.config import PlatformConfig
        from plugins.platforms.a2a.adapter import A2AAdapter
        import plugins.platforms.a2a.adapter as adapter_mod

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        task_id = "local-cancel-before-admission"
        monkeypatch.setattr(protocol, "new_task_id", lambda: task_id)
        adapter = A2AAdapter(PlatformConfig(enabled=True))
        loop = asyncio.new_event_loop()
        adapter._loop = loop
        adapter._message_handler = object()
        at_admission = threading.Event()
        resume = threading.Event()
        submitted = []
        original_admission = adapter.tasks.lease_admission

        @contextmanager
        def paused_admission(*args, **kwargs):
            at_admission.set()
            assert resume.wait(timeout=3)
            with original_admission(*args, **kwargs) as admitted:
                yield admitted

        def unexpected_submit(coro, target_loop):
            submitted.append((coro, target_loop))
            coro.close()
            raise AssertionError("canceled local work must not be submitted")

        monkeypatch.setattr(adapter.tasks, "lease_admission", paused_admission)
        monkeypatch.setattr(adapter_mod.asyncio, "run_coroutine_threadsafe", unexpected_submit)
        result = {}

        def prepare():
            result["value"] = adapter._prepare_task(
                {
                    "message": protocol.text_message(
                        protocol.ROLE_USER,
                        "do not launch after cancellation",
                        context_id="ctx-local-cancel",
                    )
                },
                peer="peer-local-cancel",
            )

        thread = threading.Thread(target=prepare, daemon=True)
        thread.start()
        assert at_admission.wait(timeout=2)
        rec = adapter.tasks.get(
            task_id,
            *adapter._scope_for_agent(adapter._agents[""]),
            peer="peer-local-cancel",
        )
        assert rec is not None
        assert rec["state"] == protocol.STATE_WORKING
        assert task_id in adapter._pending

        canceled = adapter._rpc_tasks_cancel(
            "cancel-local",
            {"taskId": task_id},
            peer="peer-local-cancel",
        )
        assert canceled["result"]["status"]["state"] == protocol.STATE_CANCELED

        resume.set()
        thread.join(timeout=3)
        loop.close()

        assert not thread.is_alive()
        assert submitted == []
        terminal, pending = result["value"]
        assert pending is None
        assert terminal["status"]["state"] == protocol.STATE_CANCELED
        assert task_id not in adapter._pending
        assert all(task_id not in order for order in adapter._pending_order.values())

    def test_orphan_after_process_restart_enqueues_and_delivers_one_signed_callback(self, monkeypatch, tmp_path):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        monkeypatch.setenv("A2A_PUSH_SECRET", "orphan-secret")
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        hook = _PushHook("orphan-secret")
        try:
            adapter = A2AAdapter(PlatformConfig(enabled=True))
            adapter.tasks.create("task-orphan", "ctx-orphan", "peer-orphan")
            adapter.tasks.set_push_config("task-orphan", hook.url)
            adapter.tasks.set_state("task-orphan", protocol.STATE_WORKING)
            con = sqlite3.connect(tmp_path / "tasks.sqlite3")
            try:
                con.execute(
                    "UPDATE a2a_tasks SET created_at = ?, lease_deadline = NULL WHERE task_id = ?",
                    (time.time() - 600, "task-orphan"),
                )
                con.commit()
            finally:
                con.close()

            restarted = A2AAdapter(PlatformConfig(enabled=True))

            assert restarted.tasks.fail_orphans(timeout_seconds=300) == ["task-orphan"]
            assert restarted.drain_push_outbox(limit=10) == 1
            hook.assert_one_signed_state(protocol.STATE_FAILED, task_id="task-orphan")
            assert restarted.drain_push_outbox(limit=10) == 0
        finally:
            hook.close()

    def test_background_profile_lease_is_90_seconds_not_task_timeout(self, monkeypatch, tmp_path):
        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        store = protocol.TaskStore()
        store.create("task-lease", "ctx-lease", "peer")
        store.set_state("task-lease", protocol.STATE_WORKING)

        lease = store.acquire_lease("task-lease", "worker-1")

        assert lease is not None
        assert 80 <= lease["deadline"] - lease["heartbeat_at"] <= 100
        assert store.fail_orphans(timeout_seconds=3600) == []

        con = sqlite3.connect(tmp_path / "tasks.sqlite3")
        try:
            con.execute(
                "UPDATE a2a_tasks SET lease_deadline = ?, lease_heartbeat_at = ? WHERE task_id = ?",
                (time.time() - 1, time.time() - 91, "task-lease"),
            )
            con.commit()
        finally:
            con.close()
        recovered = protocol.TaskStore()
        assert recovered.fail_orphans(timeout_seconds=3600) == ["task-lease"]
        failed = recovered.get("task-lease")
        assert failed is not None
        assert failed["state"] == protocol.STATE_FAILED

    def test_sync_local_wait_renews_lease_until_legitimate_completion(self, monkeypatch, tmp_path):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        monkeypatch.setenv("A2A_REPLY_TIMEOUT", "5")
        adapter = A2AAdapter(PlatformConfig(enabled=True))
        adapter.tasks.create("task-sync-lease", "ctx-sync-lease", "peer")
        adapter.tasks.set_state("task-sync-lease", protocol.STATE_WORKING)
        lease = adapter.tasks.acquire_lease("task-sync-lease", "worker-sync", ttl_seconds=1)
        assert lease is not None
        initial_deadline = lease["deadline"]
        fut: Future = Future()

        def complete_later():
            time.sleep(1.25)
            fut.set_result((protocol.STATE_COMPLETED, "slow but valid"))

        thread = threading.Thread(target=complete_later, daemon=True)
        thread.start()

        state, reply = adapter._await_reply({
            "future": fut,
            "started": time.time(),
            "task_id": "task-sync-lease",
            "agent": adapter._agents[""],
            "peer": "peer",
            "lease": lease,
        })

        assert (state, reply) == (protocol.STATE_COMPLETED, "slow but valid")
        rec = adapter.tasks.get("task-sync-lease")
        assert rec is not None
        assert rec["lease_deadline"] > initial_deadline
        assert adapter.tasks.fail_orphans(timeout_seconds=90) == []

    def test_drainer_claims_only_the_row_being_delivered(self, monkeypatch, tmp_path):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig

        monkeypatch.setenv("A2A_TASK_STORE_PATH", str(tmp_path / "tasks.sqlite3"))
        adapter = A2AAdapter(PlatformConfig(enabled=True))
        for task_id in ("task-drain-a", "task-drain-b"):
            adapter.tasks.create(task_id, f"ctx-{task_id}", "peer")
            adapter.tasks.set_push_config(task_id, f"https://example.com/{task_id}")
            adapter.tasks.create_push_outbox(
                task_id,
                protocol.status_update(task_id, f"ctx-{task_id}", protocol.STATE_COMPLETED),
            )
        active_claim_counts = []

        def fake_deliver(outbox):
            con = sqlite3.connect(tmp_path / "tasks.sqlite3")
            try:
                active_claim_counts.append(con.execute(
                    "SELECT COUNT(*) FROM a2a_push_outbox "
                    "WHERE delivery_state = 'pending' AND claim_owner != ''"
                ).fetchone()[0])
            finally:
                con.close()
            assert adapter.tasks.record_push_attempt(
                outbox["id"], success=True, claim_owner=outbox["claim_owner"]
            )
            return True

        monkeypatch.setattr(adapter, "_deliver_push_outbox", fake_deliver)

        assert adapter.drain_push_outbox(limit=2) == 2
        assert active_claim_counts == [1, 1]

    def test_reconnect_does_not_leave_prior_drainer_generation_running(self, monkeypatch):
        from plugins.platforms.a2a.adapter import A2AAdapter
        from gateway.config import PlatformConfig

        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        monkeypatch.setenv("A2A_PORT", str(_free_port()))
        adapter = A2AAdapter(PlatformConfig(enabled=True))
        entered_first = threading.Event()
        release_first = threading.Event()
        calls: list[str] = []

        def fake_drain(limit=20):
            name = threading.current_thread().name
            calls.append(name)
            if name.endswith("gen1"):
                entered_first.set()
                release_first.wait(timeout=5)
            return 0

        monkeypatch.setattr(adapter, "drain_push_outbox", fake_drain)

        async def run():
            assert await adapter.connect() is True
            first_thread = adapter._push_thread
            assert first_thread is not None
            assert entered_first.wait(timeout=3)
            await adapter.disconnect()
            assert await adapter.connect() is True
            second_thread = adapter._push_thread
            assert second_thread is not None
            assert second_thread is not first_thread
            deadline = time.time() + 3
            while not any(name.endswith("gen2") for name in calls) and time.time() < deadline:
                await asyncio.sleep(0.05)
            release_first.set()
            first_thread.join(timeout=3)
            assert not first_thread.is_alive()
            await adapter.disconnect()
            assert not second_thread.is_alive()

        asyncio.run(run())
        assert any(name.endswith("gen1") for name in calls)
        assert any(name.endswith("gen2") for name in calls)

    def test_terminal_pruning_uses_completion_time_not_creation_time(self):
        store = protocol.TaskStore()
        store.create("long-running", "ctx-long", "peer")
        old = store._get_scoped("long-running")
        assert old is not None
        old["created_at"] = time.time() - 10_000
        store._persist_task_locked(old)

        for i in range(protocol.TaskStore._MAX_TERMINAL):
            task_id = f"fast-{i:03d}"
            store.create(task_id, f"ctx-{i}", "peer")
            store.complete(task_id, protocol.STATE_COMPLETED, f"reply {i}")

        store.complete("long-running", protocol.STATE_COMPLETED, "late reply")

        assert store.get("long-running") is not None
        assert store.get("long-running")["reply"] == "late reply"
        assert store.get("fast-000") is None
        _recs, _, total = store.list(state=protocol.STATE_COMPLETED, page_size=100, with_total=True)
        assert total == protocol.TaskStore._MAX_TERMINAL


# ═════════════════════════════════════════════════════════════════════════════
# Dynamic Agent Cards
# ═════════════════════════════════════════════════════════════════════════════


class TestDynamicAgentCards:
    def test_skills_reflect_live_tool_registry(self, monkeypatch):
        """The Agent Card is built from the real tool registry at serve time."""
        from tools.registry import registry
        from gateway.config import PlatformConfig
        from plugins.platforms.a2a.adapter import A2AAdapter

        monkeypatch.setattr(registry, "get_registered_toolset_names",
                            lambda: ["webz", "termz"])
        monkeypatch.setattr(registry, "get_tool_names_for_toolset",
                            lambda ts: {"webz": ["web_search"], "termz": ["terminal"]}[ts])

        adapter = A2AAdapter(PlatformConfig(enabled=True))
        card = adapter._build_card()
        by_name = {s["name"]: s for s in card["skills"]}
        assert set(by_name) == {"webz", "termz"}
        assert "web_search" in by_name["webz"]["tags"]

    def test_advertised_toolsets_restrict_card(self, monkeypatch):
        from tools.registry import registry
        from gateway.config import PlatformConfig
        from plugins.platforms.a2a.adapter import A2AAdapter

        monkeypatch.setattr(registry, "get_registered_toolset_names",
                            lambda: ["webz", "termz", "secretz"])
        monkeypatch.setattr(registry, "get_tool_names_for_toolset", lambda ts: [])
        monkeypatch.setenv("A2A_ADVERTISED_TOOLSETS", "webz")

        adapter = A2AAdapter(PlatformConfig(enabled=True))
        card = adapter._build_card()
        assert [s["name"] for s in card["skills"]] == ["webz"]


# ═════════════════════════════════════════════════════════════════════════════
# Capability-based routing (a2a_orchestrate)
# ═════════════════════════════════════════════════════════════════════════════


_TWO_PEERS = {
    "a2a_agents": {
        "researcher": {"url": "http://localhost:9991", "capabilities": ["research"]},
        "coder": {"url": "http://localhost:9992", "capabilities": ["code"]},
        "generalist": {"url": "http://localhost:9993", "capabilities": ["research", "code"]},
    }
}


class TestA2AOrchestrate:
    def test_requires_capability_and_message(self):
        assert "capability" in tools.a2a_orchestrate({"message": "do something"})
        assert "message" in tools.a2a_orchestrate({"capability": "research"})

    def test_no_matching_peers(self, monkeypatch):
        monkeypatch.setattr(tools, "_load_config", lambda: {})
        result = tools.a2a_orchestrate({"capability": "research", "message": "search X"})
        assert "no configured peers" in result

    def test_match_peers_by_capability(self, monkeypatch):
        monkeypatch.setattr(tools, "_load_config", lambda: _TWO_PEERS)
        matches = tools._match_peers_by_capability("research")
        assert {m[0] for m in matches} == {"researcher", "generalist"}
        assert len(tools._match_peers_by_capability("*")) == 3

    def test_all_mode_returns_every_reply(self, monkeypatch):
        monkeypatch.setattr(tools, "_load_config", lambda: _TWO_PEERS)
        monkeypatch.setattr(tools, "_call_peer_sync",
                            lambda name, entry, msg, ctx="": (name, f"reply from {name}"))
        out = tools.a2a_orchestrate({"capability": "research", "message": "go"})
        assert "reply from researcher" in out
        assert "reply from generalist" in out

    def test_best_mode_picks_longest_success(self, monkeypatch):
        monkeypatch.setattr(tools, "_load_config", lambda: _TWO_PEERS)
        replies = {
            "researcher": "short",
            "generalist": "a much longer and more detailed reply",
        }
        monkeypatch.setattr(tools, "_call_peer_sync",
                            lambda name, entry, msg, ctx="": (name, replies[name]))
        out = tools.a2a_orchestrate({"capability": "research", "message": "go", "mode": "best"})
        assert out.startswith("[best: generalist]")

    def test_best_mode_ignores_error_replies(self, monkeypatch):
        """A long error must not beat a short success (old max() heuristic bug)."""
        monkeypatch.setattr(tools, "_load_config", lambda: _TWO_PEERS)
        replies = {
            "researcher": "ok",
            "generalist": "Error: " + "x" * 500,
        }
        monkeypatch.setattr(tools, "_call_peer_sync",
                            lambda name, entry, msg, ctx="": (name, replies[name]))
        out = tools.a2a_orchestrate({"capability": "research", "message": "go", "mode": "best"})
        assert out.startswith("[best: researcher]")
        assert "ok" in out

    def test_best_mode_all_errors_reports_failure(self, monkeypatch):
        """All-error edge: report the failures instead of returning one error
        with a misleading [best: ...] header."""
        monkeypatch.setattr(tools, "_load_config", lambda: _TWO_PEERS)
        monkeypatch.setattr(tools, "_call_peer_sync",
                            lambda name, entry, msg, ctx="": (name, "Error: connection refused"))
        out = tools.a2a_orchestrate({"capability": "research", "message": "go", "mode": "best"})
        assert out.startswith("All peers failed:")
        assert "[best:" not in out

    def test_first_mode_all_errors_reports_failure(self, monkeypatch):
        monkeypatch.setattr(tools, "_load_config", lambda: _TWO_PEERS)
        monkeypatch.setattr(tools, "_call_peer_sync",
                            lambda name, entry, msg, ctx="": (name, "Error: nope"))
        out = tools.a2a_orchestrate({"capability": "code", "message": "go", "mode": "first"})
        assert out.startswith("All peers failed:")

    def test_first_mode_returns_a_success(self, monkeypatch):
        monkeypatch.setattr(tools, "_load_config", lambda: _TWO_PEERS)
        monkeypatch.setattr(tools, "_call_peer_sync",
                            lambda name, entry, msg, ctx="": (name, f"win {name}"))
        out = tools.a2a_orchestrate({"capability": "code", "message": "go", "mode": "first"})
        assert out.startswith("[first: ")
        assert "win" in out


# ═════════════════════════════════════════════════════════════════════════════
# SSRF protection for push callbacks
# ═════════════════════════════════════════════════════════════════════════════


class TestSSRFProtection:
    def test_safe_public_urls_allowed(self):
        assert security.is_safe_callback_url("https://example.com/webhook") is True
        assert security.is_safe_callback_url("http://example.com/webhook") is True

    def test_localhost_blocked_in_remote_mode(self, monkeypatch):
        monkeypatch.setenv("A2A_BEARER_TOKEN", "tok")  # remote mode
        assert security.is_safe_callback_url("http://127.0.0.1:8080/hook") is False
        assert security.is_safe_callback_url("http://localhost:8080/hook") is False

    def test_localhost_allowed_in_local_mode(self, monkeypatch):
        monkeypatch.delenv("A2A_BEARER_TOKEN", raising=False)
        monkeypatch.delenv("A2A_PEER_TOKENS", raising=False)
        assert security.is_safe_callback_url("http://127.0.0.1:8080/hook") is True
        assert security.is_safe_callback_url("http://localhost:8080/hook") is True

    def test_aws_metadata_blocked(self, monkeypatch):
        monkeypatch.setenv("A2A_BEARER_TOKEN", "tok")
        assert security.is_safe_callback_url("http://169.254.169.254/latest/meta-data/") is False

    def test_private_ranges_blocked(self, monkeypatch):
        monkeypatch.setenv("A2A_BEARER_TOKEN", "tok")
        assert security.is_safe_callback_url("http://10.0.0.1/hook") is False
        assert security.is_safe_callback_url("http://192.168.1.1/hook") is False
        assert security.is_safe_callback_url("http://172.16.0.1/hook") is False

    def test_dns_resolution_to_private_address_is_blocked(self, monkeypatch):
        monkeypatch.setenv("A2A_BEARER_TOKEN", "tok")

        def fake_getaddrinfo(host, port, *args, **kwargs):
            assert host == "safe-looking.example"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port or 80))]

        monkeypatch.setattr(security.socket, "getaddrinfo", fake_getaddrinfo)

        assert security.is_safe_callback_url("https://safe-looking.example/webhook") is False

    def test_exact_private_callback_allowlist(self, monkeypatch):
        monkeypatch.setenv("A2A_BEARER_TOKEN", "tok")
        allowed = "http://codex-runner:9910/a2a/callback"
        monkeypatch.setenv("A2A_ALLOWED_PRIVATE_CALLBACK_URLS", allowed)

        def fake_getaddrinfo(host, port, *args, **kwargs):
            assert host == "codex-runner"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.44", port or 9910))]

        monkeypatch.setattr(security.socket, "getaddrinfo", fake_getaddrinfo)

        assert security.is_safe_callback_url(allowed) is True
        assert security.is_safe_callback_url("http://codex-runner:9910/a2a/other") is False

    def test_non_http_schemes_blocked(self):
        assert security.is_safe_callback_url("file:///etc/passwd") is False
        assert security.is_safe_callback_url("ftp://example.com/file") is False

    def test_empty_url_blocked(self):
        assert security.is_safe_callback_url("") is False
        assert security.is_safe_callback_url(None) is False
