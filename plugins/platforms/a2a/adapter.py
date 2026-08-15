"""
A2A inbound platform adapter — exposes Hermes as an A2A-discoverable agent.

Design (the #11025 insight, done as a plugin with zero core edits):
  - Runs a stdlib http.server in a daemon thread (no a2a-sdk, no asyncio loop
    dependency at register() time — avoids the a2a_fleet "register outside a
    loop" bug class).
  - Serves the A2A v1.0 Agent Card at GET /.well-known/agent-card.json (and legacy agent.json).
  - JSON-RPC at POST /: message/send, message/stream (SSE), tasks/get,
    tasks/list, tasks/cancel, tasks/subscribe, tasks/pushNotificationConfig/create,
    tasks/pushNotificationConfig/get, tasks/pushNotificationConfig/list,
    tasks/pushNotificationConfig/delete.
  - Push notifications: config accepted inline in message/send
    (configuration.taskPushNotificationConfig) or via the create method;
    payloads are v1.0 StreamResponse objects, HMAC-signed.
  - Metrics at GET /metrics.
  - Each inbound task is filtered + framed (security.wrap_inbound) and routed
    into the agent's LIVE gateway session via the normal MessageEvent path, so
    the agent that replies is the same one talking to its user — full memory
    and context, not a throwaway clone.
  - The agent's reply comes back through ``adapter.send()``; we override that to
    fulfil a per-task Future the HTTP handler is blocked on, turning the
    async gateway into a synchronous request/response for the A2A caller.
    ``on_processing_complete`` resolves failures/cancellations promptly.
  - Every exchange is persisted to disk and audit-logged.

Bind safety: with no token configured, the server binds 127.0.0.1 only.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import subprocess
import threading
import time
import urllib.parse
from collections import deque
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FuturesTimeout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional

from gateway.platforms.base import (
    BasePlatformAdapter,
    MessageEvent,
    MessageType,
    ProcessingOutcome,
    SendResult,
)
from gateway.config import Platform

from . import protocol, security

logger = logging.getLogger(__name__)

_DEFAULT_PORT = 9900
_ORPHAN_TIMEOUT = 90  # seconds before a pending task is considered orphaned
_WATCHDOG_INTERVAL = 60  # seconds between orphaned task watchdog runs
_MAX_BODY = 1_048_576  # 1MB max request body — prevents DoS via memory exhaustion
_SSE_KEEPALIVE = 5  # seconds between SSE keepalive comments
_SERVED_AGENTS_FILE_MAX_BYTES = 64 * 1024


class _A2ALeaseKeeper:
    """Renew a task lease in the background until the owner goes stale."""

    def __init__(
        self,
        tasks: protocol.TaskStore,
        lease: Optional[dict],
        *,
        agent_slug: str = "",
        tenant: str = "",
        peer: str = "",
    ) -> None:
        self._tasks = tasks
        self._lease = lease or None
        self._agent_slug = agent_slug
        self._tenant = tenant
        self._peer = peer
        self._stop = threading.Event()
        self._stale = False
        self._thread: Optional[threading.Thread] = None
        self._interval = 30.0
        if self._lease:
            try:
                self._interval = max(
                    0.1,
                    min(
                        30.0,
                        (float(self._lease["deadline"]) - float(self._lease["heartbeat_at"])) / 2.0,
                    ),
                )
            except (KeyError, TypeError, ValueError):
                self._interval = 30.0

    @property
    def active(self) -> bool:
        return self._lease is not None

    @property
    def stale(self) -> bool:
        return self._stale

    def _heartbeat(self) -> bool:
        if not self._lease:
            return False
        if self._stop.is_set():
            return True
        ok = self._tasks.heartbeat_lease(
            str(self._lease["task_id"]),
            str(self._lease["owner"]),
            int(self._lease["generation"]),
            agent_slug=self._agent_slug,
            tenant=self._tenant,
            peer=self._peer,
        )
        if not ok:
            self._stale = True
        return ok

    def start(self) -> "_A2ALeaseKeeper":
        if not self._lease:
            return self
        self._thread = threading.Thread(
            target=self._run,
            name=f"a2a-lease-{str(self._lease['task_id'])[:8]}",
            daemon=True,
        )
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            if not self._heartbeat():
                break

    def beat(self) -> bool:
        if not self._lease:
            return True
        return self._heartbeat()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)

    def __enter__(self) -> "_A2ALeaseKeeper":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


class A2AServedAgentsFileError(RuntimeError):
    """A configured served-agent file is invalid or unreadable."""


def _reply_timeout() -> float:
    """Seconds to wait for the agent to answer an inbound task."""
    try:
        return max(1.0, float(os.getenv("A2A_REPLY_TIMEOUT", "300")))
    except (ValueError, TypeError):
        return 300.0


def _default_agent_name() -> str:
    name = os.getenv("A2A_AGENT_NAME", "").strip()
    if name:
        return name
    try:
        import socket
        return f"hermes-{socket.gethostname()}"
    except Exception:
        return "hermes-agent"


def _clean_slug(value: str) -> str:
    """Return a URL-safe-ish single-segment slug for a served agent."""
    slug = str(value or "").strip().strip("/")
    return "" if slug in ("", "default", "root") else slug.split("/")[0]


def _join_url(base: str, prefix: str) -> str:
    base = (base or "").strip() or "/"
    if not base.endswith("/"):
        base += "/"
    prefix = (prefix or "").strip("/")
    if not prefix:
        return base
    return urllib.parse.urljoin(base, prefix + "/")


def _active_profile_name() -> str:
    try:
        from hermes_cli.profiles import get_active_profile_name
        return _normalize_profile_id(get_active_profile_name() or "default")
    except Exception:
        try:
            return _normalize_profile_id(os.getenv("HERMES_PROFILE", "default") or "default")
        except Exception:
            logger.warning("A2A: invalid active profile name; falling back to default", exc_info=True)
            return "default"


def _normalize_profile_id(profile: Any) -> str:
    """Normalize and validate a profile identifier before path resolution.

    Reuses the canonical Hermes profile-name rules so A2A served-agent config
    cannot smuggle path separators, traversal, or mixed-case aliases into
    profile homes.  The built-in ``default`` alias is the only profile that may
    resolve outside the named-profiles root.
    """
    from hermes_cli.profiles import (
        _get_profiles_root,
        get_profile_dir,
        normalize_profile_name,
        validate_profile_name,
    )

    if not isinstance(profile, str):
        raise ValueError("profile must be a string")
    canon = normalize_profile_name(profile)
    validate_profile_name(canon)
    if canon != "default":
        profiles_root = _get_profiles_root().resolve()
        profile_home = get_profile_dir(canon).resolve(strict=False)
        try:
            profile_home.relative_to(profiles_root)
        except ValueError as exc:
            raise ValueError(
                f"profile {canon!r} resolves outside profiles root"
            ) from exc
    return canon


def _profile_home(profile: str) -> Optional[str]:
    try:
        profile = _normalize_profile_id(profile)
        from hermes_cli.profiles import get_profile_dir
        return str(get_profile_dir(profile))
    except Exception:
        if not profile or profile == "default":
            try:
                from hermes_cli.config import get_hermes_home
                return str(get_hermes_home())
            except Exception:
                return None
        logger.warning("A2A: refusing unsafe profile home for %r", profile, exc_info=True)
        return None

def _safe_context_slug(value: str, max_len: int = 96) -> str:
    """Sanitize attacker-provided context ids before using in session titles."""
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value or "")).strip("-._")
    return (slug or "ctx")[:max_len]


def _method_info(method: str) -> tuple[str, bool]:
    """Return (canonical_operation, is_v1_method).

    Canonical operation names are lowercase internal labels. v1 methods use the
    PascalCase names from A2A v1.0 §5.3/§9.4; legacy aliases remain accepted.
    """
    mapping = {
        "SendMessage": ("send", True),
        "message/send": ("send", False),
        "SendStreamingMessage": ("stream", True),
        "message/stream": ("stream", False),
        "GetTask": ("get", True),
        "tasks/get": ("get", False),
        "ListTasks": ("list", True),
        "tasks/list": ("list", False),
        "CancelTask": ("cancel", True),
        "tasks/cancel": ("cancel", False),
        "SubscribeToTask": ("subscribe", True),
        "tasks/subscribe": ("subscribe", False),
        "CreateTaskPushNotificationConfig": ("push_create", True),
        "tasks/pushNotificationConfig/create": ("push_create", False),
        "tasks/pushNotificationConfig/set": ("push_create", False),
        "tasks/pushNotification/set": ("push_create", False),
        "GetTaskPushNotificationConfig": ("push_get", True),
        "tasks/pushNotificationConfig/get": ("push_get", False),
        "ListTaskPushNotificationConfigs": ("push_list", True),
        "tasks/pushNotificationConfig/list": ("push_list", False),
        "DeleteTaskPushNotificationConfig": ("push_delete", True),
        "tasks/pushNotificationConfig/delete": ("push_delete", False),
    }
    return mapping.get(method, ("", False))


class _A2AServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that carries a reference to its adapter."""

    daemon_threads = True

    def __init__(self, addr, handler_cls, adapter: "A2AAdapter"):
        super().__init__(addr, handler_cls)
        self.adapter = adapter


class A2ARequestHandler(BaseHTTPRequestHandler):
    """HTTP handler for the A2A JSON-RPC surface.

    Module-level (not a closure) so request routing is unit-testable; all
    state lives on ``self.server.adapter``.
    """

    @property
    def adapter(self) -> "A2AAdapter":
        return self.server.adapter  # type: ignore[attr-defined]

    # Silence the default stderr access log.
    def log_message(self, format, *args):  # noqa: A002,N802
        logger.debug("A2A http: " + format, *args)

    def _json(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _request_public_url(self) -> str:
        """Derive the routable URL for this request.

        Priority: A2A_PUBLIC_URL env > X-Forwarded-Host / Host header (with
        scheme from X-Forwarded-Proto) > empty. Empty means "caller has no
        info, fall back to bind host". See gfdsa's k8s bind-host bug report
        (PR #41711).
        """
        explicit = os.getenv("A2A_PUBLIC_URL", "").strip()
        if explicit:
            return explicit
        host = self.headers.get("X-Forwarded-Host", "") or self.headers.get("Host", "")
        if not host:
            return ""
        host = host.split(",")[0].strip()
        scheme = (self.headers.get("X-Forwarded-Proto", "") or "http").split(",")[0].strip()
        return f"{scheme}://{host}/"

    def do_GET(self):  # noqa: N802
        route = self.adapter._route_for_path(self.path)
        agent = route["agent"]
        subpath = route["subpath"].rstrip("/") or "/"
        if subpath in ("/.well-known/agent.json", "/.well-known/agent-card.json"):
            public_url = self._request_public_url() or None
            self._json(200, self.adapter._build_card(public_url, agent=agent))
            return
        if subpath in ("/", "/health"):
            payload = {
                "status": "ok",
                "agent": agent.get("name") or self.adapter.agent_name,
            }
            # Do not leak profile/tenant topology on remote unauthenticated GETs.
            # Agent Cards are intentionally public; health topology is not.
            if security.localhost_only() or security.authenticate(
                self.headers.get("Authorization"),
                self.client_address[0] if self.client_address else "",
            ) is not None:
                payload["served_agents"] = self.adapter._served_agent_summary(
                    public_url=self._request_public_url() or None)
            self._json(200, payload)
            return
        if subpath == "/metrics":
            self._json(200, protocol.metrics.snapshot())
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        adapter = self.adapter
        client_ip = self.client_address[0] if self.client_address else ""

        # Identity comes from the presented credential (or the socket in
        # localhost-only mode) — never from the request body.
        identity = security.authenticate(self.headers.get("Authorization"), client_ip)
        if identity is None:
            self._json(401, protocol.jsonrpc_error(None, protocol.ERR_UNAUTHORIZED, "unauthorized"))
            return

        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > _MAX_BODY:
                self._json(413, protocol.jsonrpc_error(None, protocol.ERR_PARSE, "payload too large"))
                return
            raw = self.rfile.read(length) if length else b"{}"
            req = json.loads(raw.decode("utf-8"))
        except Exception:
            self._json(400, protocol.jsonrpc_error(None, protocol.ERR_PARSE, "parse error"))
            return

        if not isinstance(req, dict):
            self._json(400, protocol.jsonrpc_error(None, protocol.ERR_INVALID_PARAMS, "JSON-RPC request must be an object"))
            return

        req_id = req.get("id")
        method = str(req.get("method", ""))
        params = req.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            self._json(200, protocol.jsonrpc_error(req_id, protocol.ERR_INVALID_PARAMS, "params must be an object"))
            return

        version = (self.headers.get("A2A-Version") or "").strip()
        if version and version not in {"1.0", "1.0.0"}:
            self._json(200, protocol.jsonrpc_error(req_id, protocol.ERR_INVALID_PARAMS, f"unsupported A2A-Version: {version}"))
            return

        operation, is_v1 = _method_info(method)
        route = adapter._route_for_request(self.path, params)
        if route.get("error"):
            self._json(400, protocol.jsonrpc_error(req_id, protocol.ERR_INVALID_PARAMS, route["error"]))
            return
        agent = route["agent"]

        if not adapter._rate_limiter.allow(identity):
            protocol.metrics.rate_limit_triggers += 1
            self._json(429, protocol.jsonrpc_error(req_id, protocol.ERR_RATE_LIMITED, "rate limit exceeded"))
            return

        if not security.is_trusted_peer(identity):
            self._json(403, protocol.jsonrpc_error(
                req_id, protocol.ERR_UNTRUSTED_PEER, f"peer '{identity}' not trusted"))
            return

        if not operation:
            self._json(200, protocol.jsonrpc_error(
                req_id, protocol.ERR_METHOD_NOT_FOUND, f"method not found: {method}"))
            return

        if operation == "send":
            self._json(200, adapter._rpc_message_send(req_id, params, identity, agent=agent, v1_response=is_v1))
            return
        if operation == "stream":
            adapter._rpc_message_stream(self, req_id, params, identity, agent=agent)
            return
        if operation == "get":
            self._json(200, adapter._rpc_tasks_get(req_id, params, peer=identity, agent=agent))
            return
        if operation == "list":
            self._json(200, adapter._rpc_tasks_list(req_id, params, peer=identity, agent=agent))
            return
        if operation == "cancel":
            self._json(200, adapter._rpc_tasks_cancel(req_id, params, peer=identity, agent=agent))
            return
        if operation == "subscribe":
            adapter._rpc_tasks_subscribe(self, req_id, params, peer=identity, agent=agent)
            return
        if operation == "push_create":
            self._json(200, adapter._rpc_push_config_create(req_id, params, peer=identity, agent=agent))
            return
        if operation == "push_get":
            self._json(200, adapter._rpc_push_config_get(req_id, params, peer=identity, agent=agent))
            return
        if operation == "push_list":
            self._json(200, adapter._rpc_push_config_list(req_id, params, peer=identity, agent=agent))
            return
        if operation == "push_delete":
            self._json(200, adapter._rpc_push_config_delete(req_id, params, peer=identity, agent=agent))
            return



class A2AAdapter(BasePlatformAdapter):
    """Inbound A2A server adapter."""

    def __init__(self, config, **kwargs):
        platform = Platform("a2a")
        super().__init__(config=config, platform=platform)

        extra = getattr(config, "extra", {}) or {}
        self.port = int(os.getenv("A2A_PORT") or extra.get("port", _DEFAULT_PORT))
        self.host = security.resolve_bind_host()
        self.push_retry_min_horizon_seconds = protocol.TaskStore._validated_push_retry_horizon(
            extra.get("push_retry_min_horizon_seconds")
        )
        self.agent_name = _default_agent_name()
        self._advertised_toolsets = [
            t.strip() for t in (
                list(extra.get("advertised_toolsets") or [])
                or os.getenv("A2A_ADVERTISED_TOOLSETS", "").split(",")
            ) if str(t).strip()
        ]
        self._active_profile = _active_profile_name()
        self._agents = self._load_served_agents(extra)

        self._httpd: Optional[_A2AServer] = None
        self._server_thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

        # Per-adapter protocol state (not module-global): task store, anti-loop
        # turn tracking, and rate limiting.
        self.tasks = protocol.TaskStore(
            push_retry_min_horizon_seconds=self.push_retry_min_horizon_seconds,
        )
        self._turns = protocol.TurnTracker()
        self._rate_limiter = protocol.RateLimiter()

        # Forwarded profile sessions: map (profile, agent_slug, context_id) -> session_id.
        self._profile_sessions: Dict[tuple[str, str, str], str] = {}
        self._profile_session_locks: Dict[tuple[str, str, str], threading.Lock] = {}
        self._profile_session_locks_guard = threading.Lock()
        # Route-level admission is intentionally in-memory: a process restart
        # terminates its forwarded subprocesses, so no live work survives for a
        # replacement adapter to inherit.  It constrains profile work before a
        # Hermes CLI subprocess is launched, rather than merely serializing it.
        self._profile_admission_lock = threading.Lock()
        self._profile_active_tasks: dict[str, set[str]] = {}
        self._profile_group_active_tasks: dict[str, set[str]] = {}
        # A canceled routed task must stop its child promptly; admission is
        # released only by the worker after that child has exited.
        self._forward_process_lock = threading.Lock()
        self._forward_processes: dict[str, subprocess.Popen] = {}

        # Pending reply futures, keyed by task_id. Each future resolves to a
        # (state, text) tuple. _pending_order keeps per-context FIFO order so
        # adapter.send() — which only knows the context — resolves the oldest
        # outstanding task for that context (no cross-talk between concurrent
        # requests sharing a context).
        self._pending: Dict[str, tuple[str, Future]] = {}
        self._pending_order: Dict[str, deque[str]] = {}
        self._pending_lock = threading.Lock()

        # Orphaned task watchdog
        self._watchdog_stop = threading.Event()
        self._watchdog_thread: Optional[threading.Thread] = None
        self._push_stop = threading.Event()
        self._push_thread: Optional[threading.Thread] = None
        self._lifecycle_lock = threading.Lock()
        self._worker_generation = 0

    @property
    def name(self) -> str:
        return "A2A"

    @property
    def authorization_is_upstream(self) -> bool:
        """A2A authenticates every inbound request via bearer token (or
        localhost-only binding) in ``do_POST`` before dispatch — the identity
        is already authorized upstream. Without this override, the gateway's
        per-platform user allow-list (``{PLATFORM}_ALLOWED_USERS``) rejects
        A2A peers because their identity is a token-derived name or pod IP,
        not a platform account the operator configures in an env allow-list.

        This is authorization delegated to the A2A bearer-token transport,
        not a fail-open: every request is 401'd if the credential is wrong.
        Reported by kuangmi-bit (PR #41711 comment, Jun 27).
        """
        return True

    # ── Lifecycle ─────────────────────────────────────────────────────────

    async def connect(self, **_kwargs) -> bool:
        # Gateway reconnection plumbing passes adapter-agnostic kwargs such as
        # ``is_reconnect``. A2A does not need them, but accepting them keeps the
        # plugin compatible with the BasePlatformAdapter lifecycle contract.
        # Capture the running gateway loop so the HTTP thread can marshal
        # events onto it via run_coroutine_threadsafe.
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            self._loop = None

        self._stop_worker_threads()
        with self._lifecycle_lock:
            self._worker_generation += 1
            generation = self._worker_generation
            self._watchdog_stop = threading.Event()
            self._push_stop = threading.Event()
            try:
                self._httpd = _A2AServer((self.host, self.port), A2ARequestHandler, self)
            except OSError as e:
                logger.error("A2A: could not bind %s:%s — %s", self.host, self.port, e)
                self._set_fatal_error("bind_failed", f"A2A bind failed: {e}", retryable=True)
                return False

            self._server_thread = threading.Thread(
                target=self._httpd.serve_forever,
                name=f"a2a-http-gen{generation}",
                daemon=True,
            )
            self._server_thread.start()

            self._watchdog_thread = threading.Thread(
                target=self._watchdog_loop,
                args=(generation, self._watchdog_stop),
                name=f"a2a-watchdog-gen{generation}",
                daemon=True,
            )
            self._watchdog_thread.start()

            self._push_thread = threading.Thread(
                target=self._push_outbox_loop,
                args=(generation, self._push_stop),
                name=f"a2a-push-outbox-gen{generation}",
                daemon=True,
            )
            self._push_thread.start()

        self._mark_connected()

        exposure = "localhost-only" if security.localhost_only() else "REMOTE (bearer auth)"
        logger.info(
            "A2A: serving Agent Card + JSON-RPC on http://%s:%s (%s) as %r; %d routed agent(s)",
            self.host, self.port, exposure, self.agent_name, len(self._agents),
        )
        return True

    async def disconnect(self) -> None:
        self._mark_disconnected()
        self._stop_worker_threads()
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        # Fail any in-flight replies so blocked HTTP threads don't hang.
        with self._pending_lock:
            for _ctx, fut in self._pending.values():
                if not fut.done():
                    fut.set_result((protocol.STATE_FAILED, "[agent shutting down]"))
            self._pending.clear()
            self._pending_order.clear()
        if self._watchdog_thread and not self._watchdog_thread.is_alive():
            self._watchdog_thread = None
        if self._push_thread and not self._push_thread.is_alive():
            self._push_thread = None

    def _stop_worker_threads(self) -> None:
        self._watchdog_stop.set()
        self._push_stop.set()
        for thread in (self._watchdog_thread, self._push_thread):
            if thread and thread.is_alive() and thread is not threading.current_thread():
                thread.join(timeout=5)

    # ── Orphaned task watchdog ─────────────────────────────────────────────

    def _watchdog_loop(self, generation: int = 0, stop_event: Optional[threading.Event] = None) -> None:
        """Background thread that fails orphaned tasks (keeps them queryable)."""
        stop_event = stop_event or self._watchdog_stop
        while not stop_event.wait(_WATCHDOG_INTERVAL):
            if generation and generation != self._worker_generation:
                return
            try:
                for tid in self.tasks.fail_orphans(_ORPHAN_TIMEOUT):
                    logger.warning("A2A: orphaned task %s marked failed (timeout %ds)", tid, _ORPHAN_TIMEOUT)
                    protocol.metrics.tasks_failed += 1
            except Exception:
                logger.debug("A2A: watchdog error", exc_info=True)

    def _push_outbox_loop(self, generation: int = 0, stop_event: Optional[threading.Event] = None) -> None:
        stop_event = stop_event or self._push_stop
        while not stop_event.wait(1.0):
            if generation and generation != self._worker_generation:
                return
            try:
                self.drain_push_outbox(limit=20)
            except Exception:
                logger.debug("A2A: push outbox error", exc_info=True)

    # ── Agent routing + Agent Cards ───────────────────────────────────────

    def _load_global_a2a_config(self) -> dict:
        try:
            from hermes_cli.config import load_config
            cfg = load_config() or {}
            return cfg if isinstance(cfg, dict) else {}
        except Exception:
            return {}

    def _load_served_agents_file(self) -> Any:
        """Load A2A_SERVED_AGENTS_FILE as bounded UTF-8 JSON.

        This is source-owned deployment config, not a secret. It intentionally
        accepts the same dict/list shape as ``a2a_served_agents`` while refusing
        malformed or unsafe files so routing fails closed to the root agent.
        """
        raw_path = os.getenv("A2A_SERVED_AGENTS_FILE", "").strip()
        if not raw_path:
            return None
        path = os.path.abspath(os.path.expanduser(raw_path))
        try:
            stat = os.stat(path)
        except OSError as exc:
            raise A2AServedAgentsFileError(f"A2A_SERVED_AGENTS_FILE is not readable: {path}") from exc
        if not os.path.isfile(path):
            raise A2AServedAgentsFileError(f"A2A_SERVED_AGENTS_FILE must point to a regular file: {path}")
        if stat.st_size > _SERVED_AGENTS_FILE_MAX_BYTES:
            raise A2AServedAgentsFileError(
                f"A2A_SERVED_AGENTS_FILE exceeds {_SERVED_AGENTS_FILE_MAX_BYTES} byte limit: {path}"
            )
        try:
            with open(path, "rb") as fh:
                raw = fh.read(_SERVED_AGENTS_FILE_MAX_BYTES + 1)
        except OSError as exc:
            raise A2AServedAgentsFileError(f"A2A_SERVED_AGENTS_FILE is not readable: {path}") from exc
        if len(raw) > _SERVED_AGENTS_FILE_MAX_BYTES:
            raise A2AServedAgentsFileError(
                f"A2A_SERVED_AGENTS_FILE exceeds {_SERVED_AGENTS_FILE_MAX_BYTES} byte limit: {path}"
            )
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise A2AServedAgentsFileError(f"A2A_SERVED_AGENTS_FILE must be UTF-8 JSON: {path}") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise A2AServedAgentsFileError(f"A2A_SERVED_AGENTS_FILE must contain valid JSON: {path}") from exc
        if not isinstance(data, (dict, list)):
            raise A2AServedAgentsFileError(
                f"A2A_SERVED_AGENTS_FILE must contain a dict or list of served agents: {path}"
            )
        return data

    def _default_served_agent(self) -> dict:
        default_desc = os.getenv(
            "A2A_AGENT_DESCRIPTION",
            "Hermes Agent — a general-purpose agent reachable over A2A.",
        )
        return {
            "slug": "",
            "path": "",
            "tenant": "",
            "profile": self._active_profile,
            "local": True,
            "name": self.agent_name,
            "description": default_desc,
            "advertised_toolsets": self._advertised_toolsets,
        }

    def _build_served_agents(
        self,
        raw: Any,
        *,
        fail_closed_on_invalid: bool = False,
    ) -> dict[str, dict]:
        agents: dict[str, dict] = {"": self._default_served_agent()}

        reserved = {"health", "metrics", ".well-known"}
        tenants: dict[str, str] = {}
        if raw is None:
            return agents
        if not isinstance(raw, (dict, list)):
            logger.warning("A2A: served agents config must be a dict or list; ignoring configured routes")
            return agents
        items = raw.items() if isinstance(raw, dict) else enumerate(raw)
        invalid_from_file = False
        for key, val in items:
            if not isinstance(val, dict):
                if fail_closed_on_invalid:
                    invalid_from_file = True
                    logger.warning("A2A: invalid A2A_SERVED_AGENTS_FILE entry %r is not an object", key)
                continue
            slug = _clean_slug(str(val.get("slug") or val.get("id") or key))
            if not slug:
                if fail_closed_on_invalid:
                    invalid_from_file = True
                    logger.warning("A2A: invalid A2A_SERVED_AGENTS_FILE entry %r has empty slug", key)
                continue
            path_segment = _clean_slug(str(val.get("path") or slug))
            if not path_segment or path_segment in reserved:
                logger.warning("A2A: ignoring served agent %r with reserved/invalid path %r", slug, path_segment)
                if fail_closed_on_invalid:
                    invalid_from_file = True
                continue
            profile_raw = val.get("profile") if "profile" in val else slug
            if fail_closed_on_invalid and not isinstance(profile_raw, str):
                invalid_from_file = True
                logger.warning("A2A: invalid A2A_SERVED_AGENTS_FILE entry %r has malformed profile", slug)
                continue
            try:
                profile = _normalize_profile_id(str(profile_raw))
            except ValueError as exc:
                invalid_from_file = invalid_from_file or fail_closed_on_invalid
                logger.warning("A2A: ignoring served agent %r with invalid profile: %s", slug, exc)
                continue
            path = "/" + path_segment
            toolsets = val.get("advertised_toolsets") or val.get("toolsets") or val.get("capabilities") or []
            if isinstance(toolsets, str):
                toolsets = [t.strip() for t in toolsets.split(",") if t.strip()]
            if fail_closed_on_invalid and (
                not isinstance(toolsets, list)
                or any(not isinstance(t, str) or not t.strip() for t in toolsets)
            ):
                invalid_from_file = True
                logger.warning("A2A: invalid A2A_SERVED_AGENTS_FILE entry %r has malformed capabilities", slug)
                continue
            raw_session_scope = val.get("session_scope", "context")
            if not isinstance(raw_session_scope, str) or raw_session_scope not in {"context", "task"}:
                invalid_from_file = invalid_from_file or fail_closed_on_invalid
                logger.warning("A2A: ignoring served agent %r with invalid session_scope", slug)
                continue
            try:
                max_concurrent_tasks = int(val.get("max_concurrent_tasks", 0) or 0)
                group_max_concurrent_tasks = int(val.get("concurrency_group_max_concurrent", 0) or 0)
            except (TypeError, ValueError):
                invalid_from_file = invalid_from_file or fail_closed_on_invalid
                logger.warning("A2A: ignoring served agent %r with invalid concurrency limit", slug)
                continue
            raw_group = val.get("concurrency_group", "")
            if not isinstance(raw_group, str):
                invalid_from_file = invalid_from_file or fail_closed_on_invalid
                logger.warning("A2A: ignoring served agent %r with invalid concurrency_group", slug)
                continue
            concurrency_group = _clean_slug(raw_group)
            if (
                max_concurrent_tasks < 0
                or group_max_concurrent_tasks < 0
                or (raw_group and concurrency_group != raw_group)
                or (group_max_concurrent_tasks and not concurrency_group)
            ):
                invalid_from_file = invalid_from_file or fail_closed_on_invalid
                logger.warning("A2A: ignoring served agent %r with unsafe concurrency settings", slug)
                continue
            local = bool(val.get("local")) or profile in ("default", self._active_profile)
            tenant = str(val.get("tenant") or slug).strip()
            if tenant:
                if tenant in tenants:
                    logger.warning(
                        "A2A: ignoring served agent %r with duplicate tenant %r already used by %r",
                        slug, tenant, tenants[tenant],
                    )
                    if fail_closed_on_invalid:
                        invalid_from_file = True
                    continue
                tenants[tenant] = slug
            try:
                timeout = int(val.get("timeout") or _reply_timeout())
                if fail_closed_on_invalid and timeout < 1:
                    raise ValueError("timeout must be >= 1")
                agents[slug] = {
                    "slug": slug,
                    "path": path,
                    "tenant": tenant,
                    "profile": profile or slug,
                    "local": local,
                    "name": str(val.get("name") or f"Hermes {slug}"),
                    "description": str(
                        val.get("description")
                        or f"Hermes profile '{profile or slug}' exposed over A2A."
                    ),
                    "advertised_toolsets": list(toolsets or []),
                    "timeout": timeout,
                    "session_scope": raw_session_scope,
                    "max_concurrent_tasks": max_concurrent_tasks,
                    "concurrency_group": concurrency_group,
                    "concurrency_group_max_concurrent": group_max_concurrent_tasks,
                }
            except (TypeError, ValueError) as exc:
                if fail_closed_on_invalid:
                    invalid_from_file = True
                    logger.warning(
                        "A2A: invalid A2A_SERVED_AGENTS_FILE entry %r: %s",
                        slug,
                        exc,
                    )
                else:
                    logger.warning("A2A: ignoring invalid served agent %r: %s", slug, exc)
        if fail_closed_on_invalid and invalid_from_file:
            logger.warning("A2A: invalid A2A_SERVED_AGENTS_FILE entries; failing closed to the root/default agent only")
            return {"": self._default_served_agent()}
        return agents

    def _load_served_agents(self, extra: dict) -> dict[str, dict]:
        """Load served-agent routing config.

        Preferred config location is ``platforms.a2a.extra.agents``. A top-level
        ``a2a_served_agents`` fallback is accepted for scripts/tests. If neither
        is configured, ``A2A_SERVED_AGENTS_FILE`` may point at a source-owned JSON
        file with the same dict/list shape. Root/default always maps to the live
        gateway session for backward compatibility.
        """
        raw_configured = False
        if "agents" in extra:
            raw = extra.get("agents")
            raw_configured = True
        elif "served_agents" in extra:
            raw = extra.get("served_agents")
            raw_configured = True
        else:
            raw = None
        from_file = False
        if not raw_configured:
            cfg = self._load_global_a2a_config()
            if "a2a_served_agents" in cfg:
                raw = cfg.get("a2a_served_agents")
                raw_configured = True
            else:
                a2a_cfg = cfg.get("a2a") or {}
                if isinstance(a2a_cfg, dict) and "served_agents" in a2a_cfg:
                    raw = a2a_cfg.get("served_agents")
                    raw_configured = True
        if not raw_configured and os.getenv("A2A_SERVED_AGENTS_FILE", "").strip():
            from_file = True
            try:
                raw = self._load_served_agents_file()
            except A2AServedAgentsFileError as exc:
                logger.warning("A2A: %s; failing closed to the root/default agent only", exc)
                return {"": self._default_served_agent()}

        return self._build_served_agents(raw, fail_closed_on_invalid=from_file)

    def _served_agent_summary(self, public_url: Optional[str] = None) -> list[dict]:
        base = (public_url or "").strip() or f"http://{self.host}:{self.port}/"
        return [
            {
                "slug": a["slug"] or "default",
                "name": a.get("name"),
                "url": _join_url(base, a.get("path", "")),
                "tenant": a.get("tenant") or None,
                "profile": a.get("profile"),
                "local": bool(a.get("local")),
            }
            for a in self._agents.values()
        ]

    def _route_for_path(self, raw_path: str) -> dict:
        path = urllib.parse.urlsplit(raw_path or "/").path or "/"
        # Longest prefix wins. Default/root agent is the fallback.
        for agent in sorted(self._agents.values(), key=lambda a: len(a.get("path", "")), reverse=True):
            prefix = agent.get("path", "") or ""
            if prefix and (path == prefix or path.startswith(prefix + "/")):
                subpath = path[len(prefix):] or "/"
                if not subpath.startswith("/"):
                    subpath = "/" + subpath
                return {"agent": agent, "subpath": subpath}
        return {"agent": self._agents[""], "subpath": path}

    def _route_for_request(self, raw_path: str, params: dict) -> dict:
        route = self._route_for_path(raw_path)
        agent = route["agent"]
        tenant = str((params or {}).get("tenant") or "")
        # If no URL prefix chose a non-default agent, allow v1.0 tenant routing.
        if agent.get("slug") == "" and tenant:
            matches = [a for a in self._agents.values() if a.get("tenant") == tenant]
            if matches:
                route = {"agent": matches[0], "subpath": route["subpath"]}
                agent = matches[0]
        expected = str(agent.get("tenant") or "")
        if tenant and expected and tenant != expected:
            return {"error": f"tenant {tenant!r} does not match routed agent {agent.get('slug') or 'default'}"}
        return route

    def _build_card(self, public_url: Optional[str] = None, agent: Optional[dict] = None) -> dict:
        # Prefer per-request public URL (from X-Forwarded-Host / Host /
        # A2A_PUBLIC_URL) over bind host, so peers can call back when we're
        # behind a reverse proxy.
        agent = agent or self._agents[""]
        base = (public_url or "").strip() or f"http://{self.host}:{self.port}/"
        url = _join_url(base, agent.get("path", ""))
        return protocol.build_agent_card(
            name=agent.get("name") or self.agent_name,
            url=url,
            description=agent.get("description") or "Hermes Agent — a general-purpose agent reachable over A2A.",
            skills=self._advertised_skills(agent),
            streaming=bool(agent.get("local", True)),
            push_notifications=True,
            auth_required=not security.localhost_only(),
            tenant=str(agent.get("tenant") or ""),
        )

    def _advertised_skills(self, agent: Optional[dict] = None) -> list[dict]:
        """Dynamic Agent Card skills from the live tool registry.

        The card reflects what the agent can actually do right now. An
        explicit ``advertised_toolsets`` config (or A2A_ADVERTISED_TOOLSETS)
        restricts what we advertise; without a registry we fall back to that
        static list.
        """
        try:
            from tools.registry import registry as tool_registry
            names = tool_registry.get_registered_toolset_names()
            configured = (agent or {}).get("advertised_toolsets") if agent else self._advertised_toolsets
            allowed = set(configured or []) or None
            mapping = {
                n: tool_registry.get_tool_names_for_toolset(n)
                for n in names
                if allowed is None or n in allowed
            }
            if mapping:
                return protocol.skills_from_toolsets(mapping)
        except Exception:
            logger.debug("A2A: tool registry unavailable for Agent Card", exc_info=True)
        configured = (agent or {}).get("advertised_toolsets") if agent else self._advertised_toolsets
        return protocol.skills_from_toolsets(configured or [])

    # ── Pending reply plumbing ────────────────────────────────────────────

    def _add_pending(self, task_id: str, context_id: str) -> Optional[Future]:
        fut: Future = Future()
        with self._pending_lock:
            if task_id in self._pending:
                return None
            self._pending[task_id] = (context_id, fut)
            self._pending_order.setdefault(context_id, deque()).append(task_id)
        return fut

    def _pop_pending(self, task_id: str) -> None:
        with self._pending_lock:
            entry = self._pending.pop(task_id, None)
            if entry:
                order = self._pending_order.get(entry[0])
                if order:
                    try:
                        order.remove(task_id)
                    except ValueError:
                        pass
                    if not order:
                        self._pending_order.pop(entry[0], None)

    def _resolve_task(self, task_id: str, state: str, text: str) -> bool:
        with self._pending_lock:
            entry = self._pending.get(task_id)
            if entry and not entry[1].done():
                entry[1].set_result((state, text))
                return True
        return False

    def _resolve_oldest_for_context(self, context_id: str, state: str, text: str) -> bool:
        with self._pending_lock:
            for task_id in self._pending_order.get(context_id, ()):
                entry = self._pending.get(task_id)
                if entry and not entry[1].done():
                    entry[1].set_result((state, text))
                    return True
        return False

    def _scope_for_agent(self, agent: Optional[dict]) -> tuple[str, str]:
        agent = agent or self._agents[""]
        if not str(agent.get("slug") or "") and not str(agent.get("tenant") or ""):
            sentinel = protocol.ROOT_SCOPE_SENTINEL
            return sentinel, sentinel
        return str(agent.get("slug") or ""), str(agent.get("tenant") or "")

    def _forward_lock(self, key: tuple[str, str, str]) -> threading.Lock:
        with self._profile_session_locks_guard:
            lock = self._profile_session_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._profile_session_locks[key] = lock
            return lock

    @staticmethod
    def _route_admission_key(agent: dict) -> str:
        return str(agent.get("slug") or agent.get("profile") or "default")

    def _acquire_profile_admission(self, agent: dict, task_id: str) -> bool:
        """Atomically admit one forwarded task under route and group limits."""
        route_key = self._route_admission_key(agent)
        route_limit = int(agent.get("max_concurrent_tasks") or 0)
        group_key = str(agent.get("concurrency_group") or "")
        group_limit = int(agent.get("concurrency_group_max_concurrent") or 0)
        with self._profile_admission_lock:
            route_tasks = self._profile_active_tasks.setdefault(route_key, set())
            group_tasks = self._profile_group_active_tasks.setdefault(group_key, set()) if group_key else set()
            if task_id in route_tasks:
                return False
            if route_limit and len(route_tasks) >= route_limit:
                return False
            if group_limit and len(group_tasks) >= group_limit:
                return False
            route_tasks.add(task_id)
            if group_key:
                group_tasks.add(task_id)
            return True

    def _release_profile_admission(self, agent: dict, task_id: str) -> None:
        route_key = self._route_admission_key(agent)
        group_key = str(agent.get("concurrency_group") or "")
        with self._profile_admission_lock:
            route_tasks = self._profile_active_tasks.get(route_key)
            if route_tasks:
                route_tasks.discard(task_id)
                if not route_tasks:
                    self._profile_active_tasks.pop(route_key, None)
            if group_key:
                group_tasks = self._profile_group_active_tasks.get(group_key)
                if group_tasks:
                    group_tasks.discard(task_id)
                    if not group_tasks:
                        self._profile_group_active_tasks.pop(group_key, None)

    def _register_forward_process(self, task_id: str, proc: subprocess.Popen) -> None:
        if not task_id:
            return
        with self._forward_process_lock:
            self._forward_processes[task_id] = proc

    def _unregister_forward_process(self, task_id: str, proc: Optional[subprocess.Popen] = None) -> None:
        if not task_id:
            return
        with self._forward_process_lock:
            registered = self._forward_processes.get(task_id)
            if registered is not None and (proc is None or registered is proc):
                self._forward_processes.pop(task_id, None)

    def _terminate_forward_process(self, task_id: str) -> None:
        """Ask an active routed Hermes CLI process to exit after cancellation.

        The forwarding worker owns the subsequent wait and admission release so
        replacement work cannot overlap a still-running model request.
        """
        with self._forward_process_lock:
            proc = self._forward_processes.get(task_id)
        if proc is None:
            return
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
        except Exception:
            logger.debug("A2A: could not terminate canceled forwarded task %s", task_id, exc_info=True)

    @staticmethod
    def _return_immediately(params: dict) -> bool:
        cfg = (params.get("configuration") or {}) if isinstance(params, dict) else {}
        if not isinstance(cfg, dict):
            return False
        return cfg.get("returnImmediately") is True

    @staticmethod
    def _configuration_error(params: dict) -> Optional[dict]:
        cfg = params.get("configuration") if isinstance(params, dict) else None
        if cfg is None:
            return None
        if not isinstance(cfg, dict):
            return A2AAdapter._task_error(
                protocol.ERR_INVALID_PARAMS,
                "params.configuration must be an object",
            )
        return None

    @staticmethod
    def _normalize_terminal_reply(state: str, reply: str) -> tuple[str, str]:
        """Redact outbound text and map leading terminal markers to A2A states."""
        reply = security.redact_outbound(reply or "")
        if state == protocol.STATE_COMPLETED:
            stripped = reply.lstrip()
            upper = stripped.upper()
            for marker, marker_state in (
                (protocol.INPUT_REQUIRED_MARKER, protocol.STATE_INPUT_REQUIRED),
                (protocol.AUTH_REQUIRED_MARKER, protocol.STATE_AUTH_REQUIRED),
            ):
                if upper.startswith(marker):
                    return marker_state, stripped[len(marker):].strip()
        return state, reply

    @staticmethod
    def _task_error(code: int, message: str) -> dict:
        return {"__a2a_task_error__": {"code": code, "message": message}}

    @staticmethod
    def _is_task_error(value: Optional[dict]) -> bool:
        return isinstance(value, dict) and "__a2a_task_error__" in value

    def _current_task_result(
        self,
        task_id: str,
        context_id: str,
        created_iso: str,
        scope: tuple[str, str],
        peer: str,
    ) -> tuple[dict, None]:
        """Return the durable task when another live lease owns dispatch."""
        current = self.tasks.get(task_id, *scope, peer=peer) or {}
        return protocol.build_task(
            task_id,
            context_id,
            str(current.get("state") or protocol.STATE_WORKING),
            str(current.get("reply") or ""),
            created_at=str(current.get("created_iso") or created_iso),
        ), None

    def _record_task_outcome(
        self,
        *,
        task_id: str,
        context_id: str,
        peer: str,
        state: str,
        reply: str,
        started: float,
        agent: Optional[dict] = None,
        lease: Optional[dict] = None,
    ) -> tuple[str, str]:
        state, reply = self._normalize_terminal_reply(state, reply)
        payload = protocol.status_update(task_id, context_id, state, (reply or "")[:2000])
        if lease:
            completed, outbox = self.tasks.complete_with_lease(
                task_id,
                lease["owner"],
                int(lease["generation"]),
                state,
                reply,
                payload,
                *self._scope_for_agent(agent),
                peer=peer,
            )
        else:
            completed, outbox = self.tasks.complete_with_push_outbox(
                task_id,
                state,
                reply,
                payload,
                *self._scope_for_agent(agent),
                peer=peer,
            )
        if completed is None:
            # The task may have been canceled while a background profile was
            # still running, or its lease may have been superseded/orphaned.
            # Respect the already-terminal state and do not emit a conflicting
            # reply, push notification, or metric.
            rec = self.tasks.get(task_id)
            return (rec.get("state", state), rec.get("reply", "")) if rec else (state, reply)

        protocol.persist_message(context_id, "agent", reply, task_id)
        security.audit("outbound", peer, task_id, reply)
        if state in (
            protocol.STATE_COMPLETED,
            protocol.STATE_INPUT_REQUIRED,
            protocol.STATE_AUTH_REQUIRED,
        ):
            protocol.metrics.outbound_total += 1
            protocol.metrics.tasks_completed += 1
            protocol.metrics.record_latency(time.time() - started)
        else:
            protocol.metrics.tasks_failed += 1
        if outbox:
            claimed = self.tasks.claim_push_outbox(int(outbox["id"]))
            if claimed:
                self._deliver_push_outbox(claimed)
        return state, reply

    def _finalize_terminal_task(
        self,
        *,
        task_id: str,
        context_id: str,
        peer: str,
        state: str,
        reply: str = "",
        agent: Optional[dict] = None,
        deliver_now: bool = True,
    ) -> Optional[dict]:
        payload = protocol.status_update(task_id, context_id, state, (reply or "")[:2000])
        completed, outbox = self.tasks.complete_with_push_outbox(
            task_id,
            state,
            reply,
            payload,
            *self._scope_for_agent(agent),
            peer=peer,
        )
        if deliver_now and outbox:
            claimed = self.tasks.claim_push_outbox(int(outbox["id"]))
            if claimed:
                self._deliver_push_outbox(claimed)
        return completed

    def _forward_profile_task_background(
        self,
        agent: dict,
        peer: str,
        context_id: str,
        task_id: str,
        framed: str,
        started: float,
        lease: Optional[dict] = None,
    ) -> None:
        try:
            with _A2ALeaseKeeper(
                self.tasks,
                lease,
                agent_slug=self._scope_for_agent(agent)[0],
                tenant=self._scope_for_agent(agent)[1],
                peer=peer,
            ) as keeper:
                try:
                    try:
                        reply, state = self._forward_to_profile(agent, peer, context_id, framed, task_id=task_id, lease=lease)
                    except TypeError as exc:
                        if "unexpected keyword" not in str(exc):
                            raise
                        reply, state = self._forward_to_profile(agent, peer, context_id, framed)
                except Exception as exc:
                    reply, state = security.redact_outbound(f"Profile dispatch failed: {exc}"), protocol.STATE_FAILED
                if keeper.stale:
                    return
            self._record_task_outcome(
                task_id=task_id,
                context_id=context_id,
                peer=peer,
                state=state,
                reply=reply,
                started=started,
                agent=agent,
                lease=lease,
            )
        finally:
            self._release_profile_admission(agent, task_id)

    def _finalize_local_task_background(self, pending: dict) -> None:
        state, reply = self._await_reply(pending)
        self._finalize_task(pending, state, reply)

    def _inline_push_config_error(self, params: dict, peer: str) -> Optional[dict]:
        cfg = (params.get("configuration") or {}).get("taskPushNotificationConfig") or {}
        if not isinstance(cfg, dict):
            return None
        url = cfg.get("url") or (cfg.get("pushNotificationConfig") or {}).get("url") or ""
        if not url:
            return None
        try:
            security.select_push_peer_identity(peer)
        except security.A2ASecretFileError as exc:
            return self._task_error(protocol.ERR_INVALID_PARAMS, str(exc))
        return None

    # ── Inbound task handling ─────────────────────────────────────────────

    def _prepare_task(self, params: dict, peer: str, agent: Optional[dict] = None) -> tuple[Optional[dict], Optional[dict]]:
        """Validate, register, and dispatch an inbound message.

        Returns (terminal_task, None) when the task ends immediately
        (rejected / not ready), else (None, pending) where pending carries
        the future the caller must wait on. Runs on an HTTP worker thread.
        """
        agent = agent or self._agents[""]
        config_error = self._configuration_error(params)
        if config_error is not None:
            return config_error, None
        push_config_error = self._inline_push_config_error(params, peer)
        if push_config_error is not None:
            return push_config_error, None
        text = protocol.extract_text(params)
        requested_task_id = protocol.extract_task_id(params)
        message_context_id = protocol.extract_context_id(params)
        scope = self._scope_for_agent(agent)
        continuing = False
        existing_rec = None

        if requested_task_id:
            existing_rec = self.tasks.get(requested_task_id, *scope, peer=peer)
            if not existing_rec:
                return self._task_error(
                    protocol.ERR_TASK_NOT_FOUND,
                    f"task not found: {requested_task_id}",
                ), None
            if existing_rec.get("peer") != peer:
                return self._task_error(
                    protocol.ERR_TASK_NOT_FOUND,
                    f"task not found: {requested_task_id}",
                ), None
            if existing_rec["state"] not in protocol.ATTENTION_STATES:
                return self._task_error(
                    protocol.ERR_INVALID_PARAMS,
                    f"task {requested_task_id} is not awaiting input or auth",
                ), None
            if message_context_id and message_context_id != existing_rec["context_id"]:
                return self._task_error(
                    protocol.ERR_INVALID_PARAMS,
                    "message.contextId must match the continued task contextId",
                ), None
            task_id = existing_rec["task_id"]
            context_id = existing_rec["context_id"]
            continuing = True
        else:
            context_id = message_context_id or protocol.new_context_id()
            task_id = protocol.new_task_id()

        # Anti-loop ping-pong protection
        turn = self._turns.track(context_id)
        if turn > protocol.max_pingpong_turns():
            protocol.metrics.anti_loop_triggers += 1
            logger.warning("A2A: anti-loop triggered for context %s (turn %d > %d)",
                           context_id, turn, protocol.max_pingpong_turns())
            rec = existing_rec or self.tasks.create(task_id, context_id, peer, *scope)
            self._register_inline_push(task_id, params, peer=peer, agent=agent)
            reply = (
                f"Anti-loop protection: context {context_id} exceeded "
                f"{protocol.max_pingpong_turns()} turns. Start a new context or "
                f"increase A2A_MAX_PINGPONG_TURNS."
            )
            self._finalize_terminal_task(
                task_id=task_id,
                context_id=context_id,
                peer=peer,
                state=protocol.STATE_REJECTED,
                reply=reply,
                agent=agent,
            )
            return protocol.build_task(
                task_id, context_id, protocol.STATE_REJECTED, reply,
                created_at=rec["created_iso"],
            ), None

        if not text:
            rec = existing_rec or self.tasks.create(task_id, context_id, peer, *scope)
            self._register_inline_push(task_id, params, peer=peer, agent=agent)
            reply = "Empty task — nothing to do."
            self._finalize_terminal_task(
                task_id=task_id,
                context_id=context_id,
                peer=peer,
                state=protocol.STATE_REJECTED,
                reply=reply,
                agent=agent,
            )
            return protocol.build_task(
                task_id, context_id, protocol.STATE_REJECTED, reply, created_at=rec["created_iso"],
            ), None

        framed = security.wrap_inbound(peer, text)
        security.audit("inbound", peer, task_id, text)
        protocol.persist_message(context_id, "user", text, task_id)
        protocol.metrics.inbound_total += 1

        rec = existing_rec or self.tasks.create(task_id, context_id, peer, *scope)
        self._register_inline_push(task_id, params, peer=peer, agent=agent)

        if not agent.get("local", True):
            if not self._acquire_profile_admission(agent, task_id):
                if continuing:
                    return self._task_error(
                        protocol.ERR_RATE_LIMITED,
                        f"agent route {agent.get('slug') or 'profile'} is at its configured task capacity",
                    ), None
                reply = f"agent route {agent.get('slug') or 'profile'} is at its configured task capacity"
                self._finalize_terminal_task(
                    task_id=task_id,
                    context_id=context_id,
                    peer=peer,
                    state=protocol.STATE_REJECTED,
                    reply=reply,
                    agent=agent,
                )
                return protocol.build_task(
                    task_id,
                    context_id,
                    protocol.STATE_REJECTED,
                    reply,
                    created_at=rec["created_iso"],
                ), None
            if continuing:
                self.tasks.set_state(task_id, protocol.STATE_WORKING)
            background_started = False
            try:
                if self._return_immediately(params):
                    self.tasks.set_state(task_id, protocol.STATE_WORKING)
                    lease = self.tasks.acquire_lease(
                        task_id,
                        f"pid:{os.getpid()}:{threading.get_ident()}:{task_id}",
                        None,
                        *scope,
                        peer=peer,
                    )
                    if lease is None:
                        return self._current_task_result(task_id, context_id, rec["created_iso"], scope, peer)
                    started = time.time()
                    threading.Thread(
                        target=self._forward_profile_task_background,
                        args=(agent, peer, context_id, task_id, framed, started, lease),
                        name=f"a2a-forward-{agent.get('slug') or 'profile'}-{task_id[:8]}",
                        daemon=True,
                    ).start()
                    background_started = True
                    return protocol.build_task(
                        task_id,
                        context_id,
                        protocol.STATE_WORKING,
                        created_at=rec["created_iso"],
                    ), None
                lease = self.tasks.acquire_lease(
                    task_id,
                    f"pid:{os.getpid()}:{threading.get_ident()}:{task_id}",
                    None,
                    *scope,
                    peer=peer,
                )
                if lease is None:
                    return self._current_task_result(task_id, context_id, rec["created_iso"], scope, peer)
                started = time.time()
                try:
                    reply, state = self._forward_to_profile(agent, peer, context_id, framed, task_id=task_id, lease=lease)
                except TypeError as exc:
                    if "unexpected keyword" not in str(exc):
                        raise
                    reply, state = self._forward_to_profile(agent, peer, context_id, framed)
                state, reply = self._record_task_outcome(
                    task_id=task_id,
                    context_id=context_id,
                    peer=peer,
                    state=state,
                    reply=reply,
                    started=started,
                    agent=agent,
                    lease=lease,
                )
                return protocol.build_task(task_id, context_id, state, reply, created_at=rec["created_iso"]), None
            finally:
                if not background_started:
                    self._release_profile_admission(agent, task_id)

        if continuing:
            self.tasks.set_state(task_id, protocol.STATE_WORKING)

        if self._loop is None or self._message_handler is None:
            reply = "Agent gateway not ready to accept A2A tasks."
            self._finalize_terminal_task(
                task_id=task_id,
                context_id=context_id,
                peer=peer,
                state=protocol.STATE_FAILED,
                reply=reply,
                agent=agent,
            )
            protocol.metrics.tasks_failed += 1
            return protocol.build_task(
                task_id, context_id, protocol.STATE_FAILED,
                reply,
                created_at=rec["created_iso"],
            ), None

        # Reserve pending resolution before making the task cancelable as
        # WORKING. A concurrent cancellation can then resolve this exact
        # future, and duplicate continuations cannot overwrite it.
        fut = self._add_pending(task_id, context_id)
        if fut is None:
            return self._current_task_result(task_id, context_id, rec["created_iso"], scope, peer)

        try:
            self.tasks.set_state(task_id, protocol.STATE_WORKING)
            lease = self.tasks.acquire_lease(
                task_id,
                f"pid:{os.getpid()}:{threading.get_ident()}:{task_id}",
                None,
                *scope,
                peer=peer,
            )
        except Exception:
            self._pop_pending(task_id)
            raise
        if lease is None:
            self._pop_pending(task_id)
            return self._current_task_result(task_id, context_id, rec["created_iso"], scope, peer)

        event = MessageEvent(
            text=framed,
            message_type=MessageType.TEXT,
            source=self.build_source(
                chat_id=context_id,
                chat_name=f"a2a:{peer}",
                chat_type="dm",
                user_id=peer,
                user_name=peer,
            ),
            message_id=task_id,
        )

        try:
            # Cancellation and coroutine submission share the task-store lock
            # as their ordering boundary. If cancellation/expiry won first,
            # submit no agent work and remove the pending reservation. If this
            # admission wins, later cancellation is unambiguously post-launch.
            with self.tasks.lease_admission(
                str(lease["task_id"]),
                str(lease["owner"]),
                int(lease["generation"]),
                *scope,
                peer=peer,
            ) as admitted:
                if not admitted:
                    self._pop_pending(task_id)
                    return self._current_task_result(task_id, context_id, rec["created_iso"], scope, peer)
                asyncio.run_coroutine_threadsafe(self.handle_message(event), self._loop)
        except Exception as e:
            self._pop_pending(task_id)
            msg = security.redact_outbound(f"Dispatch failed: {e}")
            self._finalize_terminal_task(
                task_id=task_id,
                context_id=context_id,
                peer=peer,
                state=protocol.STATE_FAILED,
                reply=msg,
                agent=agent,
            )
            protocol.metrics.tasks_failed += 1
            return protocol.build_task(
                task_id, context_id, protocol.STATE_FAILED, msg,
                created_at=rec["created_iso"],
            ), None

        pending = {
            "task_id": task_id,
            "context_id": context_id,
            "peer": peer,
            "future": fut,
            "created_iso": rec["created_iso"],
            "started": time.time(),
            "agent": agent,
            "lease": lease,
        }
        if self._return_immediately(params):
            threading.Thread(
                target=self._finalize_local_task_background,
                args=(pending,),
                name=f"a2a-local-{task_id[:8]}",
                daemon=True,
            ).start()
            return protocol.build_task(
                task_id,
                context_id,
                protocol.STATE_WORKING,
                created_at=rec["created_iso"],
            ), None
        return None, pending

    def _profile_state_db(self, profile: str) -> Optional[str]:
        home = _profile_home(profile)
        if not home:
            return None
        return os.path.join(home, "state.db")

    def _lookup_forward_session(self, profile: str, title: str) -> str:
        db = self._profile_state_db(profile)
        if not db or not os.path.exists(db):
            return ""
        try:
            con = sqlite3.connect(db, timeout=5)
            row = con.execute(
                "SELECT id FROM sessions WHERE title = ? ORDER BY started_at DESC LIMIT 1",
                (title,),
            ).fetchone()
            con.close()
            return str(row[0]) if row else ""
        except Exception:
            logger.debug("A2A: could not lookup forwarded session", exc_info=True)
            return ""

    def _latest_a2a_session(self, profile: str, started_after: float) -> str:
        db = self._profile_state_db(profile)
        if not db or not os.path.exists(db):
            return ""
        try:
            con = sqlite3.connect(db, timeout=5)
            row = con.execute(
                "SELECT id FROM sessions WHERE source = 'a2a' AND started_at >= ? ORDER BY started_at DESC LIMIT 1",
                (started_after - 2.0,),
            ).fetchone()
            con.close()
            return str(row[0]) if row else ""
        except Exception:
            logger.debug("A2A: could not find latest forwarded session", exc_info=True)
            return ""

    def _title_forward_session(self, profile: str, session_id: str, title: str) -> None:
        db = self._profile_state_db(profile)
        if not db or not os.path.exists(db) or not session_id:
            return
        try:
            con = sqlite3.connect(db, timeout=5)
            con.execute("UPDATE sessions SET title = ? WHERE id = ?", (title, session_id))
            con.commit()
            con.close()
        except Exception:
            logger.debug("A2A: could not title forwarded session", exc_info=True)

    def _forward_to_profile(
        self,
        agent: dict,
        peer: str,
        context_id: str,
        framed_text: str,
        *,
        task_id: str = "",
        lease: Optional[dict] = None,
    ) -> tuple[str, str]:
        """Forward a routed A2A task to another local Hermes profile.

        First contact creates a normal ``source=a2a`` CLI session, records its
        session id, and titles it deterministically. Later turns resume by the
        concrete session id, not by a non-existent name. The public CLI boundary
        is preserved while giving A2A contexts stable multi-turn continuity.
        """
        profile = str(agent.get("profile") or agent.get("slug") or "").strip()
        slug = str(agent.get("slug") or profile or "agent")
        session_scope = str(agent.get("session_scope") or "context")
        session_key = _safe_context_slug(task_id if session_scope == "task" and task_id else context_id)
        session_title = f"a2a-{slug}-{session_key}"
        # ``hermes chat`` only reveals a newly-created session after its child
        # exits.  Task-scoped sessions therefore serialize per profile while
        # that identity is recorded and titled; otherwise two cold starts can
        # recover each other's most-recent session.  Distinct MTP profiles
        # retain their intended parallelism.
        lock_key = session_key if session_scope != "task" else "__task-session-creation__"
        key = (profile or "default", slug, session_key)
        timeout = int(agent.get("timeout") or _reply_timeout())

        lock_identity = key if session_scope != "task" else (profile or "default", "__task-session__", lock_key)
        lock = self._forward_lock(lock_identity)
        with _A2ALeaseKeeper(self.tasks, lease, agent_slug=slug, tenant=str(agent.get("tenant") or ""), peer=peer) as keeper:
            while not lock.acquire(timeout=0.1):
                if keeper.stale:
                    return "[task lease expired before profile dispatch]", protocol.STATE_FAILED
                if keeper.active and lease:
                    rec = self.tasks.get(
                        str(lease["task_id"]),
                        slug,
                        str(agent.get("tenant") or ""),
                        peer=peer,
                    )
                    if not rec or rec["state"] in protocol.TERMINAL_STATES:
                        return "[task canceled before profile dispatch]", protocol.STATE_FAILED
            try:
                # The lease can be superseded between the waiter's last
                # background heartbeat and lock acquisition. Re-attest the
                # exact owner/generation before launching profile work so a
                # stale waiter cannot duplicate external side effects.
                if keeper.active and not keeper.beat():
                    return "[task lease expired before profile dispatch]", protocol.STATE_FAILED
                return self._run_forward_to_profile_locked(
                    agent,
                    peer,
                    context_id,
                    framed_text,
                    task_id=task_id,
                    lease=lease,
                    keeper=keeper,
                    session_title=session_title,
                    key=key,
                    timeout=timeout,
                    profile=profile,
                )
            finally:
                lock.release()

    def _run_forward_to_profile_locked(
        self,
        agent: dict,
        peer: str,
        context_id: str,
        framed_text: str,
        *,
        task_id: str = "",
        lease: Optional[dict] = None,
        keeper: Optional[_A2ALeaseKeeper] = None,
        session_title: str,
        key: tuple[str, str, str],
        timeout: int,
        profile: str,
    ) -> tuple[str, str]:
            session_id = self._profile_sessions.get(key) or self._lookup_forward_session(profile, session_title)
            cmd = ["hermes", "chat", "-q", framed_text, "-Q", "--source", "a2a"]
            if session_id:
                cmd.extend(["--resume", session_id])

            env = os.environ.copy()
            home = _profile_home(profile)
            if home:
                env["HERMES_HOME"] = home
            env["HERMES_A2A_PEER"] = peer
            start = time.time()
            proc: Optional[subprocess.Popen] = None
            try:
                def launch() -> subprocess.Popen:
                    return subprocess.Popen(
                        cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=env,
                        stdin=subprocess.DEVNULL,
                    )

                if keeper and keeper.active and lease:
                    slug = str(agent.get("slug") or profile or "agent")
                    tenant = str(agent.get("tenant") or "")
                    with self.tasks.lease_admission(
                        str(lease["task_id"]),
                        str(lease["owner"]),
                        int(lease["generation"]),
                        slug,
                        tenant,
                        peer,
                    ) as admitted:
                        if not admitted:
                            return "[task lease expired before profile dispatch]", protocol.STATE_FAILED
                        proc = launch()
                        self._register_forward_process(task_id, proc)
                else:
                    proc = launch()
                    self._register_forward_process(task_id, proc)
            except Exception as e:
                return security.redact_outbound(f"Profile dispatch failed: {e}"), protocol.STATE_FAILED
            try:
                while True:
                    try:
                        stdout, stderr = proc.communicate(timeout=30)
                        break
                    except subprocess.TimeoutExpired:
                        if keeper and keeper.active and not keeper.beat():
                            proc.kill()
                            proc.communicate()
                            return "[task lease expired during profile dispatch]", protocol.STATE_FAILED
                        if time.time() - start >= timeout:
                            proc.kill()
                            proc.communicate()
                            return "[profile did not reply in time]", protocol.STATE_FAILED
            except Exception as e:
                return security.redact_outbound(f"Profile dispatch failed: {e}"), protocol.STATE_FAILED
            finally:
                self._unregister_forward_process(task_id, proc)
            if proc.returncode != 0:
                msg = (stderr or stdout or f"profile exited {proc.returncode}").strip()
                return security.redact_outbound(msg[-2000:]), protocol.STATE_FAILED
            if not session_id:
                session_id = self._latest_a2a_session(profile, start)
                if session_id:
                    self._profile_sessions[key] = session_id
                    self._title_forward_session(profile, session_id, session_title)
            return security.redact_outbound((stdout or "").strip()), protocol.STATE_COMPLETED

    def _finalize_task(self, pending: dict, state: str, reply: str) -> tuple[str, str]:
        """Record the outcome of a dispatched task. Returns (state, reply) after
        redaction and input-required detection."""
        task_id = pending["task_id"]
        context_id = pending["context_id"]
        peer = pending["peer"]
        self._pop_pending(task_id)

        return self._record_task_outcome(
            task_id=task_id,
            context_id=context_id,
            peer=peer,
            state=state,
            reply=reply,
            started=pending["started"],
            agent=pending.get("agent"),
            lease=pending.get("lease"),
        )

    def _await_reply(self, pending: dict, keepalive=None) -> tuple[str, str]:
        """Block until the task's future resolves (or times out).

        ``keepalive`` is an optional zero-arg callable invoked every
        _SSE_KEEPALIVE seconds while waiting (used by the SSE paths); if it
        raises, the client is gone and we stop waiting.
        """
        fut: Future = pending["future"]
        deadline = pending["started"] + _reply_timeout()
        lease = pending.get("lease") or None
        lease_interval = 30.0
        if lease:
            try:
                lease_interval = max(
                    0.1,
                    min(30.0, (float(lease["deadline"]) - float(lease["heartbeat_at"])) / 2.0),
                )
            except (KeyError, TypeError, ValueError):
                lease_interval = 30.0
        while True:
            wait_timeout = _SSE_KEEPALIVE if keepalive else max(0.0, deadline - time.time())
            if lease:
                wait_timeout = min(wait_timeout, lease_interval)
            try:
                return fut.result(timeout=wait_timeout)
            except FuturesTimeout:
                if lease:
                    ok = self.tasks.heartbeat_lease(
                        pending["task_id"],
                        lease["owner"],
                        int(lease["generation"]),
                        agent_slug=self._scope_for_agent(pending.get("agent"))[0],
                        tenant=self._scope_for_agent(pending.get("agent"))[1],
                        peer=pending.get("peer", ""),
                    )
                    if not ok:
                        return (protocol.STATE_FAILED, "[task lease expired before completion]")
                if time.time() >= deadline:
                    return (protocol.STATE_FAILED, "[agent did not reply in time]")
                if keepalive:
                    try:
                        keepalive()
                    except Exception:
                        return (protocol.STATE_FAILED, "[client disconnected]")
            except Exception:
                return (protocol.STATE_FAILED, "[agent did not reply in time]")

    def _rpc_message_send(self, req_id: Any, params: dict, peer: str, agent: Optional[dict] = None, v1_response: bool = False) -> dict:
        terminal, pending = self._prepare_task(params, peer, agent=agent)
        if terminal is not None:
            if self._is_task_error(terminal):
                err = terminal["__a2a_task_error__"]
                return protocol.jsonrpc_error(req_id, err["code"], err["message"])
            result = protocol.send_message_response(terminal) if v1_response else terminal
            return protocol.jsonrpc_result(req_id, result)
        if pending is None:
            return protocol.jsonrpc_error(req_id, protocol.ERR_INVALID_PARAMS, "task dispatch did not produce a pending task")
        state, reply = self._await_reply(pending)
        state, reply = self._finalize_task(pending, state, reply)
        task = protocol.build_task(
            pending["task_id"], pending["context_id"], state, reply,
            created_at=pending["created_iso"],
        )
        result = protocol.send_message_response(task) if v1_response else task
        return protocol.jsonrpc_result(req_id, result)

    # ── Streaming (SSE) ───────────────────────────────────────────────────

    @staticmethod
    def _sse_headers(handler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream")
        handler.send_header("Cache-Control", "no-cache")
        handler.end_headers()
        # v1.0: closing the stream signals the terminal state, so the socket
        # must actually close once we emit the done event.
        handler.close_connection = True

    @staticmethod
    def _sse_write(handler, chunk: str) -> None:
        handler.wfile.write(chunk.encode("utf-8"))
        handler.wfile.flush()

    def _emit_terminal(self, handler, task_id: str, context_id: str, state: str, reply: str,
                       req_id: Any = None) -> None:
        """Emit the final artifact/status events and close the stream (v1.0:
        closure signals terminal state, no ``final`` field).

        ``req_id`` is threaded into JSON-RPC-wrapped SSE frames per §9.4."""
        if reply and state == protocol.STATE_COMPLETED:
            self._sse_write(handler, protocol.sse_data(
                protocol.artifact_update(task_id, context_id, reply), req_id))
            self._sse_write(handler, protocol.sse_data(
                protocol.status_update(task_id, context_id, state), req_id))
        else:
            self._sse_write(handler, protocol.sse_data(
                protocol.status_update(task_id, context_id, state, reply), req_id))
        self._sse_write(handler, protocol.sse_done())

    def _rpc_message_stream(self, handler, req_id: Any, params: dict, peer: str, agent: Optional[dict] = None) -> None:
        """Handle message/stream as an SSE response of JSON-RPC-wrapped
        StreamResponse events (A2A v1.0 §9.4)."""
        protocol.metrics.streams_started += 1

        try:
            terminal, pending = self._prepare_task(params, peer, agent=agent)
            if self._is_task_error(terminal):
                err = (terminal or {}).get("__a2a_task_error__", {})
                handler._json(200, protocol.jsonrpc_error(req_id, err["code"], err["message"]))
                return

            self._sse_headers(handler)
            if terminal is not None:
                self._emit_terminal(
                    handler, terminal["id"], terminal["contextId"],
                    terminal["status"]["state"],
                    protocol.extract_text(terminal.get("status", {}).get("message", {}) or {}),
                    req_id=req_id,
                )
                return

            if pending is None:
                handler._json(200, protocol.jsonrpc_error(req_id, protocol.ERR_INVALID_PARAMS, "task was not dispatched"))
                return

            task_id, context_id = pending["task_id"], pending["context_id"]
            self._sse_write(handler, protocol.sse_data(protocol.stream_task(
                protocol.build_task(task_id, context_id, protocol.STATE_SUBMITTED, created_at=pending["created_iso"])),
                req_id))
            self._sse_write(handler, protocol.sse_data(
                protocol.status_update(task_id, context_id, protocol.STATE_WORKING), req_id))

            state, reply = self._await_reply(
                pending, keepalive=lambda: self._sse_write(handler, ": keepalive\n\n"))
            state, reply = self._finalize_task(pending, state, reply)
            self._emit_terminal(handler, task_id, context_id, state, reply, req_id=req_id)
        except (BrokenPipeError, ConnectionResetError):
            logger.debug("A2A: stream client disconnected")

    def _rpc_tasks_subscribe(self, handler, req_id: Any, params: dict, peer: str = "", agent: Optional[dict] = None) -> None:
        """Reconnect to an existing task's stream (v1.0 SubscribeToTask)."""
        task_id = str(params.get("taskId") or params.get("id") or "")
        rec = self.tasks.get(task_id, *self._scope_for_agent(agent), peer=peer)
        if not rec:
            handler._json(200, protocol.jsonrpc_error(
                req_id, protocol.ERR_TASK_NOT_FOUND, f"task not found: {task_id}"))
            return

        self._sse_headers(handler)
        try:
            fut = self.tasks.watch(task_id, *self._scope_for_agent(agent), peer=peer)
            if fut is None:
                self._sse_write(handler, protocol.sse_done())
                return
            deadline = time.time() + _reply_timeout()
            while True:
                try:
                    state, reply = fut.result(timeout=_SSE_KEEPALIVE)
                    break
                except FuturesTimeout:
                    if time.time() >= deadline:
                        state, reply = rec["state"], rec.get("reply", "")
                        break
                    self._sse_write(handler, ": keepalive\n\n")
            self._emit_terminal(handler, task_id, rec["context_id"], state, reply, req_id=req_id)
        except (BrokenPipeError, ConnectionResetError):
            logger.debug("A2A: subscribe client disconnected")

    # ── Task queries ──────────────────────────────────────────────────────

    def _rpc_tasks_get(self, req_id: Any, params: dict, peer: str = "", agent: Optional[dict] = None) -> dict:
        task_id = str(params.get("taskId") or params.get("id") or "")
        rec = self.tasks.get(task_id, *self._scope_for_agent(agent), peer=peer)
        if not rec:
            return protocol.jsonrpc_error(
                req_id, protocol.ERR_TASK_NOT_FOUND, f"task not found: {task_id}")
        history_len = params.get("historyLength")
        try:
            history_len = int(history_len) if history_len is not None else None
        except (TypeError, ValueError):
            history_len = None
        return protocol.jsonrpc_result(req_id, protocol.TaskStore.to_task(rec, history_length=history_len))

    def _rpc_tasks_list(self, req_id: Any, params: dict, peer: str = "", agent: Optional[dict] = None) -> dict:
        try:
            offset = int(params.get("pageToken") or 0)
        except (ValueError, TypeError):
            offset = 0
        try:
            page_size = int(params.get("pageSize") or 50)
        except (ValueError, TypeError):
            page_size = 50
        recs, next_offset, total = self.tasks.list(
            context_id=str(params.get("contextId") or ""),
            state=str(params.get("status") or params.get("state") or ""),
            page_size=page_size,
            offset=max(0, offset),
            agent_slug=self._scope_for_agent(agent)[0],
            tenant=self._scope_for_agent(agent)[1],
            peer=peer,
            with_total=True,
        )
        include_artifacts = bool(params.get("includeArtifacts", False))
        history_len = params.get("historyLength")
        try:
            history_len = int(history_len) if history_len is not None else None
        except (TypeError, ValueError):
            history_len = None
        return protocol.jsonrpc_result(req_id, {
            "tasks": [protocol.TaskStore.to_task(r, history_length=history_len, include_artifacts=include_artifacts) for r in recs],
            "nextPageToken": str(next_offset) if next_offset else "",
            "pageSize": max(1, min(page_size, 100)),
            "totalSize": total,
        })

    def _rpc_tasks_cancel(self, req_id: Any, params: dict, peer: str = "", agent: Optional[dict] = None) -> dict:
        task_id = str(params.get("taskId") or params.get("id") or "")
        rec = self.tasks.get(task_id, *self._scope_for_agent(agent), peer=peer)
        if not rec:
            return protocol.jsonrpc_error(
                req_id, protocol.ERR_TASK_NOT_FOUND, f"task not found: {task_id}")
        if rec["state"] in protocol.TERMINAL_STATES:
            return protocol.jsonrpc_error(
                req_id, protocol.ERR_TASK_NOT_CANCELABLE,
                f"task {task_id} already {rec['state']}")
        self._terminate_forward_process(task_id)
        self._finalize_terminal_task(
            task_id=task_id,
            context_id=rec["context_id"],
            peer=peer,
            state=protocol.STATE_CANCELED,
            reply="",
            agent=agent,
        )
        # A cancellation may race the short lease-admission block that launches
        # and registers the child.  Retrying after the terminal transition
        # catches that just-admitted process without releasing capacity early.
        self._terminate_forward_process(task_id)
        self._turns.reset(rec["context_id"])
        self._resolve_task(task_id, protocol.STATE_CANCELED, "")
        rec = self.tasks.get(task_id, *self._scope_for_agent(agent), peer=peer) or rec
        return protocol.jsonrpc_result(req_id, protocol.TaskStore.to_task(rec))

    # ── Push notifications ────────────────────────────────────────────────

    def _register_inline_push(self, task_id: str, params: dict, peer: str = "", agent: Optional[dict] = None) -> None:
        """v1.0: message/send can carry configuration.taskPushNotificationConfig."""
        cfg = (params.get("configuration") or {}).get("taskPushNotificationConfig") or {}
        if not isinstance(cfg, dict):
            return
        url = cfg.get("url") or (cfg.get("pushNotificationConfig") or {}).get("url") or ""
        if url:
            try:
                push_peer = security.select_push_peer_identity(peer)
            except security.A2ASecretFileError:
                logger.warning("A2A: inline push config ignored because push peer identity is ambiguous")
                return
            self.tasks.set_push_config(
                task_id,
                str(url),
                *self._scope_for_agent(agent),
                peer=peer,
                push_peer=push_peer,
            )

    def _rpc_push_config_create(self, req_id: Any, params: dict, peer: str = "", agent: Optional[dict] = None) -> dict:
        task_id = str(params.get("taskId") or "")
        cfg = params.get("pushNotificationConfig") or params.get("config") or {}
        url = str((cfg or {}).get("url") or "")
        if not task_id or not url:
            return protocol.jsonrpc_error(
                req_id, protocol.ERR_INVALID_PARAMS,
                "taskId and pushNotificationConfig.url required")
        try:
            push_peer = security.select_push_peer_identity(peer)
        except security.A2ASecretFileError as exc:
            return protocol.jsonrpc_error(req_id, protocol.ERR_INVALID_PARAMS, str(exc))
        stored = self.tasks.set_push_config(task_id, url, *self._scope_for_agent(agent), peer=peer, push_peer=push_peer)
        if stored is None:
            return protocol.jsonrpc_error(
                req_id, protocol.ERR_TASK_NOT_FOUND, f"task not found: {task_id}")
        return protocol.jsonrpc_result(req_id, stored)

    def _rpc_push_config_get(self, req_id: Any, params: dict, peer: str = "", agent: Optional[dict] = None) -> dict:
        """GetTaskPushNotificationConfig — retrieve a push config by task id."""
        task_id = str(params.get("taskId") or "")
        config_id = str(params.get("id") or params.get("configId") or "")
        if not task_id:
            return protocol.jsonrpc_error(
                req_id, protocol.ERR_INVALID_PARAMS, "taskId required")
        cfg = self.tasks.get_push_config(task_id, config_id, *self._scope_for_agent(agent), peer=peer)
        if cfg is None:
            return protocol.jsonrpc_error(
                req_id, protocol.ERR_TASK_NOT_FOUND,
                f"push config not found for task: {task_id}")
        return protocol.jsonrpc_result(req_id, cfg)

    def _rpc_push_config_list(self, req_id: Any, params: dict, peer: str = "", agent: Optional[dict] = None) -> dict:
        """ListTaskPushNotificationConfigs — list push configs for a task."""
        task_id = str(params.get("taskId") or "")
        if not task_id:
            return protocol.jsonrpc_error(
                req_id, protocol.ERR_INVALID_PARAMS, "taskId required")
        configs = self.tasks.list_push_configs(task_id, *self._scope_for_agent(agent), peer=peer)
        if configs is None:
            return protocol.jsonrpc_error(req_id, protocol.ERR_TASK_NOT_FOUND, f"task not found: {task_id}")
        return protocol.jsonrpc_result(req_id, {"configs": configs, "nextPageToken": ""})

    def _rpc_push_config_delete(self, req_id: Any, params: dict, peer: str = "", agent: Optional[dict] = None) -> dict:
        """DeleteTaskPushNotificationConfig — remove a push config."""
        task_id = str(params.get("taskId") or "")
        config_id = str(params.get("id") or params.get("configId") or "")
        if not task_id:
            return protocol.jsonrpc_error(
                req_id, protocol.ERR_INVALID_PARAMS, "taskId required")
        deleted = self.tasks.delete_push_config(task_id, config_id, *self._scope_for_agent(agent), peer=peer)
        if not deleted:
            return protocol.jsonrpc_error(
                req_id, protocol.ERR_TASK_NOT_FOUND,
                f"push config not found for task: {task_id}")
        return protocol.jsonrpc_result(req_id, {"deleted": True})

    def _send_push_notification(self, task_id: str, context_id: str, reply: str, state: str) -> None:
        """POST a v1.0 StreamResponse payload to the task's registered callback.

        Validates the callback URL to prevent SSRF — blocks internal/private
        addresses (169.254.x.x metadata, loopback, RFC1918 private ranges)
        unless we're in localhost-only mode (where internal access is expected).
        """
        # Push payload uses the StreamResponse format (same as streaming).
        payload = protocol.status_update(task_id, context_id, state, (reply or "")[:2000])

        outbox = self.tasks.create_push_outbox(task_id, payload)
        if not outbox:
            return
        claimed = self.tasks.claim_push_outbox(int(outbox["id"]))
        if claimed:
            self._deliver_push_outbox(claimed)

    @staticmethod
    def _safe_callback_label(url: str) -> str:
        try:
            parsed = urllib.parse.urlparse(url)
            host = parsed.hostname or ""
            port = f":{parsed.port}" if parsed.port else ""
            return f"{parsed.scheme}://{host}{port}{parsed.path or '/'}"
        except Exception:
            return "[invalid callback URL]"

    def drain_push_outbox(self, limit: int = 20) -> int:
        sent = 0
        for _ in range(max(1, int(limit or 20))):
            outbox = self.tasks.claim_next_push_outbox()
            if not outbox:
                break
            if self._deliver_push_outbox(outbox):
                sent += 1
        return sent

    def _deliver_push_outbox(self, outbox: dict) -> bool:
        task_id = str(outbox.get("task_id") or "")
        callback_url = str(outbox.get("config_url") or "")
        claim_owner = str(outbox.get("claim_owner") or "")
        if not callback_url:
            self.tasks.record_push_attempt(
                int(outbox["id"]), success=False, error="missing callback URL", claim_owner=claim_owner
            )
            protocol.metrics.push_failed += 1
            return False

        try:
            payload = json.loads(str(outbox.get("payload_json") or "{}"))
        except json.JSONDecodeError as e:
            self.tasks.record_push_attempt(
                int(outbox["id"]), success=False, error=f"invalid payload: {e}", claim_owner=claim_owner
            )
            protocol.metrics.push_failed += 1
            return False

        try:
            signature = security.sign_push_payload_for_peer(
                payload,
                str(outbox.get("push_peer") or outbox.get("peer") or ""),
            )
        except security.A2ASecretFileError as e:
            protocol.metrics.push_failed += 1
            logger.warning("A2A: push notification for task %s not sent — invalid secret file config: %s", task_id, e)
            self.tasks.record_push_attempt(
                int(outbox["id"]), success=False, error="invalid secret file config", claim_owner=claim_owner
            )
            return False
        headers = {"Content-Type": "application/json"}
        if signature:
            headers["X-A2A-Signature"] = signature
        elif security.peer_tokens_configured():
            self.tasks.record_push_attempt(
                int(outbox["id"]), success=False, error="missing push signature", claim_owner=claim_owner
            )
            protocol.metrics.push_failed += 1
            logger.warning("A2A: push notification for task %s not sent — no push signature configured", task_id)
            return False

        try:
            status = security.post_callback_json(callback_url, payload, headers, timeout=10)
            if 200 <= status < 300:
                self.tasks.record_push_attempt(int(outbox["id"]), success=True, claim_owner=claim_owner)
                protocol.metrics.push_sent += 1
                logger.debug("A2A: push notification sent for task %s", task_id)
                return True
            protocol.metrics.push_failed += 1
            self.tasks.record_push_attempt(
                int(outbox["id"]), success=False, error=f"HTTP {status}", claim_owner=claim_owner
            )
            logger.warning(
                "A2A: push notification for task %s got HTTP %d from %s",
                task_id, status, self._safe_callback_label(callback_url),
            )
        except Exception as e:
            protocol.metrics.push_failed += 1
            self.tasks.record_push_attempt(
                int(outbox["id"]), success=False, error=str(e), claim_owner=claim_owner
            )
            logger.warning(
                "A2A: push notification for task %s failed for %s: %s",
                task_id, self._safe_callback_label(callback_url), e,
            )
        return False

    # ── Sending (the agent's reply path) ──────────────────────────────────

    async def send(
        self,
        chat_id: str,
        content: str,
        reply_to: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """Fulfil the pending reply Future for this context.

        ``chat_id`` is the A2A context id we set as the source chat_id.  Normal
        gateway replies also carry the triggering A2A task id in ``reply_to``
        or ``metadata['reply_to_message_id']``; resolve that exact waiter so a
        canceled task's late reply cannot satisfy a newer task in the same
        context.  Synthetic sends without a reply anchor retain the context
        FIFO fallback.

        The gateway marks final user-visible replies with ``metadata['notify']``
        (see ``_mark_notify_metadata`` in gateway.platforms.base — this is the
        base adapter's documented reply marker, not an incidental field).
        Progress, status, and editable preview sends intentionally lack the
        marker; those must not satisfy the JSON-RPC caller.
        """
        message_id = str(int(time.time() * 1000))
        if not (metadata or {}).get("notify"):
            logger.debug("A2A: ignoring non-final send for context %s", chat_id)
            return SendResult(success=True, message_id=message_id)
        task_anchor = str(
            (metadata or {}).get("reply_to_message_id")
            or reply_to
            or ""
        )
        resolved = False
        if task_anchor:
            resolved = self._resolve_task(task_anchor, protocol.STATE_COMPLETED, content or "")
        else:
            resolved = self._resolve_oldest_for_context(
                chat_id,
                protocol.STATE_COMPLETED,
                content or "",
            )
        if not resolved:
            # No waiter (e.g. a late chunk or out-of-band send) — drop it.
            logger.debug(
                "A2A: send() for context %s task %s had no pending waiter",
                chat_id,
                task_anchor or "[unanchored]",
            )
        return SendResult(success=True, message_id=message_id)

    async def on_processing_complete(self, event: MessageEvent, outcome: ProcessingOutcome) -> None:
        """Resolve the task future when processing ends without a reply send.

        The success path resolves via send(); this hook catches failures,
        cancellations, and empty runs so the HTTP thread returns promptly
        instead of waiting out the reply timeout.
        """
        task_id = str(getattr(event, "message_id", "") or "")
        if not task_id:
            return
        if outcome == ProcessingOutcome.FAILURE:
            self._resolve_task(task_id, protocol.STATE_FAILED, "[agent processing failed]")
        elif outcome == ProcessingOutcome.CANCELLED:
            self._resolve_task(task_id, protocol.STATE_CANCELED, "")
        else:
            self._resolve_task(task_id, protocol.STATE_COMPLETED, "")

    async def send_typing(self, chat_id: str, metadata=None) -> None:
        return None

    async def get_chat_info(self, chat_id: str) -> Dict[str, Any]:
        return {"name": f"a2a:{chat_id}", "type": "dm"}
