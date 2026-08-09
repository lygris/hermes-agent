"""
A2A protocol helpers — Agent Card construction, JSON-RPC framing, task store,
and disk-backed conversation persistence.

Wire shape follows A2A Protocol v1.0 (JSON-RPC 2.0 binding over HTTP):
  - Agent Card served at GET /.well-known/agent-card.json (canonical v1.0; legacy agent.json also answers)
  - Tasks via POST {jsonrpc:"2.0", method:"message/send", params:{...}}
  - Streaming via ``message/stream`` → SSE; events are StreamResponse objects
    discriminated by member presence (``statusUpdate`` / ``artifactUpdate``),
    stream closure signals the terminal state (no ``final`` field in v1.0)
  - Task states / message roles are v1.0 SCREAMING_SNAKE_CASE enums
  - Parts are the v1.0 unified shape ({"text": ..., "mediaType": ...}),
    discriminated by member presence (no ``kind`` field)
  - Push notification configs carry ``configId`` + ``createdAt`` and can be
    passed inline in ``message/send`` via configuration.taskPushNotificationConfig

We deliberately implement the subset of A2A needed for text task exchange with
stdlib only (no a2a-sdk). ``extract_text`` stays tolerant of v0.3 peers.
"""

from __future__ import annotations

import json
import copy
import os
import sqlite3
import threading
import time
import uuid
from collections import OrderedDict, defaultdict, deque
from concurrent.futures import Future
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, List, Optional

PROTOCOL_VERSION = "1.0"

# A2A v1.0 task lifecycle states.
STATE_SUBMITTED = "TASK_STATE_SUBMITTED"
STATE_WORKING = "TASK_STATE_WORKING"
STATE_INPUT_REQUIRED = "TASK_STATE_INPUT_REQUIRED"
STATE_AUTH_REQUIRED = "TASK_STATE_AUTH_REQUIRED"
STATE_COMPLETED = "TASK_STATE_COMPLETED"
STATE_FAILED = "TASK_STATE_FAILED"
STATE_CANCELED = "TASK_STATE_CANCELED"
STATE_REJECTED = "TASK_STATE_REJECTED"

TERMINAL_STATES = frozenset({STATE_COMPLETED, STATE_FAILED, STATE_CANCELED, STATE_REJECTED})
ATTENTION_STATES = frozenset({STATE_INPUT_REQUIRED, STATE_AUTH_REQUIRED})
ORPHANABLE_STATES = frozenset({STATE_SUBMITTED, STATE_WORKING})
ROOT_SCOPE_SENTINEL = "__a2a_root_scope__"

# A2A v1.0 message roles.
ROLE_USER = "ROLE_USER"
ROLE_AGENT = "ROLE_AGENT"

# The agent starts its reply with this marker when it needs clarification from
# the peer before it can complete the task; the adapter maps such replies to
# TASK_STATE_INPUT_REQUIRED (marker stripped, text in status.message).
INPUT_REQUIRED_MARKER = "[INPUT_REQUIRED]"

# The agent starts its reply with this marker when the peer must authenticate or
# grant access before work can continue; the adapter maps it to
# TASK_STATE_AUTH_REQUIRED (marker stripped, text in status.message).
AUTH_REQUIRED_MARKER = "[AUTH_REQUIRED]"

# JSON-RPC / A2A error codes.
# -32001..-32003 are A2A spec-defined and used only with their spec semantics.
# Custom errors live at -32050..-32059 (JSON-RPC implementation-defined server
# error space, clear of the A2A-reserved block).
ERR_PARSE = -32700
ERR_INVALID_PARAMS = -32602
ERR_METHOD_NOT_FOUND = -32601
ERR_TASK_NOT_FOUND = -32001        # A2A spec: TaskNotFoundError
ERR_TASK_NOT_CANCELABLE = -32002   # A2A spec: TaskNotCancelableError
ERR_PUSH_NOT_SUPPORTED = -32003    # A2A spec: PushNotificationNotSupportedError
ERR_UNAUTHORIZED = -32050
ERR_RATE_LIMITED = -32051
ERR_UNTRUSTED_PEER = -32052

# Maximum turns an A2A conversation can have before anti-loop kicks in.
# Default 5, configurable via A2A_MAX_PINGPONG_TURNS env (max 20).
_DEFAULT_MAX_PINGPONG = 5
_HARD_MAX_PINGPONG = 20


def max_pingpong_turns() -> int:
    try:
        v = int(os.getenv("A2A_MAX_PINGPONG_TURNS", str(_DEFAULT_MAX_PINGPONG)))
        return max(1, min(v, _HARD_MAX_PINGPONG))
    except (ValueError, TypeError):
        return _DEFAULT_MAX_PINGPONG


def now_iso() -> str:
    """ISO 8601 UTC timestamp with millisecond precision (A2A v1.0)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# --------------------------------------------------------------------------
# Agent Card (v1.0)
# --------------------------------------------------------------------------

def build_agent_card(
    *,
    name: str,
    url: str,
    description: str,
    skills: Optional[list[dict]] = None,
    streaming: bool = False,
    push_notifications: bool = False,
    auth_required: bool = False,
    tenant: str = "",
) -> dict:
    """Construct an A2A v1.0 Agent Card document.

    ``tenant`` is the optional v1.0 multi-tenancy routing key advertised on
    AgentInterface. When present, clients MUST echo it in request params.
    """
    iface: dict[str, Any] = {
        "url": url,
        "protocolBinding": "JSONRPC",
        "protocolVersion": PROTOCOL_VERSION,
    }
    if tenant:
        iface["tenant"] = tenant

    card: dict[str, Any] = {
        "name": name,
        "description": description,
        "url": url,  # convenience for pre-1.0 clients; canonical is supportedInterfaces
        "version": "1.0.0",
        "provider": {
            "organization": os.getenv("A2A_PROVIDER_ORG", "Hermes Agent"),
            "url": os.getenv("A2A_PROVIDER_URL", "") or url,
        },
        "supportedInterfaces": [iface],
        "capabilities": {
            "streaming": streaming,
            "pushNotifications": push_notifications,
            "stateTransitionHistory": False,
            "extendedAgentCard": False,
        },
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": skills or [],
    }
    if auth_required:
        card["securitySchemes"] = {
            "bearer": {"type": "http", "scheme": "bearer"}
        }
        card["security"] = [{"bearer": []}]
    return card


def skills_from_toolsets(toolsets: "list[str] | dict[str, list[str]] | None") -> list[dict]:
    """Derive A2A skill descriptors from the agent's toolsets.

    Accepts either a plain list of toolset names, or a mapping of toolset name
    → tool names (built from the live tool registry for dynamic Agent Cards —
    tool names become tags so peers can match tasks to us).
    """
    skills = []
    if isinstance(toolsets, dict):
        for ts_name in sorted(toolsets.keys()):
            tool_names = [str(t) for t in (toolsets[ts_name] or [])]
            skills.append({
                "id": f"toolset.{ts_name}",
                "name": ts_name,
                "description": f"Hermes '{ts_name}' capabilities",
                "tags": [ts_name] + tool_names[:10],
            })
    else:
        for ts in sorted(set(toolsets or [])):
            skills.append({
                "id": f"toolset.{ts}",
                "name": ts,
                "description": f"Hermes '{ts}' capabilities",
                "tags": [ts],
            })
    if not skills:
        skills.append({
            "id": "general",
            "name": "general",
            "description": "General-purpose conversational agent",
            "tags": ["general"],
        })
    return skills


# --------------------------------------------------------------------------
# JSON-RPC framing
# --------------------------------------------------------------------------

def jsonrpc_result(req_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def jsonrpc_error(req_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def send_message_response(payload: dict) -> dict:
    """A2A v1.0 SendMessageResponse oneof wrapper.

    The JSON-RPC ``SendMessage`` result is not a bare Task/Message; it is a
    wrapper containing exactly one of ``task`` or ``message``. Legacy methods
    still return bare payloads for compatibility.
    """
    if isinstance(payload, dict) and payload.get("status") and payload.get("id"):
        return {"task": payload}
    return {"message": payload}


def unwrap_send_message_response(result: Any) -> Any:
    """Return the Task/Message inside a v1.0 response, or pass legacy through."""
    if isinstance(result, dict):
        if isinstance(result.get("task"), dict):
            return result["task"]
        if isinstance(result.get("message"), dict):
            return result["message"]
    return result


def stream_task(task: dict) -> dict:
    """v1.0 StreamResponse with a task member."""
    return {"task": task}


def stream_message(message: dict) -> dict:
    """v1.0 StreamResponse with a message member."""
    return {"message": message}


def new_task_id() -> str:
    return "task-" + uuid.uuid4().hex[:16]


def new_context_id() -> str:
    return "ctx-" + uuid.uuid4().hex[:16]


def text_part(text: str) -> dict:
    """Build a v1.0 text Part (member-presence discriminated, no ``kind``)."""
    return {"text": text, "mediaType": "text/plain"}


def file_part(url: str = "", raw: str = "", filename: str = "",
              media_type: str = "application/octet-stream") -> dict:
    """Build a v1.0 file Part.

    Either ``url`` (file reference) or ``raw`` (base64-encoded bytes) must be
    provided. Discrimination is by member presence — no ``kind`` field.
    """
    part: dict[str, Any] = {"mediaType": media_type}
    if filename:
        part["filename"] = filename
    if url:
        part["url"] = url
    elif raw:
        part["raw"] = raw
    return part


def data_part(data: Any, media_type: str = "application/json") -> dict:
    """Build a v1.0 data Part (structured data, no ``kind`` field)."""
    return {"data": data, "mediaType": media_type}


def text_message(role: str, text: str, context_id: str = "") -> dict:
    """Build an A2A v1.0 Message with a single text Part."""
    msg: dict[str, Any] = {
        "role": role,  # ROLE_USER | ROLE_AGENT
        "parts": [text_part(text)],
        "messageId": uuid.uuid4().hex,
    }
    if context_id:
        msg["contextId"] = context_id
    return msg


def message_with_parts(role: str, parts: list[dict], context_id: str = "") -> dict:
    """Build an A2A v1.0 Message with arbitrary Parts (text, file, data)."""
    msg: dict[str, Any] = {
        "role": role,
        "parts": parts,
        "messageId": uuid.uuid4().hex,
    }
    if context_id:
        msg["contextId"] = context_id
    return msg


def extract_text(message_or_params: dict) -> str:
    """Pull concatenated text from an A2A Message / Task-result / params payload.

    v1.0 Parts carry a ``text`` member directly; v0.3 used ``kind: "text"``
    and some pre-0.3 peers used ``type``. All three shapes put the payload in
    ``part["text"]``, so presence of a string ``text`` member is the test.

    File and data Parts are rendered into the text stream so the agent sees
    them: file Parts with a URL include the URL and filename; data Parts
    include their JSON-serialised content. Raw (base64) file Parts are noted
    but not decoded (the agent can't act on binary inline).
    """
    msg = message_or_params.get("message", message_or_params)
    parts = msg.get("parts", []) if isinstance(msg, dict) else []
    chunks = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        # v1.0 text part (member-presence discrimination)
        txt = part.get("text")
        if isinstance(txt, str):
            chunks.append(txt)
            continue
        # v0.3 compatibility: kind == "text"
        if part.get("kind") == "text" and isinstance(part.get("text"), str):
            chunks.append(part["text"])
            continue
        # v1.0 file part with URL
        url = part.get("url")
        if isinstance(url, str) and url:
            fname = part.get("filename") or part.get("name") or ""
            mtype = part.get("mediaType") or part.get("mimeType") or ""
            label = f"[file: {fname}]" if fname else "[file]"
            chunks.append(f"{label} {url}" + (f" ({mtype})" if mtype else ""))
            continue
        # v0.3 file part with nested file.fileWithUri
        v03_file = part.get("file")
        if isinstance(v03_file, dict) and isinstance(v03_file.get("fileWithUri"), str):
            uri = v03_file["fileWithUri"]
            fname = v03_file.get("name") or ""
            mtype = v03_file.get("mimeType") or ""
            label = f"[file: {fname}]" if fname else "[file]"
            chunks.append(f"{label} {uri}" + (f" ({mtype})" if mtype else ""))
            continue
        # v1.0 file part with raw bytes (base64) — note but don't decode
        if isinstance(part.get("raw"), str):
            fname = part.get("filename") or ""
            mtype = part.get("mediaType") or ""
            label = f"[file: {fname}]" if fname else "[file]"
            size_note = f"{len(part['raw'])} bytes base64-encoded"
            chunks.append(f"{label} {size_note}" + (f" ({mtype})" if mtype else ""))
            continue
        # v1.0 data part — include JSON content
        data = part.get("data")
        if data is not None:
            try:
                rendered = json.dumps(data, ensure_ascii=False, default=str)
            except (TypeError, ValueError):
                rendered = str(data)
            mtype = part.get("mediaType") or "application/json"
            chunks.append(f"[data ({mtype})]\n{rendered}")
            continue
        # v0.3 data part: kind == "data"
        if part.get("kind") == "data" and part.get("data") is not None:
            try:
                rendered = json.dumps(part["data"], ensure_ascii=False, default=str)
            except (TypeError, ValueError):
                rendered = str(part["data"])
            chunks.append(f"[data]\n{rendered}")
            continue
    return "\n".join(chunks).strip()


def extract_context_id(params: dict) -> str:
    """v1.0 puts contextId inside the Message; tolerate legacy top-level."""
    msg = params.get("message") or {}
    ctx = ""
    if isinstance(msg, dict):
        ctx = str(msg.get("contextId") or "")
    return ctx or str(params.get("contextId") or "")


def extract_task_id(params: dict) -> str:
    """v1.0 continuations put taskId inside the Message; tolerate top-level."""
    msg = params.get("message") or {}
    task_id = ""
    if isinstance(msg, dict):
        task_id = str(msg.get("taskId") or msg.get("task_id") or "")
    return task_id or str(params.get("taskId") or params.get("id") or "")


def build_task(
    task_id: str,
    context_id: str,
    state: str,
    agent_text: str = "",
    *,
    created_at: str = "",
) -> dict:
    """Build an A2A v1.0 Task object for a message/send result.

    ``created_at`` is accepted for call-site compatibility but not serialized —
    the A2A v1.0 ``Task`` proto (``lf.a2a.v1.Task``) has no ``createdAt`` or
    ``lastModified`` field.  Strict ProtoJSON parsers (e.g. a2a-sdk 1.1.0)
    reject unknown fields, so we must not include them.  The spec's §5.6.1
    timestamp-format example mentions them but they are not in the proto.
    """
    now = now_iso()
    status: dict[str, Any] = {"state": state, "timestamp": now}
    task: dict[str, Any] = {
        "id": task_id,
        "contextId": context_id,
        "status": status,
    }
    if agent_text:
        status["message"] = text_message(ROLE_AGENT, agent_text, context_id)
        if state == STATE_COMPLETED:
            task["artifacts"] = [{
                "artifactId": uuid.uuid4().hex,
                "parts": [text_part(agent_text)],
            }]
    return task


# --------------------------------------------------------------------------
# Streaming (v1.0 StreamResponse events)
# --------------------------------------------------------------------------

def status_update(task_id: str, context_id: str, state: str, text: str = "") -> dict:
    """v1.0 StreamResponse with a statusUpdate member."""
    status: dict[str, Any] = {"state": state, "timestamp": now_iso()}
    if text:
        status["message"] = text_message(ROLE_AGENT, text, context_id)
    return {"statusUpdate": {"taskId": task_id, "contextId": context_id, "status": status}}


def artifact_update(task_id: str, context_id: str, text: str) -> dict:
    """v1.0 StreamResponse with an artifactUpdate member."""
    return {
        "artifactUpdate": {
            "taskId": task_id,
            "contextId": context_id,
            "artifact": {
                "artifactId": uuid.uuid4().hex,
                "parts": [text_part(text)],
            },
        }
    }


def sse_data(payload: dict, req_id: Any = None) -> str:
    """Encode one StreamResponse as a JSON-RPC-wrapped SSE data frame.

    A2A v1.0 §9.4 requires each SSE frame to be a full JSON-RPC response:
    ``{"jsonrpc":"2.0","id":<req_id>,"result":{StreamResponse}}``.  Emitting a
    bare StreamResponse (the REST binding shape) breaks JSON-RPC clients that
    expect the envelope, including the official a2a-sdk.
    """
    if req_id is not None:
        envelope = jsonrpc_result(req_id, payload)
    else:
        envelope = payload  # legacy/fallback — no envelope
    return f"data: {json.dumps(envelope, ensure_ascii=False)}\n\n"


def sse_done() -> str:
    """SSE stream-closure marker — a comment, not a parseable data frame.

    A2A v1.0 signals terminal state by closing the stream.  Emitting
    ``data: {}`` causes JSON-RPC clients to try parsing an empty response and
    fail.  An SSE comment line (``: done``) is ignored by all SSE parsers.
    """
    return ": done\n\n"


# --------------------------------------------------------------------------
# Anti-loop ping-pong protection (per-adapter instance)
# --------------------------------------------------------------------------

class TurnTracker:
    """Counts inbound turns per context_id to stop infinite agent↔agent loops.

    A "turn" is one inbound message/send from a peer. When the count exceeds
    max_pingpong_turns(), the adapter rejects further messages for that context.
    """

    _TTL = 3600  # prune contexts idle longer than 1 hour

    def __init__(self) -> None:
        self._counts: dict[str, int] = defaultdict(int)
        self._timestamps: dict[str, float] = {}
        self._lock = threading.Lock()

    def track(self, context_id: str) -> int:
        """Increment and return the turn count; prunes stale contexts."""
        with self._lock:
            now = time.time()
            stale = [cid for cid, ts in self._timestamps.items() if now - ts > self._TTL]
            for cid in stale:
                self._counts.pop(cid, None)
                self._timestamps.pop(cid, None)
            self._counts[context_id] += 1
            self._timestamps[context_id] = now
            return self._counts[context_id]

    def reset(self, context_id: str) -> None:
        """Reset turn count for a context (e.g. after explicit cancel)."""
        with self._lock:
            self._counts.pop(context_id, None)
            self._timestamps.pop(context_id, None)


# --------------------------------------------------------------------------
# Rate limiting (sliding window per authenticated peer identity)
# --------------------------------------------------------------------------

_RATE_LIMIT_DEFAULT = 60  # requests per minute
_RATE_WINDOW = 60.0  # seconds


def _rate_limit_per_minute() -> int:
    try:
        return max(1, int(os.getenv("A2A_RATE_LIMIT", str(_RATE_LIMIT_DEFAULT))))
    except (ValueError, TypeError):
        return _RATE_LIMIT_DEFAULT


class RateLimiter:
    """Sliding-window request limiter, one bucket per authenticated identity."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, identity: str) -> bool:
        with self._lock:
            limit = _rate_limit_per_minute()
            now = time.time()
            bucket = self._buckets[identity]
            while bucket and now - bucket[0] > _RATE_WINDOW:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True


# --------------------------------------------------------------------------
# Metrics collection
# --------------------------------------------------------------------------

# Module-level singleton shared by the inbound adapter and the outbound client
# tools so /metrics and a2a_list report both directions. Not persisted.
class Metrics:
    """Simple counters for A2A operations."""

    def __init__(self) -> None:
        self.inbound_total = 0
        self.outbound_total = 0
        self.streams_started = 0
        self.push_sent = 0
        self.push_failed = 0
        self.tasks_completed = 0
        self.tasks_failed = 0
        self.anti_loop_triggers = 0
        self.rate_limit_triggers = 0
        self._start_time = time.time()
        # Rolling latency tracking (last 100 completed inbound tasks)
        self._latencies: deque[float] = deque(maxlen=100)

    def record_latency(self, seconds: float) -> None:
        self._latencies.append(seconds)

    def avg_latency(self) -> float:
        if not self._latencies:
            return 0.0
        return sum(self._latencies) / len(self._latencies)

    def snapshot(self) -> dict[str, Any]:
        uptime = time.time() - self._start_time
        return {
            "uptime_seconds": round(uptime, 1),
            "inbound_total": self.inbound_total,
            "outbound_total": self.outbound_total,
            "streams_started": self.streams_started,
            "push_sent": self.push_sent,
            "push_failed": self.push_failed,
            "tasks_completed": self.tasks_completed,
            "tasks_failed": self.tasks_failed,
            "anti_loop_triggers": self.anti_loop_triggers,
            "rate_limit_triggers": self.rate_limit_triggers,
            "avg_latency_ms": round(self.avg_latency() * 1000, 1),
        }


metrics = Metrics()


# --------------------------------------------------------------------------
# Task store — pending AND completed tasks (queryable via tasks/get, tasks/list)
# --------------------------------------------------------------------------

class TaskStore:
    """SQLite-backed store of A2A tasks, kept after completion for tasks/get.

    Records carry the routed agent slug and tenant. All read/write helpers accept
    optional scope values and return not-found when the task exists but is not
    visible in that scope, satisfying the spec's authorization scoping rule.
    """

    _MAX_TERMINAL = 500
    _SCHEMA_VERSION = 2
    _PUSH_RETRY_BASE_DELAY_SECONDS = 2.0
    _PUSH_RETRY_MAX_DELAY_SECONDS = 300.0
    _PUSH_RETRY_EXPONENT_CAP = 9
    _PUSH_RETRY_MIN_HORIZON_SECONDS = 15 * 60
    _PUSH_RETRY_MAX_HORIZON_SECONDS = 24 * 60 * 60
    _PUSH_CLAIM_TTL = 90.0
    _LEASE_TTL = 90
    _PUSH_MAX_ATTEMPTS = 11

    @classmethod
    def _push_retry_delay(cls, attempts: int) -> float:
        return min(
            cls._PUSH_RETRY_MAX_DELAY_SECONDS,
            cls._PUSH_RETRY_BASE_DELAY_SECONDS ** min(max(0, int(attempts)), cls._PUSH_RETRY_EXPONENT_CAP),
        )

    @classmethod
    def _push_attempts_for_horizon(cls, horizon_seconds: float) -> int:
        elapsed = 0.0
        attempts = 1  # first delivery attempt is immediate at enqueue time
        while elapsed < horizon_seconds:
            elapsed += cls._push_retry_delay(attempts)
            attempts += 1
        return attempts

    @classmethod
    def _validated_push_retry_horizon(cls, value: float | int | str | None = None) -> float:
        try:
            requested = float(value) if value is not None else cls._PUSH_RETRY_MIN_HORIZON_SECONDS
        except (TypeError, ValueError):
            requested = cls._PUSH_RETRY_MIN_HORIZON_SECONDS
        return min(
            cls._PUSH_RETRY_MAX_HORIZON_SECONDS,
            max(cls._PUSH_RETRY_MIN_HORIZON_SECONDS, requested),
        )

    @classmethod
    def push_retry_horizon_seconds(cls, max_attempts: int | None = None) -> float:
        attempts = cls._PUSH_MAX_ATTEMPTS if max_attempts is None else max(1, int(max_attempts))
        return sum(cls._push_retry_delay(attempt) for attempt in range(1, attempts))

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        push_retry_min_horizon_seconds: float | int | str | None = None,
    ) -> None:
        self._tasks: "OrderedDict[tuple[str, str, str, str], dict[str, Any]]" = OrderedDict()
        self._watchers: dict[tuple[str, str, str, str], list[Future]] = {}
        self._lock = threading.RLock()
        self._db_path = Path(path) if path is not None else self._default_db_path()
        self._push_retry_min_horizon_seconds = self._validated_push_retry_horizon(push_retry_min_horizon_seconds)
        self._push_max_attempts = self._push_attempts_for_horizon(self._push_retry_min_horizon_seconds)
        self._init_db()
        self._load_tasks()

    @staticmethod
    def _default_db_path() -> Path:
        configured = os.getenv("A2A_TASK_STORE_PATH", "").strip()
        if configured:
            return Path(os.path.expanduser(configured))
        try:
            from hermes_constants import get_hermes_home
            base = Path(get_hermes_home())
        except Exception:
            base = Path(os.path.expanduser("~/.hermes"))
        return base / "a2a_tasks.sqlite3"

    def _connect(self) -> sqlite3.Connection:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(self._db_path, timeout=30)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.row_factory = sqlite3.Row
        return con

    def _init_db(self) -> None:
        with self._connect() as con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS a2a_tasks (
                    task_id TEXT NOT NULL,
                    context_id TEXT NOT NULL,
                    peer TEXT NOT NULL DEFAULT '',
                    agent_slug TEXT NOT NULL DEFAULT '',
                    tenant TEXT NOT NULL DEFAULT '',
                    state TEXT NOT NULL,
                    reply TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    created_iso TEXT NOT NULL DEFAULT '',
                    completed_at REAL,
                    push_url TEXT NOT NULL DEFAULT '',
                    push_peer TEXT NOT NULL DEFAULT '',
                    push_config_id TEXT NOT NULL DEFAULT '',
                    push_config_version INTEGER NOT NULL DEFAULT 0,
                    lease_owner TEXT NOT NULL DEFAULT '',
                    lease_generation INTEGER NOT NULL DEFAULT 0,
                    lease_heartbeat_at REAL,
                    lease_deadline REAL,
                    PRIMARY KEY (task_id, agent_slug, tenant, peer)
                )
                """
            )
            self._migrate_primary_key_if_needed(con)
            columns = {row[1] for row in con.execute("PRAGMA table_info(a2a_tasks)")}
            migrations = {
                "peer": "ALTER TABLE a2a_tasks ADD COLUMN peer TEXT NOT NULL DEFAULT ''",
                "agent_slug": "ALTER TABLE a2a_tasks ADD COLUMN agent_slug TEXT NOT NULL DEFAULT ''",
                "tenant": "ALTER TABLE a2a_tasks ADD COLUMN tenant TEXT NOT NULL DEFAULT ''",
                "reply": "ALTER TABLE a2a_tasks ADD COLUMN reply TEXT NOT NULL DEFAULT ''",
                "created_iso": "ALTER TABLE a2a_tasks ADD COLUMN created_iso TEXT NOT NULL DEFAULT ''",
                "completed_at": "ALTER TABLE a2a_tasks ADD COLUMN completed_at REAL",
                "push_url": "ALTER TABLE a2a_tasks ADD COLUMN push_url TEXT NOT NULL DEFAULT ''",
                "push_peer": "ALTER TABLE a2a_tasks ADD COLUMN push_peer TEXT NOT NULL DEFAULT ''",
                "push_config_id": "ALTER TABLE a2a_tasks ADD COLUMN push_config_id TEXT NOT NULL DEFAULT ''",
                "push_config_version": "ALTER TABLE a2a_tasks ADD COLUMN push_config_version INTEGER NOT NULL DEFAULT 0",
                "lease_owner": "ALTER TABLE a2a_tasks ADD COLUMN lease_owner TEXT NOT NULL DEFAULT ''",
                "lease_generation": "ALTER TABLE a2a_tasks ADD COLUMN lease_generation INTEGER NOT NULL DEFAULT 0",
                "lease_heartbeat_at": "ALTER TABLE a2a_tasks ADD COLUMN lease_heartbeat_at REAL",
                "lease_deadline": "ALTER TABLE a2a_tasks ADD COLUMN lease_deadline REAL",
            }
            for name, sql in migrations.items():
                if name not in columns:
                    con.execute(sql)
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS a2a_push_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL,
                    context_id TEXT NOT NULL,
                    peer TEXT NOT NULL DEFAULT '',
                    agent_slug TEXT NOT NULL DEFAULT '',
                    tenant TEXT NOT NULL DEFAULT '',
                    config_id TEXT NOT NULL,
                    config_url TEXT NOT NULL,
                    config_version INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    delivery_state TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at REAL NOT NULL,
                    last_attempt_at REAL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    last_error TEXT NOT NULL DEFAULT '',
                    push_peer TEXT NOT NULL DEFAULT '',
                    claim_owner TEXT NOT NULL DEFAULT '',
                    claim_deadline REAL,
                    UNIQUE(task_id, agent_slug, tenant, peer, config_id, config_version)
                )
                """
            )
            outbox_columns = {row[1] for row in con.execute("PRAGMA table_info(a2a_push_outbox)")}
            outbox_migrations = {
                "push_peer": "ALTER TABLE a2a_push_outbox ADD COLUMN push_peer TEXT NOT NULL DEFAULT ''",
                "claim_owner": "ALTER TABLE a2a_push_outbox ADD COLUMN claim_owner TEXT NOT NULL DEFAULT ''",
                "claim_deadline": "ALTER TABLE a2a_push_outbox ADD COLUMN claim_deadline REAL",
            }
            for name, sql in outbox_migrations.items():
                if name not in outbox_columns:
                    con.execute(sql)
            con.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_a2a_tasks_scope
                    ON a2a_tasks(agent_slug, tenant, peer);
                CREATE INDEX IF NOT EXISTS idx_a2a_tasks_context
                    ON a2a_tasks(context_id);
                CREATE INDEX IF NOT EXISTS idx_a2a_tasks_state_created
                    ON a2a_tasks(state, created_at);
                CREATE INDEX IF NOT EXISTS idx_a2a_tasks_lease_deadline
                    ON a2a_tasks(state, lease_deadline);
                CREATE INDEX IF NOT EXISTS idx_a2a_push_outbox_due
                    ON a2a_push_outbox(delivery_state, next_attempt_at, attempts);
                CREATE INDEX IF NOT EXISTS idx_a2a_push_outbox_claim
                    ON a2a_push_outbox(delivery_state, claim_deadline);
                PRAGMA user_version = 2;
                """
            )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> dict[str, Any]:
        rec = dict(row)
        if rec.get("completed_at") is None:
            rec.pop("completed_at", None)
        if rec.get("lease_heartbeat_at") is None:
            rec.pop("lease_heartbeat_at", None)
        if rec.get("lease_deadline") is None:
            rec.pop("lease_deadline", None)
        return rec

    @staticmethod
    def _storage_key(task_id: str, agent_slug: str = "", tenant: str = "", peer: str = "") -> tuple[str, str, str, str]:
        return (task_id, agent_slug or "", tenant or "", peer or "")

    @classmethod
    def _storage_key_from_record(cls, rec: dict[str, Any]) -> tuple[str, str, str, str]:
        return cls._storage_key(
            str(rec.get("task_id") or ""),
            str(rec.get("agent_slug") or ""),
            str(rec.get("tenant") or ""),
            str(rec.get("peer") or ""),
        )

    def _migrate_primary_key_if_needed(self, con: sqlite3.Connection) -> None:
        cols = con.execute("PRAGMA table_info(a2a_tasks)").fetchall()
        pk_cols = [row[1] for row in sorted((row for row in cols if row[5]), key=lambda row: row[5])]
        if pk_cols == ["task_id", "agent_slug", "tenant", "peer"]:
            return
        con.execute("ALTER TABLE a2a_tasks RENAME TO a2a_tasks_legacy")
        con.execute(
            """
            CREATE TABLE a2a_tasks (
                task_id TEXT NOT NULL,
                context_id TEXT NOT NULL,
                peer TEXT NOT NULL DEFAULT '',
                agent_slug TEXT NOT NULL DEFAULT '',
                tenant TEXT NOT NULL DEFAULT '',
                state TEXT NOT NULL,
                reply TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL,
                created_iso TEXT NOT NULL DEFAULT '',
                completed_at REAL,
                push_url TEXT NOT NULL DEFAULT '',
                push_peer TEXT NOT NULL DEFAULT '',
                push_config_id TEXT NOT NULL DEFAULT '',
                push_config_version INTEGER NOT NULL DEFAULT 0,
                lease_owner TEXT NOT NULL DEFAULT '',
                lease_generation INTEGER NOT NULL DEFAULT 0,
                lease_heartbeat_at REAL,
                lease_deadline REAL,
                PRIMARY KEY (task_id, agent_slug, tenant, peer)
            )
            """
        )
        legacy_cols = {row[1] for row in con.execute("PRAGMA table_info(a2a_tasks_legacy)")}
        select_expr = ", ".join(
            name if name in legacy_cols else default
            for name, default in (
                ("task_id", "''"),
                ("context_id", "''"),
                ("peer", "''"),
                ("agent_slug", "''"),
                ("tenant", "''"),
                ("state", f"'{STATE_SUBMITTED}'"),
                ("reply", "''"),
                ("created_at", "0"),
                ("created_iso", "''"),
                ("completed_at", "NULL"),
                ("push_url", "''"),
                ("push_peer", "''"),
                ("push_config_id", "''"),
                ("push_config_version", "0"),
                ("lease_owner", "''"),
                ("lease_generation", "0"),
                ("lease_heartbeat_at", "NULL"),
                ("lease_deadline", "NULL"),
            )
        )
        con.execute(
            "INSERT OR REPLACE INTO a2a_tasks "
            "(task_id, context_id, peer, agent_slug, tenant, state, reply, created_at, created_iso, "
            "completed_at, push_url, push_peer, push_config_id, push_config_version, lease_owner, lease_generation, "
            "lease_heartbeat_at, lease_deadline) "
            f"SELECT {select_expr} FROM a2a_tasks_legacy"
        )
        con.execute("DROP TABLE a2a_tasks_legacy")

    def _load_tasks(self) -> None:
        with self._connect() as con:
            rows = con.execute(
                "SELECT task_id, context_id, peer, agent_slug, tenant, state, reply, "
                "created_at, created_iso, completed_at, push_url, push_peer, push_config_id, "
                "push_config_version, lease_owner, lease_generation, lease_heartbeat_at, lease_deadline "
                "FROM a2a_tasks ORDER BY created_at ASC, rowid ASC"
            ).fetchall()
        with self._lock:
            self._tasks = OrderedDict()
            for row in rows:
                rec = self._row_to_record(row)
                self._tasks[self._storage_key_from_record(rec)] = rec
            self._trim_locked()

    def _persist_task_in_conn(self, con: sqlite3.Connection, rec: dict[str, Any]) -> None:
        con.execute(
            """
            INSERT INTO a2a_tasks (
                task_id, context_id, peer, agent_slug, tenant, state, reply,
                created_at, created_iso, completed_at, push_url, push_peer, push_config_id,
                push_config_version, lease_owner, lease_generation, lease_heartbeat_at, lease_deadline
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(task_id, agent_slug, tenant, peer) DO UPDATE SET
                context_id=excluded.context_id,
                peer=excluded.peer,
                agent_slug=excluded.agent_slug,
                tenant=excluded.tenant,
                state=excluded.state,
                reply=excluded.reply,
                created_at=excluded.created_at,
                created_iso=excluded.created_iso,
                completed_at=excluded.completed_at,
                push_url=excluded.push_url,
                push_peer=excluded.push_peer,
                push_config_id=excluded.push_config_id,
                push_config_version=excluded.push_config_version,
                lease_owner=excluded.lease_owner,
                lease_generation=excluded.lease_generation,
                lease_heartbeat_at=excluded.lease_heartbeat_at,
                lease_deadline=excluded.lease_deadline
            """,
            (
                rec.get("task_id", ""),
                rec.get("context_id", ""),
                rec.get("peer", ""),
                rec.get("agent_slug", ""),
                rec.get("tenant", ""),
                rec.get("state", ""),
                rec.get("reply", ""),
                float(rec.get("created_at") or time.time()),
                rec.get("created_iso", ""),
                rec.get("completed_at"),
                rec.get("push_url", ""),
                rec.get("push_peer", ""),
                rec.get("push_config_id", ""),
                int(rec.get("push_config_version") or 0),
                rec.get("lease_owner", ""),
                int(rec.get("lease_generation") or 0),
                rec.get("lease_heartbeat_at"),
                rec.get("lease_deadline"),
            ),
        )

    def _persist_task_locked(self, rec: dict[str, Any]) -> None:
        with self._connect() as con:
            self._persist_task_in_conn(con, rec)

    def _delete_task_locked(self, rec: dict[str, Any]) -> None:
        with self._connect() as con:
            con.execute(
                "DELETE FROM a2a_tasks WHERE task_id = ? AND agent_slug = ? AND tenant = ? AND peer = ?",
                self._storage_key_from_record(rec),
            )
            con.execute(
                "DELETE FROM a2a_push_outbox WHERE task_id = ? AND agent_slug = ? AND tenant = ? AND peer = ?",
                self._storage_key_from_record(rec),
            )

    @staticmethod
    def _in_scope(rec: dict, agent_slug: str = "", tenant: str = "", peer: str = "") -> bool:
        if agent_slug == ROOT_SCOPE_SENTINEL:
            if rec.get("agent_slug", "") or rec.get("tenant", ""):
                return False
        elif agent_slug and rec.get("agent_slug", "") != agent_slug:
            return False
        if tenant == ROOT_SCOPE_SENTINEL:
            if rec.get("tenant", ""):
                return False
        elif tenant and rec.get("tenant", "") != tenant:
            return False
        if peer and rec.get("peer", "") != peer:
            return False
        return True

    @staticmethod
    def _stored_scope_value(value: str) -> str:
        return "" if value == ROOT_SCOPE_SENTINEL else (value or "")

    def _get_scoped(self, task_id: str, agent_slug: str = "", tenant: str = "", peer: str = "") -> Optional[dict]:
        if agent_slug or tenant or peer:
            key = self._storage_key(
                task_id,
                self._stored_scope_value(agent_slug),
                self._stored_scope_value(tenant),
                peer,
            )
            rec = self._tasks.get(key)
            if rec and self._in_scope(rec, agent_slug, tenant, peer):
                return rec
        for rec in reversed(self._tasks.values()):
            if rec.get("task_id") == task_id and self._in_scope(rec, agent_slug, tenant, peer):
                return rec
        return None

    def create(self, task_id: str, context_id: str, peer: str,
               agent_slug: str = "", tenant: str = "") -> dict:
        rec = {
            "task_id": task_id,
            "context_id": context_id,
            "peer": peer,
            "agent_slug": self._stored_scope_value(agent_slug),
            "tenant": self._stored_scope_value(tenant),
            "state": STATE_SUBMITTED,
            "reply": "",
            "created_at": time.time(),
            "created_iso": now_iso(),
            "push_url": "",
            "push_peer": "",
            "push_config_id": "",
            "push_config_version": 0,
            "lease_owner": "",
            "lease_generation": 0,
        }
        with self._lock:
            self._tasks[self._storage_key_from_record(rec)] = rec
            self._persist_task_locked(rec)
        return dict(rec)

    def set_state(self, task_id: str, state: str) -> None:
        with self._lock:
            rec = self._get_scoped(task_id)
            if rec and rec["state"] not in TERMINAL_STATES:
                rec["state"] = state
                if state in ORPHANABLE_STATES:
                    rec["created_at"] = time.time()
                    rec["reply"] = ""
                    rec.pop("completed_at", None)
                if state not in ORPHANABLE_STATES:
                    self._clear_lease_locked(rec)
                self._persist_task_locked(rec)

    @staticmethod
    def _clear_lease_locked(rec: dict[str, Any]) -> None:
        rec["lease_owner"] = ""
        rec["lease_generation"] = 0
        rec.pop("lease_heartbeat_at", None)
        rec.pop("lease_deadline", None)

    def acquire_lease(
        self,
        task_id: str,
        owner: str,
        ttl_seconds: int | None = None,
        agent_slug: str = "",
        tenant: str = "",
        peer: str = "",
    ) -> Optional[dict]:
        """Attach a renewable live-worker lease to a submitted/working task."""
        owner = str(owner or "").strip()
        ttl = self._LEASE_TTL if ttl_seconds is None else max(1, int(ttl_seconds or 1))
        if not owner:
            return None
        with self._lock:
            rec = self._get_scoped(task_id, agent_slug, tenant, peer)
            if not rec or rec["state"] not in ORPHANABLE_STATES:
                return None
            now = time.time()
            # A live worker owns side-effect admission until its lease expires.
            # Replacing it here would let the previous generation pass a
            # heartbeat CAS, lose ownership, and still launch external work in
            # the interval before its next ownership check.
            if (
                rec.get("lease_owner")
                and rec.get("lease_deadline") is not None
                and float(rec.get("lease_deadline") or 0) > now
            ):
                return None
            rec["lease_owner"] = owner
            rec["lease_generation"] = int(rec.get("lease_generation") or 0) + 1
            rec["lease_heartbeat_at"] = now
            rec["lease_deadline"] = now + ttl
            self._persist_task_locked(rec)
            return {
                "task_id": rec["task_id"],
                "owner": owner,
                "generation": rec["lease_generation"],
                "heartbeat_at": rec["lease_heartbeat_at"],
                "deadline": rec["lease_deadline"],
            }

    @contextmanager
    def lease_admission(
        self,
        task_id: str,
        owner: str,
        generation: int,
        agent_slug: str = "",
        tenant: str = "",
        peer: str = "",
    ) -> Iterator[bool]:
        """Atomically validate a live lease while admitting external work.

        The task lock remains held through the caller's admission boundary, so
        a replacement generation cannot be installed between validation and a
        subprocess launch. The caller must keep the guarded block short.
        """
        with self._lock:
            rec = self._get_live_lease_locked(
                task_id,
                owner,
                generation,
                agent_slug,
                tenant,
                peer,
            )
            admitted = bool(
                rec
                and rec.get("lease_deadline") is not None
                and float(rec.get("lease_deadline") or 0) > time.time()
            )
            yield admitted

    def _get_live_lease_locked(
        self,
        task_id: str,
        owner: str,
        generation: int,
        agent_slug: str = "",
        tenant: str = "",
        peer: str = "",
    ) -> Optional[dict]:
        rec = self._get_scoped(task_id, agent_slug, tenant, peer)
        if not rec or rec["state"] not in ORPHANABLE_STATES:
            return None
        if rec.get("lease_owner") != owner or int(rec.get("lease_generation") or 0) != int(generation):
            return None
        return rec

    def heartbeat_lease(
        self,
        task_id: str,
        owner: str,
        generation: int,
        ttl_seconds: int | None = None,
        agent_slug: str = "",
        tenant: str = "",
        peer: str = "",
    ) -> bool:
        """Refresh a lease only when owner and generation still match."""
        ttl = self._LEASE_TTL if ttl_seconds is None else max(1, int(ttl_seconds or 1))
        with self._lock:
            rec = self._get_live_lease_locked(task_id, owner, generation, agent_slug, tenant, peer)
            if not rec:
                return False
            now = time.time()
            rec["lease_heartbeat_at"] = now
            rec["lease_deadline"] = now + ttl
            self._persist_task_locked(rec)
            return True

    def complete_with_lease(
        self,
        task_id: str,
        owner: str,
        generation: int,
        state: str,
        reply: str,
        payload: dict,
        agent_slug: str = "",
        tenant: str = "",
        peer: str = "",
    ) -> tuple[Optional[dict], Optional[dict]]:
        """Complete only when the caller still owns the live lease generation."""
        watchers: list[Future] = []
        out: Optional[dict] = None
        outbox: Optional[dict] = None
        with self._lock:
            rec = self._get_live_lease_locked(task_id, owner, generation, agent_slug, tenant, peer)
            if not rec:
                return None, None
            out, watchers, outbox = self._complete_record_locked_with_outbox(
                rec,
                state,
                reply,
                payload=payload,
            )
        for fut in watchers:
            if not fut.done():
                fut.set_result((state, reply))
        return out, outbox

    def set_push_config(self, task_id: str, url: str,
                        agent_slug: str = "", tenant: str = "", peer: str = "",
                        push_peer: str = "") -> Optional[dict]:
        """Attach a push notification config; returns the stored config or None."""
        with self._lock:
            rec = self._get_scoped(task_id, agent_slug, tenant, peer)
            if not rec:
                return None
            old_config_id = rec.get("push_config_id") or ""
            old_version = int(rec.get("push_config_version") or 0)
            rec["push_url"] = url
            rec["push_peer"] = push_peer or peer
            rec["push_config_id"] = "cfg-" + uuid.uuid4().hex[:12]
            rec["push_config_version"] = old_version + 1
            with self._connect() as con:
                self._persist_task_in_conn(con, rec)
                if old_config_id:
                    self._supersede_outbox_config_in_conn(
                        con,
                        rec,
                        old_config_id,
                        old_version,
                    )
            return self._push_config_view(rec)

    @staticmethod
    def _push_config_view(rec: dict) -> dict:
        """Build the JSON-RPC result for a push notification config."""
        return {
            "configId": rec.get("push_config_id") or "",
            "taskId": rec["task_id"],
            "createdAt": rec.get("created_iso", ""),
            "version": int(rec.get("push_config_version") or 0),
            "pushNotificationConfig": {"url": rec.get("push_url") or ""},
        }

    def get_push_config(self, task_id: str, config_id: str = "",
                        agent_slug: str = "", tenant: str = "", peer: str = "") -> Optional[dict]:
        with self._lock:
            rec = self._get_scoped(task_id, agent_slug, tenant, peer)
            if not rec or not rec.get("push_url"):
                return None
            if config_id and rec.get("push_config_id") != config_id:
                return None
            return self._push_config_view(rec)

    def list_push_configs(self, task_id: str, agent_slug: str = "", tenant: str = "", peer: str = "") -> Optional[List[dict]]:
        with self._lock:
            rec = self._get_scoped(task_id, agent_slug, tenant, peer)
            if not rec:
                return None
            if not rec.get("push_url"):
                return []
            return [self._push_config_view(rec)]

    def delete_push_config(self, task_id: str, config_id: str = "",
                           agent_slug: str = "", tenant: str = "", peer: str = "") -> bool:
        with self._lock:
            rec = self._get_scoped(task_id, agent_slug, tenant, peer)
            if not rec or not rec.get("push_url"):
                return False
            if config_id and rec.get("push_config_id") != config_id:
                return False
            old_config_id = rec.get("push_config_id") or ""
            old_version = int(rec.get("push_config_version") or 0)
            rec["push_url"] = ""
            rec["push_peer"] = ""
            rec["push_config_id"] = ""
            rec["push_config_version"] = old_version + 1
            with self._connect() as con:
                self._persist_task_in_conn(con, rec)
                if old_config_id:
                    self._supersede_outbox_config_in_conn(con, rec, old_config_id, old_version)
            self._trim_locked()
            return True

    def pop_push_url(self, task_id: str) -> str:
        with self._lock:
            rec = self._get_scoped(task_id)
            if not rec:
                return ""
            url, rec["push_url"] = rec["push_url"], ""
            rec["push_peer"] = ""
            rec["push_config_id"] = ""
            rec["push_config_version"] = int(rec.get("push_config_version") or 0) + 1
            self._persist_task_locked(rec)
            self._trim_locked()
            return url

    def peek_push_url(self, task_id: str) -> str:
        with self._lock:
            rec = self._get_scoped(task_id)
            return rec.get("push_url", "") if rec else ""

    def peek_push_config(self, task_id: str) -> Optional[dict]:
        with self._lock:
            rec = self._get_scoped(task_id)
            if not rec or not rec.get("push_url"):
                return None
            return self._push_config_from_record(rec)

    @staticmethod
    def _push_config_from_record(rec: dict[str, Any]) -> dict[str, Any]:
        return {
            "task_id": rec["task_id"],
            "context_id": rec["context_id"],
            "peer": rec.get("peer", ""),
            "push_peer": rec.get("push_peer", "") or rec.get("peer", ""),
            "agent_slug": rec.get("agent_slug", ""),
            "tenant": rec.get("tenant", ""),
            "config_id": rec.get("push_config_id") or "",
            "config_url": rec.get("push_url") or "",
            "config_version": int(rec.get("push_config_version") or 0),
        }

    @staticmethod
    def _terminal_push_payload(rec: dict[str, Any], state: str, reply: str = "") -> dict[str, Any]:
        return status_update(
            rec["task_id"],
            rec["context_id"],
            state,
            (reply or "")[:2000],
        )

    def consume_push_config(
        self,
        task_id: str,
        config_id: str = "",
        config_url: str = "",
        config_version: int | None = None,
        con: sqlite3.Connection | None = None,
    ) -> bool:
        with self._lock:
            rec = self._get_scoped(task_id)
            if not rec or not rec.get("push_url"):
                return False
            if config_id and rec.get("push_config_id") != config_id:
                return False
            if config_url and rec.get("push_url") != config_url:
                return False
            if config_version is not None and int(rec.get("push_config_version") or 0) != int(config_version):
                return False
            old_config_id = rec.get("push_config_id") or ""
            old_version = int(rec.get("push_config_version") or 0)
            rec["push_url"] = ""
            rec["push_peer"] = ""
            rec["push_config_id"] = ""
            rec["push_config_version"] = old_version + 1
            if con is None:
                with self._connect() as local_con:
                    self._persist_task_in_conn(local_con, rec)
                    if old_config_id:
                        self._supersede_outbox_config_in_conn(local_con, rec, old_config_id, old_version)
                self._trim_locked()
            else:
                self._persist_task_in_conn(con, rec)
                if old_config_id:
                    self._supersede_outbox_config_in_conn(con, rec, old_config_id, old_version)
            return True

    def _supersede_outbox_config_in_conn(
        self,
        con: sqlite3.Connection,
        rec: dict[str, Any],
        config_id: str,
        config_version: int,
    ) -> None:
        con.execute(
            """
            UPDATE a2a_push_outbox
            SET delivery_state = 'superseded', config_url = '', updated_at = ?,
                claim_owner = '', claim_deadline = NULL
            WHERE task_id = ? AND agent_slug = ? AND tenant = ? AND peer = ?
              AND config_id = ? AND config_version = ?
              AND delivery_state = 'pending'
            """,
            (
                time.time(),
                rec.get("task_id", ""),
                rec.get("agent_slug", ""),
                rec.get("tenant", ""),
                rec.get("peer", ""),
                config_id,
                int(config_version or 0),
            ),
        )

    def get(self, task_id: str, agent_slug: str = "", tenant: str = "", peer: str = "") -> Optional[dict]:
        with self._lock:
            rec = self._get_scoped(task_id, agent_slug, tenant, peer)
            if not rec:
                return None
            return dict(rec)

    def create_push_outbox(self, task_id: str, payload: dict) -> Optional[dict]:
        with self._lock:
            cfg = self.peek_push_config(task_id)
            if not cfg:
                return None
            with self._connect() as con:
                return self._create_push_outbox_in_conn(con, cfg, payload)

    def _create_push_outbox_in_conn(
        self,
        con: sqlite3.Connection,
        cfg: dict[str, Any],
        payload: dict,
    ) -> Optional[dict]:
        now = time.time()
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        con.execute(
            """
            INSERT OR IGNORE INTO a2a_push_outbox (
                task_id, context_id, peer, agent_slug, tenant,
                config_id, config_url, config_version, payload_json,
                delivery_state, attempts, next_attempt_at, created_at, updated_at,
                push_peer, claim_owner, claim_deadline
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?, '', NULL)
            """,
            (
                cfg["task_id"], cfg["context_id"], cfg["peer"], cfg["agent_slug"], cfg["tenant"],
                cfg["config_id"], cfg["config_url"], cfg["config_version"], payload_json,
                now, now, now, cfg.get("push_peer") or cfg.get("peer", ""),
            ),
        )
        row = con.execute(
            """
            SELECT * FROM a2a_push_outbox
            WHERE task_id = ? AND agent_slug = ? AND tenant = ? AND peer = ?
              AND config_id = ? AND config_version = ?
            """,
            (cfg["task_id"], cfg["agent_slug"], cfg["tenant"], cfg["peer"], cfg["config_id"], cfg["config_version"]),
        ).fetchone()
        return dict(row) if row else None

    def due_push_outbox(self, now: float | None = None, limit: int = 20) -> list[dict]:
        cutoff = time.time() if now is None else float(now)
        limit = max(1, int(limit or 20))
        claimed: list[dict] = []
        owner = f"{os.getpid()}:{threading.get_ident()}:{uuid.uuid4().hex}"
        with self._connect() as con:
            for _ in range(limit):
                con.execute("BEGIN IMMEDIATE")
                row = con.execute(
                    """
                    SELECT * FROM a2a_push_outbox
                    WHERE delivery_state = 'pending'
                      AND attempts < ?
                      AND next_attempt_at <= ?
                      AND (claim_owner = '' OR claim_deadline IS NULL OR claim_deadline <= ?)
                    ORDER BY next_attempt_at ASC, id ASC
                    LIMIT 1
                    """,
                    (self._push_max_attempts, cutoff, cutoff),
                ).fetchone()
                if not row:
                    con.commit()
                    break
                claim_deadline = cutoff + self._PUSH_CLAIM_TTL
                cur = con.execute(
                    """
                    UPDATE a2a_push_outbox
                    SET claim_owner = ?, claim_deadline = ?, updated_at = ?
                    WHERE id = ?
                      AND delivery_state = 'pending'
                      AND (claim_owner = '' OR claim_deadline IS NULL OR claim_deadline <= ?)
                    """,
                    (owner, claim_deadline, cutoff, int(row["id"]), cutoff),
                )
                con.commit()
                if cur.rowcount != 1:
                    continue
                claimed_row = con.execute(
                    "SELECT * FROM a2a_push_outbox WHERE id = ?",
                    (int(row["id"]),),
                ).fetchone()
                if claimed_row:
                    claimed.append(dict(claimed_row))
        return claimed

    def claim_next_push_outbox(self, now: float | None = None) -> Optional[dict]:
        """Atomically claim exactly one due pending push outbox row."""
        cutoff = time.time() if now is None else float(now)
        owner = f"{os.getpid()}:{threading.get_ident()}:{uuid.uuid4().hex}"
        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                """
                SELECT * FROM a2a_push_outbox
                WHERE delivery_state = 'pending'
                  AND attempts < ?
                  AND next_attempt_at <= ?
                  AND (claim_owner = '' OR claim_deadline IS NULL OR claim_deadline <= ?)
                ORDER BY next_attempt_at ASC, id ASC
                LIMIT 1
                """,
                (self._push_max_attempts, cutoff, cutoff),
            ).fetchone()
            if not row:
                con.commit()
                return None
            claim_deadline = cutoff + self._PUSH_CLAIM_TTL
            cur = con.execute(
                """
                UPDATE a2a_push_outbox
                SET claim_owner = ?, claim_deadline = ?, updated_at = ?
                WHERE id = ?
                  AND delivery_state = 'pending'
                  AND (claim_owner = '' OR claim_deadline IS NULL OR claim_deadline <= ?)
                """,
                (owner, claim_deadline, cutoff, int(row["id"]), cutoff),
            )
            con.commit()
            if cur.rowcount != 1:
                return None
            claimed_row = con.execute(
                "SELECT * FROM a2a_push_outbox WHERE id = ?",
                (int(row["id"]),),
            ).fetchone()
        return dict(claimed_row) if claimed_row else None

    def claim_push_outbox(self, outbox_id: int, now: float | None = None) -> Optional[dict]:
        """Atomically claim one pending push outbox row for immediate delivery."""
        cutoff = time.time() if now is None else float(now)
        owner = f"{os.getpid()}:{threading.get_ident()}:{uuid.uuid4().hex}"
        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            cur = con.execute(
                """
                UPDATE a2a_push_outbox
                SET claim_owner = ?, claim_deadline = ?, updated_at = ?
                WHERE id = ?
                  AND delivery_state = 'pending'
                  AND attempts < ?
                  AND (claim_owner = '' OR claim_deadline IS NULL OR claim_deadline <= ?)
                """,
                (owner, cutoff + self._PUSH_CLAIM_TTL, cutoff, outbox_id, self._push_max_attempts, cutoff),
            )
            con.commit()
            if cur.rowcount != 1:
                return None
            row = con.execute(
                "SELECT * FROM a2a_push_outbox WHERE id = ?",
                (outbox_id,),
            ).fetchone()
        return dict(row) if row else None

    def record_push_attempt(
        self,
        outbox_id: int,
        *,
        success: bool,
        error: str = "",
        claim_owner: str = "",
    ) -> bool:
        now = time.time()
        with self._lock:
            with self._connect() as con:
                con.execute("BEGIN IMMEDIATE")
                row = con.execute("SELECT * FROM a2a_push_outbox WHERE id = ?", (outbox_id,)).fetchone()
                if not row:
                    con.commit()
                    return False
                if row["delivery_state"] != "pending":
                    con.commit()
                    return False
                if (row["claim_owner"] or claim_owner) and row["claim_owner"] != claim_owner:
                    con.commit()
                    return False
                attempts = int(row["attempts"] or 0) + 1
                if success:
                    con.execute(
                        "UPDATE a2a_push_outbox SET delivery_state = 'delivered', attempts = ?, "
                        "last_attempt_at = ?, updated_at = ?, last_error = '', claim_owner = '', "
                        "claim_deadline = NULL WHERE id = ? AND delivery_state = 'pending'",
                        (attempts, now, now, outbox_id),
                    )
                    self.consume_push_config(
                        str(row["task_id"]),
                        str(row["config_id"] or ""),
                        str(row["config_url"] or ""),
                        int(row["config_version"] or 0),
                        con=con,
                    )
                    con.commit()
                    return True
                delay = self._push_retry_delay(attempts)
                if attempts >= self._push_max_attempts:
                    con.execute(
                        "UPDATE a2a_push_outbox SET delivery_state = 'failed', attempts = ?, "
                        "last_attempt_at = ?, next_attempt_at = ?, updated_at = ?, last_error = ?, "
                        "config_url = '', claim_owner = '', claim_deadline = NULL "
                        "WHERE id = ? AND delivery_state = 'pending'",
                        (attempts, now, now + delay, now, (error or "")[:500], outbox_id),
                    )
                    self.consume_push_config(
                        str(row["task_id"]),
                        str(row["config_id"] or ""),
                        str(row["config_url"] or ""),
                        int(row["config_version"] or 0),
                        con=con,
                    )
                else:
                    con.execute(
                        "UPDATE a2a_push_outbox SET delivery_state = 'pending', attempts = ?, last_attempt_at = ?, "
                        "next_attempt_at = ?, updated_at = ?, last_error = ?, claim_owner = '', "
                        "claim_deadline = NULL WHERE id = ? AND delivery_state = 'pending'",
                        (attempts, now, now + delay, now, (error or "")[:500], outbox_id),
                    )
                con.commit()
                self._trim_locked()
                return True

    def pending_push_outbox_count(self) -> int:
        with self._connect() as con:
            row = con.execute(
                "SELECT COUNT(*) FROM a2a_push_outbox WHERE delivery_state = 'pending'"
            ).fetchone()
        return int(row[0] if row else 0)

    def complete(
        self,
        task_id: str,
        state: str,
        reply: str = "",
        agent_slug: str = "",
        tenant: str = "",
        peer: str = "",
    ) -> Optional[dict]:
        """Transition a task to an attention or terminal outcome. Idempotent for terminal states."""
        watchers: list[Future] = []
        with self._lock:
            rec = self._get_scoped(task_id, agent_slug, tenant, peer)
            if not rec or rec["state"] in TERMINAL_STATES:
                return None
            out, watchers, _outbox = self._complete_record_locked_with_outbox(rec, state, reply)
        for fut in watchers:
            if not fut.done():
                fut.set_result((state, reply))
        return out

    def complete_with_push_outbox(
        self,
        task_id: str,
        state: str,
        reply: str,
        payload: dict,
        agent_slug: str = "",
        tenant: str = "",
        peer: str = "",
    ) -> tuple[Optional[dict], Optional[dict]]:
        """Atomically persist terminal state and enqueue its push callback."""
        watchers: list[Future] = []
        out: Optional[dict] = None
        outbox: Optional[dict] = None
        with self._lock:
            rec = self._get_scoped(task_id, agent_slug, tenant, peer)
            if not rec or rec["state"] in TERMINAL_STATES:
                return None, None
            out, watchers, outbox = self._complete_record_locked_with_outbox(
                rec,
                state,
                reply,
                payload=payload,
            )
        for fut in watchers:
            if not fut.done():
                fut.set_result((state, reply))
        return out, outbox

    def _complete_record_locked(self, rec: dict[str, Any], state: str, reply: str = "") -> tuple[dict, List[Future]]:
        out, watchers, _outbox = self._complete_record_locked_with_outbox(rec, state, reply)
        return out, watchers

    def _complete_record_locked_with_outbox(
        self,
        rec: dict[str, Any],
        state: str,
        reply: str = "",
        *,
        payload: dict | None = None,
    ) -> tuple[dict, List[Future], Optional[dict]]:
        rec["state"] = state
        rec["reply"] = reply
        rec["completed_at"] = time.time()
        self._clear_lease_locked(rec)
        watchers = self._watchers.pop(self._storage_key_from_record(rec), [])
        cfg = self._push_config_from_record(rec) if rec.get("push_url") else None
        outbox: Optional[dict] = None
        with self._connect() as con:
            self._persist_task_in_conn(con, rec)
            if cfg:
                outbox = self._create_push_outbox_in_conn(
                    con,
                    cfg,
                    payload or self._terminal_push_payload(rec, state, reply),
                )
        self._trim_locked()
        return dict(rec), watchers, outbox

    def _complete_scoped_record(self, rec: dict[str, Any], state: str, reply: str = "") -> Optional[dict]:
        watchers: list[Future] = []
        with self._lock:
            current = self._tasks.get(self._storage_key_from_record(rec))
            if not current or current["state"] in TERMINAL_STATES:
                return None
            out, watchers, _outbox = self._complete_record_locked_with_outbox(current, state, reply)
        for fut in watchers:
            if not fut.done():
                fut.set_result((state, reply))
        return out

    def watch(self, task_id: str, agent_slug: str = "", tenant: str = "", peer: str = "") -> Optional[Future]:
        with self._lock:
            rec = self._get_scoped(task_id, agent_slug, tenant, peer)
            if not rec:
                return None
            fut: Future = Future()
            if rec["state"] in TERMINAL_STATES or rec["state"] in ATTENTION_STATES:
                fut.set_result((rec["state"], rec.get("reply", "")))
            else:
                self._watchers.setdefault(self._storage_key_from_record(rec), []).append(fut)
            return fut

    def list(
        self,
        context_id: str = "",
        state: str = "",
        page_size: int = 50,
        offset: int = 0,
        agent_slug: str = "",
        tenant: str = "",
        peer: str = "",
        with_total: bool = False,
    ):
        """Filtered task page (newest first).

        Historical API returns ``(records, next_offset)``. v1.0 ListTasks needs
        ``totalSize``, so callers can opt into ``(records, next_offset, total)``.
        """
        page_size = max(1, min(int(page_size or 50), 100))
        with self._lock:
            recs = [dict(r) for r in reversed(self._tasks.values())]
        if agent_slug or tenant or peer:
            recs = [r for r in recs if self._in_scope(r, agent_slug, tenant, peer)]
        if context_id:
            recs = [r for r in recs if r["context_id"] == context_id]
        if state:
            recs = [r for r in recs if r["state"] == state]
        total = len(recs)
        page = recs[offset:offset + page_size]
        next_offset = offset + page_size if offset + page_size < total else 0
        if with_total:
            return page, next_offset, total
        return page, next_offset

    def fail_orphans(self, timeout_seconds: int = 300) -> List[str]:
        with self._lock:
            now = time.time()
            stale = [
                dict(rec) for rec in self._tasks.values()
                if rec["state"] in ORPHANABLE_STATES
                and (
                    (rec.get("lease_deadline") is not None and float(rec.get("lease_deadline") or 0) <= now)
                    or (rec.get("lease_deadline") is None and now - rec["created_at"] > timeout_seconds)
                )
            ]
        failed = []
        for snap in stale:
            if self._fail_orphan_snapshot(snap, timeout_seconds):
                failed.append(snap["task_id"])
        return failed

    def _fail_orphan_snapshot(self, snap: dict[str, Any], timeout_seconds: int) -> Optional[dict]:
        watchers: list[Future] = []
        with self._lock:
            current = self._tasks.get(self._storage_key_from_record(snap))
            if not current or current["state"] not in ORPHANABLE_STATES:
                return None
            now = time.time()
            for field in ("created_at", "lease_owner", "lease_generation", "lease_heartbeat_at", "lease_deadline"):
                if current.get(field) != snap.get(field):
                    return None
            if current.get("lease_deadline") is not None:
                if float(current.get("lease_deadline") or 0) > now:
                    return None
            elif now - float(current.get("created_at") or 0) <= timeout_seconds:
                return None
            out, watchers, _outbox = self._complete_record_locked_with_outbox(
                current,
                STATE_FAILED,
                "[task orphaned — no reply produced]",
            )
        for fut in watchers:
            if not fut.done():
                fut.set_result((STATE_FAILED, "[task orphaned — no reply produced]"))
        return out

    def _trim_locked(self) -> None:
        terminal = [
            (key, rec) for key, rec in self._tasks.items()
            if rec["state"] in TERMINAL_STATES and not rec.get("push_url")
        ]
        excess = len(terminal) - self._MAX_TERMINAL
        if excess <= 0:
            return
        terminal.sort(key=lambda item: (float(item[1].get("completed_at") or item[1].get("created_at") or 0), item[0]))
        for key, _old in terminal[:excess]:
            rec = self._tasks.pop(key, None)
            if rec:
                self._delete_task_locked(rec)

    @staticmethod
    def to_task(rec: dict, history_length: Optional[int] = None, include_artifacts: bool = True) -> dict:
        """Render a stored record as an A2A v1.0 Task object."""
        task = build_task(
            rec["task_id"],
            rec["context_id"],
            rec["state"],
            rec.get("reply", ""),
            created_at=rec.get("created_iso", ""),
        )
        if not include_artifacts:
            task.pop("artifacts", None)
        if history_length == 0:
            task.pop("history", None)
        return copy.deepcopy(task)

# --------------------------------------------------------------------------
# Conversation persistence (outside the context-compaction pipeline)
# --------------------------------------------------------------------------

def _conv_dir() -> Path:
    try:
        from hermes_constants import get_hermes_home
        base = Path(get_hermes_home())
    except Exception:
        base = Path(os.path.expanduser("~/.hermes"))
    return base / "a2a_conversations"


def _safe_name(context_id: str) -> str:
    return "".join(c for c in (context_id or "default") if c.isalnum() or c in "-_") or "default"


def persist_message(context_id: str, role: str, text: str, task_id: str = "") -> None:
    """Append one message to the context's on-disk conversation log."""
    try:
        d = _conv_dir()
        d.mkdir(parents=True, exist_ok=True)
        rec = {"ts": time.time(), "role": role, "text": text, "task_id": task_id}
        with (d / f"{_safe_name(context_id)}.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass


def load_conversation(context_id: str, limit: int = 50) -> list[dict]:
    """Load the last *limit* messages for a context (empty list if none)."""
    path = _conv_dir() / f"{_safe_name(context_id)}.jsonl"
    if not path.exists():
        return []
    out: list[dict] = []
    try:
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except Exception:
        return []
    return out[-limit:]


def list_conversations() -> list[str]:
    """Return known context-ids that have persisted conversations."""
    d = _conv_dir()
    if not d.exists():
        return []
    return sorted(p.stem for p in d.glob("*.jsonl"))
