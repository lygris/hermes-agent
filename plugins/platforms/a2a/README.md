# A2A — Agent-to-Agent protocol for Hermes

Talk to other agents, and let other agents talk to you, over the open
[A2A protocol](https://a2a-protocol.org) **v1.0**. Works with any A2A-compliant
peer (another Hermes, LangChain, CrewAI, Google ADK, OpenClaw, …). Stdlib only —
no `a2a-sdk` dependency.

## Enable

```bash
hermes gateway setup      # pick A2A, or:
```

```yaml
# ~/.hermes/config.yaml
platforms:
  a2a:
    enabled: true
    extra:
      port: 9900
      push_retry_min_horizon_seconds: 900

# peers you want to call (outbound):
a2a_agents:
  researcher:
    url: "http://localhost:9999"
    auth: { type: bearer, token: "sk-..." }
    timeout: 120
    capabilities: [web_search, research]
```

## Outbound — call other agents

The agent gets five tools:

- `a2a_discover(url)` — what can this agent do?
- `a2a_call(agent, message, context_id?)` — send it a task, get the reply.
- `a2a_list()` — configured peers, saved conversations, metrics.
- `a2a_history(context_id)` — recall a saved A2A conversation.
- `a2a_orchestrate(capability, message, mode?)` — fan-out a task to every
  peer advertising a capability (`all` / `first` / `best`).

## Inbound — be callable

When the `a2a` platform is enabled, Hermes serves a v1.0 Agent Card at
`http://<host>:<port>/.well-known/agent-card.json` (the legacy
`/.well-known/agent.json` path is also answered for pre-1.0 clients) and
accepts JSON-RPC
`message/send`, `message/stream` (SSE), `tasks/get|list|cancel|subscribe`,
and push notification configs (inline or via
`tasks/pushNotificationConfig/create`). Incoming tasks are injected into your
**live** agent session — the same agent that's talking to you, with full
memory — and the reply is returned over A2A. Tasks are stored in a SQLite
database under Hermes home by default, so submitted, working,
attention-required, and terminal tasks remain queryable via `tasks/get` after a
process restart.

### Served profile routes

The root URL (`/`) always serves the current gateway profile. You can also
serve additional local Hermes profiles at URL prefixes, using the same shape as
`a2a_served_agents`:

```yaml
a2a_served_agents:
  work: { profile: work, path: work, capabilities: [code] }
  research: { profile: research, path: research, capabilities: [web, research] }
  infra: { profile: infra, path: infra, capabilities: [terminal] }
```

Container deployments can keep that routing in source control instead of
mutating live `config.yaml` by setting `A2A_SERVED_AGENTS_FILE` to a regular
UTF-8 JSON file containing the same dict/list shape. Explicit config wins:
`platforms.a2a.extra.agents` / `served_agents`, then `a2a_served_agents` /
`a2a.served_agents`, then `A2A_SERVED_AGENTS_FILE`. Invalid, missing,
oversized, malformed, or unsafe file entries warn and fail closed to the
root/default agent only.

For non-local served profiles, `configuration.returnImmediately: true` returns
a queryable `TASK_STATE_WORKING` task promptly, then completes the same task
record when the profile reply arrives. Without it, served-profile calls remain
synchronous. Replies starting with `[INPUT_REQUIRED]` or `[AUTH_REQUIRED]` map
to `TASK_STATE_INPUT_REQUIRED` or `TASK_STATE_AUTH_REQUIRED` with the marker
stripped from the peer-visible message.

## Security

- **No token ⇒ localhost only.** The server binds `127.0.0.1` and refuses to
  widen unless you configure a token *and* set `A2A_HOST`.
- **Per-peer tokens**: `A2A_PEER_TOKENS="alice:tok1,bob:tok2"` gives each
  remote agent its own credential; that authenticated name (never anything
  in the request body) drives rate limiting, trust, and audit.
- **File-backed secrets**: set `A2A_PEER_TOKENS_FILE`,
  `A2A_BEARER_TOKEN_FILE`, or `A2A_PUSH_SECRET_FILE` to regular one-line
  secret files when mounting production credentials. Do not set the inline env
  var and its `_FILE` partner together; Hermes fails closed instead of guessing.
- Inbound text — including `/`-prefixed text — is run through
  prompt-injection filters and framed as untrusted peer input; remote peers
  cannot invoke operator slash commands.
- Outbound text is scrubbed of credential-shaped strings.
- Push callbacks are SSRF-guarded, including DNS resolution checks, and
  HMAC-SHA256 signed (`X-A2A-Signature`). Private callback targets are blocked
  unless the exact callback URL is listed in `A2A_ALLOWED_PRIVATE_CALLBACK_URLS`.
- Every exchange is logged to `~/.hermes/a2a_audit.jsonl`.
- Conversations persist to `~/.hermes/a2a_conversations/` — they survive context
  compaction and restarts (`a2a_history` recalls them).

## Env vars

| Var | Default | Meaning |
|---|---|---|
| `A2A_PEER_TOKENS` | _(unset)_ | Per-peer credentials `name:token,…` (preferred). |
| `A2A_PEER_TOKENS_FILE` | _(unset)_ | Path to a regular one-line file containing `A2A_PEER_TOKENS`; mutually exclusive with inline. |
| `A2A_BEARER_TOKEN` | _(unset)_ | Shared token; identity falls back to caller IP. |
| `A2A_BEARER_TOKEN_FILE` | _(unset)_ | Path to a regular one-line file containing `A2A_BEARER_TOKEN`; mutually exclusive with inline. |
| `A2A_HOST` | `127.0.0.1` | Bind host. Only widens with a token set. |
| `A2A_PORT` | `9900` | Inbound port. |
| `A2A_AGENT_NAME` | hostname-derived | Name on the Agent Card. |
| `A2A_PUBLIC_URL` | _(unset)_ | Routable URL advertised on the card (reverse proxies). |
| `A2A_TRUSTED_PEERS` | _(unset)_ | Allow-list of authenticated identities. |
| `A2A_ALLOW_ALL_USERS` | `false` | Allow any authed peer (dev only). |
| `A2A_TASK_STORE_PATH` | `$HERMES_HOME/a2a_tasks.sqlite3` | SQLite task-store path. Defaults to persistent Hermes home, never the process cwd. |
| `A2A_ALLOWED_PRIVATE_CALLBACK_URLS` | _(unset)_ | Comma-separated exact callback URLs allowed to bypass private-address SSRF blocking. Use only for source-owned internal callbacks such as `http://codex-runner:9910/a2a/callback`. |
| `A2A_RATE_LIMIT` | `60` | Requests/minute per identity. |
| `A2A_MAX_PINGPONG_TURNS` | `5` | Anti-loop turn cap per context (max 20). |
| `A2A_REPLY_TIMEOUT` | `300` | Seconds to wait for the agent's reply. |
| `A2A_PUSH_SECRET` | bearer token | HMAC secret for push signing. |
| `A2A_PUSH_SECRET_FILE` | _(unset)_ | Path to a regular one-line file containing `A2A_PUSH_SECRET`; mutually exclusive with inline. Falls back to bearer token/file when unset. |
| `A2A_SERVED_AGENTS_FILE` | _(unset)_ | Path to a regular UTF-8 JSON file containing served-agent routes; used only when no explicit served-agent config exists. |
| `A2A_ADVERTISED_TOOLSETS` | all registered | Restrict skills on the Agent Card. |

Secret files must be UTF-8 regular files, no larger than 64 KiB, with exactly
one logical line. One trailing newline from Docker/Kubernetes secret mounts is
ignored; internal newlines, missing/unreadable files, directories, oversized
files, and inline+file ambiguity reject auth and keep remote bind closed.

`A2A_SERVED_AGENTS_FILE` is not a secret file, but it has the same 64 KiB
regular-file and UTF-8 bounds and must contain JSON. It is deliberately ignored
when explicit served-agent config is present.

## Non-env config

Some A2A settings are source-owned runtime config, not environment variables.
Put them under `platforms.a2a.extra` in `config.yaml`; they are intentionally
not listed in the plugin manifest's `requires_env` or `optional_env` sections.

| Config path | Default | Range | Meaning |
|---|---:|---:|---|
| `platforms.a2a.extra.push_retry_min_horizon_seconds` | `900` | `900`-`86400` | Minimum bounded retry horizon for failed A2A push callbacks. Lower values clamp to 15 minutes; higher values clamp to 24 hours. |

See `DESIGN.md` for architecture and the requirement-tracing table.
