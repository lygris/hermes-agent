# Bounded memory observability pilot

Hermes bounds automatic external-memory context before it is injected into the current user message. Explicit memory tools are not capped by this mechanism, so a model can still ask for deeper memory when needed.

Default caps:

```yaml
memory:
  auto_injection_max_chars: 3000
  auto_injection_provider_max_chars: 2000
  auto_injection_prefetch_timeout_seconds: 0.5
```

The memory manager records sanitized per-turn observability:

- injected chars and estimated tokens
- provider prefetch latency
- provider API-call, timeout, and error counts
- dedupe dropped chars/lines against curated USER/MEMORY and other injected snippets
- provider failure-open status
- provenance and stale/conflict heuristic scores

These metrics intentionally never include recalled memory text. They use counts, status labels, and heuristic scores only.

See also:

- `docs/memory-bounded-tools-first-pilot.yaml` for the disabled synthetic comparison recipe.
- `docs/memory-bounded-production-packet.md` for the proposed production config and rollback packet.
- `scripts/local_memory_provider_canary.py` for a reproducible local-only canary
  that compares the current Honcho path, a staged Honcho embedding-shim path,
  Mem0 OSS tools-only semantics, and the disabled Hindsight fixture harness
  using synthetic data only.

Run the canary from a source checkout:

```bash
uv run --extra dev python scripts/local_memory_provider_canary.py --output /tmp/hermes-memory-canary.json
```

The report is evidence-owned by the source tree and contains only synthetic
content, sanitized counts/scores, local fixture backup paths, and one rollout
recommendation. It must not read production memories, call SaaS memory APIs,
open listeners, or mutate live provider config.
