# Proposed bounded memory production config and rollback packet

Status: proposal only. Do not apply without review.

## Production config proposal

Target: keep current memory.provider unchanged while bounding automatic provider context.

```yaml
memory:
  memory_enabled: true
  user_profile_enabled: true
  provider: honcho   # preserve current production provider if already set
  auto_injection_max_chars: 3000
  auto_injection_provider_max_chars: 2000
  auto_injection_prefetch_timeout_seconds: 0.5
```

If Honcho remains the provider, pair the Hermes-side cap with a Honcho config that keeps the 30s dialectic path out of auto-injection:

```json
{
  "recallMode": "hybrid",
  "contextTokens": 500,
  "dialecticCadence": 999999,
  "firstTurnDialecticWait": 0,
  "firstTurnBaseWait": 0.5,
  "dialecticMaxChars": 600
}
```

Safer alternative after the synthetic pilot:

```json
{
  "recallMode": "tools",
  "initOnSessionStart": false
}
```

This leaves honcho_profile/search/context/reasoning tools available but removes automatic Honcho context injection entirely.

## Rollout checklist

1. Back up config files and provider native config only; do not export raw memories into logs.
2. Apply config in staging or a temporary profile first.
3. Run synthetic prompt suite using `docs/memory-bounded-tools-first-pilot.yaml`.
4. Inspect sanitized metrics only:
   - p95 auto-injection chars <= 3000
   - p95 provider contribution chars <= 2000
   - p95 added auto latency <= 500 ms
   - no 30s dialectic warnings in auto path
   - explicit memory tools still return deeper results
   - context breakdown reports sanitized auto-memory metrics

5. Only then consider production config change.

## Rollback

Revert only the config keys changed in this packet:

```yaml
memory:
  auto_injection_max_chars: 3000                       # remove to return to build default
  auto_injection_provider_max_chars: 2000              # remove to return to build default
  auto_injection_prefetch_timeout_seconds: 0.5         # remove to return to build default
```

If Honcho native config was changed, restore the backed-up honcho.json. Restart the affected Hermes process/gateway so the provider and cached system prompts are rebuilt.

No database rollback is required for this source change because it only shapes automatic context injection and sanitized observability; it does not migrate provider storage or mutate production memories.

## Cross-client facade recommendation

Expose the selected memory layer to Codex through a separate MCP or narrow HTTP facade rather than modifying Codex-generated `~/.codex/memories`. The facade should provide explicit search/add/update/delete/export with namespace + actor separation, provenance, retention, bounded result caps, and backup/restore. Keep Agent-Wiki as canonical durable project knowledge and use dedupe metrics to prevent duplicate injection across Codex local memory, Agent-Wiki snippets, and provider recall.
