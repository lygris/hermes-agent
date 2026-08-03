# Kanban worker-cap deployment/config packet

This PR adds source-owned scheduler support for profile-specific and pool-level Kanban worker caps. It does not deploy, restart Hermes, alter live config, or change credentials.

## Recommended live policy

Goal: all local GPU-backed profiles share one aggregate active Kanban worker, while `copilot-work` can run a small bounded lane of three active Kanban workers.

```yaml
kanban:
  # Optional but useful global guard: local-gpu 1 + copilot 3 = 4 total.
  max_in_progress: 4

  # Backward-compatible scalar fallback for profiles not listed below.
  max_in_progress_per_profile: 1

  # More specific per-profile cap. Mapping wins over the scalar fallback.
  max_in_progress_by_profile:
    copilot-work: 3

  # Pool cap wins over both mapping and scalar caps. This is what prevents
  # local-work and local-research from running simultaneously on the same GPU.
  max_in_progress_pools:
    local-gpu:
      profiles:
        - local-work
        - local-research
        - local-infra
        - local-esphome
        - local-containers
        - local-unraid
      max_in_progress: 1
    copilot:
      profiles:
        - copilot-work
      max_in_progress: 3
```

## Delegated child fan-out

Kanban worker caps only govern dispatcher-spawned worker processes. In-task `delegate_task` fan-out is controlled by existing per-profile config:

```yaml
delegation:
  max_concurrent_children: 1   # recommended for local GPU profiles
```

Recommended live profile split:

- Local GPU profiles (`local-work`, `local-research`, `local-infra`, `local-esphome`, `local-containers`, `local-unraid`): `delegation.max_concurrent_children: 1`.
- `copilot-work`: retain a bounded higher fan-out; `3` is consistent with the Kanban worker lane cap.

## Precedence and behavior

Precedence, highest to lowest:

1. `kanban.max_in_progress_pools`
2. `kanban.max_in_progress_by_profile`
3. `kanban.max_in_progress_per_profile`
4. `kanban.max_in_progress` / `kanban.max_spawn`

Tasks deferred by a profile or pool cap stay `ready` and are retried on later dispatcher ticks. Pool caps count running workers across all non-archived boards and use a shared dispatch lock so two boards cannot race into the same pool. Reclaimed, crashed, timed-out, and completed workers on the active board do not continue consuming pool capacity because the dispatcher performs reclaim/crash/runtime cleanup before computing running counts. The board-wide `max_in_progress` guard applies to both normal ready work and review-only queues.

Unknown profiles, invalid cap values, and duplicate pool membership are ignored with diagnostics rather than blocking unrelated work.

## Rollout steps after merge

1. Pull the reviewed PR into the live Hermes source/image path.
2. Update live `config.yaml` with the Kanban block above.
3. Update local profile `delegation.max_concurrent_children` to `1`; set `copilot-work` to the chosen bounded value.
4. Restart the gateway/dispatcher during an approved window.
5. Verify with:
   - `hermes kanban diagnostics --json`
   - `hermes kanban dispatch --dry-run --json`
   - a mixed local-work/local-research ready queue to confirm only one local pool worker is spawned.

Do not apply this packet until the PR has been reviewed and merged.
