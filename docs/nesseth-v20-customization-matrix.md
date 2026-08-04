# Nesseth v0.20 clean-base customization matrix

Task: `t_d889446a`
Workspace: `/opt/data/kanban/boards/agent-tooling-adaptations/workspaces/t_d889446a`
Branch: `codex/clean-v2026.8.3-nesseth-overlay`
Base: upstream `NousResearch/hermes-agent` tag `v2026.8.3` / `3c27eb6234bf91b8ceee9e9071591b31e9b148cb` / package `0.20.0`
Fork comparison point at task start: `Nesseth-Inc/hermes-agent` default `main` / `b02a5f8e21f74f34ea78db25d793677cff4f6995`
Post-reconciliation fork `main`: `823674debbab3676386df06e00dccfbb0cf16c4c` (includes merged PR #19)
Open PR inventory captured in: `../receipts/fetch_receipt.json` and `../receipts/open_prs.md`

## Disposition key

- RETAINED: reimplemented/ported as the minimal Nesseth overlay on the upstream tag.
- UPSTREAM: upstream v0.20 already supplies or supersedes the behavior; old patch omitted.
- HELD: owned by an open fork PR or unclear; not silently absorbed.
- OBSOLETE: intentionally omitted.

## Before/after matrix

| Capability / patch family | Source evidence | Disposition | v0.20 after-state |
|---|---|---:|---|
| Kanban supersession hardening: scoped worker completion must use the current run id, goal-mode CLI completion cannot bypass the judge, review-required blocks do not trip unblock-loop recurrence, and structured PR handoffs prevent duplicate respawns. | Fork commit `a2d951e4a`; receipts `fork_only_commit_files.txt`, `custom_commit_key_diffs.txt`. | RETAINED | Ported narrowly into `hermes_cli/kanban.py`, `hermes_cli/kanban_db.py`, `hermes_cli/goals.py`, `model_tools.py`, `toolsets.py`, and targeted tests. This is still absent upstream except adjacent sticky-block/goal-mode machinery, so the fork controls are kept. |
| Kanban profile ownership / profile worker cap controls: `max_in_progress_by_profile`, resource-pool caps, and global enforcement under the board dispatch lock. | Fork commits `bbda2ac93`, `33b4810bb`, `cb4fd8cb3`, `c4f77fb45`; upstream grep in `upstream_v20_feature_grep.txt` shows only scalar `max_in_progress_per_profile`. | RETAINED | Ported mapping/pool controls, diagnostics, CLI/gateway passthrough, and lock regression coverage. Upstream scalar cap remains as fallback; mapping/pool config takes precedence where applicable. |
| Bounded recovery controller: source-owned recovery metadata, retry backoff, exact PR readback, reviewer materialization, and source-only supersession/terminalization. | Fork main PR #12 merge `b02a5f8e2`; old blocked task `t_6048808d` demanded this behavior; receipts `old_task_readonly_evidence.txt` and fork commit files. | RETAINED | Ported as disabled-by-default `hermes_cli/kanban_recovery.py`, additive `recovery_metadata` / `recovery_not_before` schema fields, and gateway tick integration behind `kanban.recovery_enabled: false`. It performs no merge/deploy/restart/credential/live action. |
| Command/comment event cursor hardening for same-second handoffs. | Fork `a2d951e4a`; kanban-worker skill pitfall also records this exact class. | RETAINED | `add_comment()` now stores `comment_id` in the `commented` event payload; active-PR respawn guard uses the durable event cursor instead of comparing integer seconds alone. |
| Recovery controller and desired-state semantics around live gateway/container startup. | Fork PR #16 `ea8e2c71` / `fix/default-gateway-desired-state`; upstream grep shows `hermes_cli/container_boot.py` already has desired-state reconciliation. | HELD | Not absorbed. PR #16 remains independently owned/open. The clean overlay keeps only source-side Kanban recovery and does not modify container boot desired-state code or service-manager behavior. |
| Kanban profile preflight for root-owned/unreadable worker profile paths. | PR #19 `7eea3f3b` merged to fork `main` as `823674debbab3676386df06e00dccfbb0cf16c4c`; this branch was then reconciled with fork `main` by merge commit `1a518266`. | RETAINED VIA MAIN | No longer held separately after PR #19 merged. The PR #20 branch now contains the merged main implementation and tests as a normal descendant, without rewriting PR #19 or changing its branch. |
| Disabled Antigravity harness / `a2a`-like external agent connector. | Open PR #17 `63614a82`; overlap only in shared registry/toolset files from the Kanban supersession port. Upstream v0.20 already ships an A2A platform plugin under `plugins/platforms/a2a`. | HELD / UPSTREAM | The PR-owned Antigravity tool is not absorbed. Upstream A2A v1.0 plugin is retained as upstream code; no additional harness is added here. |
| Linear-authoritative Kanban dispatch service / Command Desk contracts. | Open PR #18 `d89fb667`; recent Kanban handoff says CI green/mergeable. | HELD | Not absorbed. The v0.20 overlay does not include `hermes_cli/linear_dispatch.py`, Linear docs, or workflow services. Command Desk callback is handled by this task handoff, not by code mutation. |
| MCP fail-fast on non-MCP JSON endpoints. | Open PR #13 `dbbd50a4`. | HELD | Not absorbed; no MCP code changed in this overlay. |
| Local memory shadow facade. | Open PR #14 `91b6d48c`. | HELD | Not absorbed; no `agent/local_memory_shadow.py` added. Upstream memory provider and context-engine code remains intact. |
| Git LFS runtime image support. | Open PR #15 `bec9a9bd`. | HELD | Not absorbed; Dockerfile is unchanged by this overlay. Image/runtime mutation remains outside this card unless CI builds this exact source. |
| Label-rerun without `gh`. | Open PR #8 `00577601`. | HELD | Not absorbed; CI workflow/helper code unchanged by this overlay. |
| Dependabot Actions bumps PRs #3, #4, #5, #6, #7. | Open PR inventory. | HELD | Not absorbed. Workflow dependency bump PRs remain independent. |
| Nesseth fork CI adapters: self-hosted runner placement, local OSV scanner wrapper that does not require GitHub Code Security SARIF upload, existing review-label implementation, and contributor mapping files. | CI run for PR #20 initially failed on upstream public-repo OSV SARIF upload (`Code Security must be enabled`), contributor mappings, and CI-sensitive review label noise caused by upstream workflow diff. Fork main already had private-repo CI adaptations. | RETAINED | `.github/` and `scripts/ci/` are retained from fork `main` as Nesseth environment overlay; contributor mapping files are added for the clean upstream-tag history and local Kanban author. This avoids mutating repository rules or applying labels while preserving source/runtime overlay minimality. |
| Bounded auto-injected provider/Honcho memory context. | Fork commit `9e07260e2` and `46caa698b`; upstream v0.20 evidence in `memory_disposition_evidence.txt` shows `agent/context_engine.py` has `MEMORY_CONTEXT_MAX_CHARS=6000`, truncation marker, Honcho `context_tokens`, and memory-provider tools. | UPSTREAM | Old fork patch omitted. Upstream v0.20 already bounds/sanitizes provider memory context through the context engine and Honcho provider. No fork observability module added. |
| Shared Agent-Wiki/team memory and sanitization. | Agent-Wiki page `projects/hermes-shared-memory-layer.md`; upstream evidence in `redaction_bounded_evidence.txt` shows memory fences and streaming scrubber; `agent-wiki-context` says worker profiles should read but not promote. | UPSTREAM / HELD | Upstream v0.20 memory-provider plugin architecture, memory-context fence sanitizer, and redaction are retained. No old `team_wiki` core tool is reintroduced; Agent-Wiki remains an external/private context source, not a core overlay. |
| Bounded output, credential/log redaction, and memory-context leak scrubbers. | Upstream evidence `redaction_bounded_evidence.txt`: `agent/bounded_response.py`, `agent/redact.py`, compaction redaction, streaming context scrubber tests. | UPSTREAM | Old local scrubber patches omitted; upstream v0.20 has broader, current coverage. Overlay does not weaken these paths. |
| Three-risk-tier policy and Discord Tier 3 approval routing. | Upstream evidence `approval_risk_disposition_evidence.txt` shows unified `tools/approval.py`, Codex approval bridge, replay cleanup for stale dangerous confirmations, shell hook approvals, and gateway authz. Fork main has no distinct `risk tier` implementation beyond upstream. | UPSTREAM | No fork risk-tier code added. Upstream approval system is retained. No Discord mutation or Tier 3 live approval route is changed. |
| Gateway/worker profile routing and durable event/wake behavior. | Upstream evidence `upstream_hooks_webhooks_memory_evidence.txt` shows Kanban notifier wake self-posts, profile-scoped delivery, lifecycle hooks, and `HERMES_KANBAN_BOARD` worker pinning. | UPSTREAM + RETAINED caps | Upstream wake/profile routing remains. The overlay only adds profile/pool cap controls and recovery pre-dispatch reconciliation. |
| A2A, webhooks, approval hooks, citations, plugin lifecycle, Honcho/OpenViking, updater/runtime, schema/config migrations. | Upstream evidence `upstream_hooks_webhooks_memory_evidence.txt`, `redaction_bounded_evidence.txt`; v0.20 tree includes `agent/outbound_webhooks.py`, `plugins/platforms/a2a`, plugin lifecycle hooks, memory providers, and updater/runtime code. | UPSTREAM | Omitted from overlay. Upstream v0.20 supplies these surfaces; this branch does not replay older fork deletions/additions or touch live runtime/deploy code. |
| Historical task `t_6048808d` integration merge commit `88336631e`. | `kanban_show(t_6048808d)` and `old_task_readonly_evidence.txt`. | OBSOLETE evidence only | Not used as base and not mutated. It proves why a clean-base port is required; the actual branch starts from exact upstream tag `3c27eb6`. |

## Final overlay file set

Expected source overlay files after the matrix is staged:

- `cli.py`
- `gateway/kanban_watchers.py`
- `hermes_cli/config_defaults.py`
- `hermes_cli/goals.py`
- `hermes_cli/kanban.py`
- `hermes_cli/kanban_db.py`
- `hermes_cli/kanban_diagnostics.py`
- `hermes_cli/kanban_recovery.py`
- `hermes_cli/tools_config.py`
- `model_tools.py`
- `toolsets.py`
- `docs/nesseth-v20-customization-matrix.md`
- focused Kanban regression tests under `tests/hermes_cli/`
- `.github/` and `scripts/ci/` retained from fork main for Nesseth CI/security environment
- contributor mapping files for upstream-tag/local Kanban commit authors

## Safety attestation

This source overlay does not call live s6, service-manager start/stop/restart/install/uninstall, Docker/Portainer/Compose mutation, Discord or Linear mutation, credential mutation, public listener creation, force-push, branch deletion, merge, or deployment. The recovery controller is disabled by default and limited to board-source state transitions plus GitHub readback when explicitly configured with recovery metadata.
