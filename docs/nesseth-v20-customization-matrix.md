# Nesseth v0.20 clean-base customization matrix

Original clean-overlay task: `t_d889446a`
Release-tag refresh task: `t_21cb37bc`
Workspace: `/opt/data/kanban/boards/codex-remediation/workspaces/t_21cb37bc`
Branch: `codex/port-local-patches-v2026.8.3`
Base: upstream `NousResearch/hermes-agent` tag `v2026.8.3` / `3c27eb6234bf91b8ceee9e9071591b31e9b148cb` / package `0.20.0`
Fork comparison point at task start: `Nesseth-Inc/hermes-agent` default `main` / `3689ca2fa69a39c7921d5ca05310f53dc4f6b19e`
Superseded follow-up: PR #28 / `codex/fix-pr-workflow-topology-triggers` / `7bf483648baf792902a6e0a8284291143d5de240` was inspected but not chased; this refresh ports the source-owned fork stack from the release tag instead of continuing that PR.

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
| Recovery controller and desired-state semantics around live gateway/container startup. | PR #16 `ea8e2c71` merged to fork `main` before this refresh. | RETAINED VIA MAIN | Ported as part of the source-owned runtime/container hardening overlay. No live service-manager action is performed by this source port. |
| Kanban profile preflight for root-owned/unreadable worker profile paths. | PR #19 `7eea3f3b` merged to fork `main` as `823674debbab3676386df06e00dccfbb0cf16c4c`; later root-owned task log/file repair PRs also merged into fork `main`. | RETAINED VIA MAIN | The release-port branch contains the merged fork-main implementation and tests as source code on top of the upstream release tag. |
| Disabled Antigravity harness / `a2a`-like external agent connector. | Open PR #17 `b1c7be2c`; overlap only in shared registry/toolset files from the Kanban supersession port. Upstream v0.20 already ships an A2A platform plugin under `plugins/platforms/a2a`. | HELD / UPSTREAM | The PR-owned Antigravity tool is not absorbed. Upstream A2A v1.0 plugin is retained as upstream code; no additional harness is added here. |
| A2A served-profile and secret-file support. | PR #25 `e3a574706` merged to fork `main`; exact fork-main source changed `plugins/platforms/a2a/*`, plugin docs, and targeted A2A tests. | RETAINED VIA MAIN | Ported as the `feat(a2a): retain served-profile secret file support` commit. Open PR #21 (`feat/a2a-codex-interoperability-pilot`) remains separate and is not absorbed. |
| Linear-authoritative Kanban dispatch service / Command Desk contracts. | PR #18 `68a0ed6a` is closed unmerged. | SKIPPED | Not absorbed. The v0.20 overlay does not include `hermes_cli/linear_dispatch.py`, Linear docs, or workflow services. |
| MCP fail-fast on non-MCP JSON endpoints. | Open PR #13 `dbbd50a4`. | HELD | Not absorbed; no MCP code changed in this overlay. |
| Local memory shadow facade. | Open PR #14 `91b6d48c`. | HELD | Not absorbed; no `agent/local_memory_shadow.py` added. Upstream memory provider and context-engine code remains intact. |
| Git LFS runtime image support. | Open PR #15 `bec9a9bd`. | HELD | Not absorbed; Dockerfile is unchanged by this overlay. Image/runtime mutation remains outside this card unless CI builds this exact source. |
| Label-rerun without `gh`. | PR #8 `00577601` merged to fork `main`; follow-up PR #26 collapsed/slimmed the private mirror CI gate. | RETAINED VIA MAIN | Ported through the `ci: retain Nesseth mirror gates on release base` commit with source-owned CI helper scripts and tests. |
| Open follow-up PRs after fork-main snapshot. | PR #21 (A2A Codex interop pilot), #22 (remove decommissioned Windows lint gate), #24 (skill metadata ownership); Dependabot PRs #5/#6 remain open while #3/#4/#7 are merged. | HELD | Not absorbed into this release-port branch. This task ports the current source-owned fork `main` stack plus the release-port receipt, not every open follow-up branch. |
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
- focused Kanban and CI regression tests under `tests/hermes_cli/` and `tests/ci/`
- `.github/` and `scripts/ci/` retained from fork main for Nesseth CI/security environment
- contributor mapping files for upstream-tag/local Kanban commit authors

## Safety attestation

This source overlay does not call live s6, service-manager start/stop/restart/install/uninstall, Docker/Portainer/Compose mutation, Discord or Linear mutation, credential mutation, public listener creation, force-push, branch deletion, merge, or deployment. The recovery controller is disabled by default and limited to board-source state transitions plus GitHub readback when explicitly configured with recovery metadata.
