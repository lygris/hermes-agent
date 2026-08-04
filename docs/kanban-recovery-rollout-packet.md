# Kanban automatic recovery rollout packet

Status: disabled by default. No live deployment, restart, config, credential, branch cleanup, merge, or device action is part of this packet.

## What this adds

The recovery controller is a bounded reconciliation pass for queue-state failures only. It may:

- reclaim/retry/promote the same deterministic queue failures the dispatcher already understands;
- apply bounded retry backoff through `tasks.recovery_not_before`;
- materialize exactly one independent reviewer task for an explicitly declared exact open GitHub PR, when checks/policy prerequisites are met;
- terminalize source-only cards after exact GitHub PR readback proves the declared PR head is merged or closed.

It must not:

- merge, deploy, restart Hermes, mutate credentials/permissions, actuate devices, delete data/branches/worktrees, approve spending, or infer authority from comments, labels, task prose, or arbitrary PR URLs.

## Required typed authority

Reviewer materialization and PR terminalization require `tasks.recovery_metadata` JSON. Free-form comments are ignored.

Reviewer example:

```json
{
  "version": 1,
  "allowed_actions": ["materialize_reviewer"],
  "github_pr": {
    "owner": "Nesseth-Inc",
    "repo": "hermes-agent",
    "number": 123,
    "head_sha": "abc123"
  },
  "checks": {"require_passed": true},
  "review": {
    "required": true,
    "reviewer_assignee": "local-work",
    "require_independent": true
  }
}
```

Source-only terminalization example:

```json
{
  "version": 1,
  "source_only": true,
  "allowed_actions": ["terminalize_pr_closed"],
  "github_pr": {
    "owner": "Nesseth-Inc",
    "repo": "hermes-agent",
    "number": 123,
    "head_sha": "abc123"
  }
}
```

Set metadata:

```bash
hermes kanban recovery-metadata <task_id> --set '<json>'
```

Clear metadata:

```bash
hermes kanban recovery-metadata <task_id> --clear
```

## Dry-run canary

Before enabling live recovery:

```bash
hermes kanban reconcile-recovery --json
```

Expected behavior:

- `dry_run: true`
- only typed actions are reported for PR/reviewer/terminalization paths
- ambiguous PR metadata reports `blocked_ambiguous` diagnostics instead of taking action
- untyped prose-only cards are not completed or reviewer-materialized

Post-merge/deploy canaries to inspect after source review and live activation:

- board `agent-tooling`, task `t_cb376c3b`: Hallmark pilot blocked after protocol violation. Recovery must identify it deterministically and propose/perform only its allowed typed retry/reviewer action.
- board `idea-research`, task `t_5c08d06f`: clean `rc=0` without terminal call and `max_retries=1`. Recovery must identify it deterministically and propose/perform only its allowed typed retry/reviewer action.

Do not use those live cards while coding this PR.

## Enable

After dry-run output is reviewed:

```yaml
kanban:
  recovery_enabled: true
  recovery_reconcile_limit: 100
  recovery_retry_backoff_base_seconds: 60
  recovery_retry_backoff_max_seconds: 900
```

Then restart the gateway in the normal maintenance window so the embedded dispatcher reads the new config.

## Rollback

Set:

```yaml
kanban:
  recovery_enabled: false
```

Restart the gateway. Existing `recovery_metadata` remains inert and can be cleared per task with `hermes kanban recovery-metadata <task_id> --clear`.

## Verification commands

```bash
python -m py_compile hermes_cli/kanban_recovery.py hermes_cli/kanban_db.py hermes_cli/kanban.py gateway/kanban_watchers.py hermes_cli/config_defaults.py
uv run --extra dev pytest tests/hermes_cli/test_kanban_recovery_controller.py -q
uv run --extra dev pytest tests/hermes_cli/test_kanban_supersession_recovery.py tests/hermes_cli/test_kanban_reclaim_claim_lock_guard.py tests/hermes_cli/test_kanban_per_profile_cap.py tests/hermes_cli/test_kanban_cli_dispatch_passthrough.py tests/hermes_cli/test_kanban_diagnostics.py tests/hermes_cli/test_kanban_recovery_controller.py -q
uv run --extra dev ruff check hermes_cli/kanban_recovery.py hermes_cli/kanban_db.py hermes_cli/kanban.py gateway/kanban_watchers.py hermes_cli/config_defaults.py tests/hermes_cli/test_kanban_recovery_controller.py
git diff --check
```
