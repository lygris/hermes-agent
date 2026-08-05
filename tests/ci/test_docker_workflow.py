"""Regression tests for fork-safe Docker build proof CI."""

from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "docker.yml"


def test_pr_docker_build_is_not_limited_to_upstream_repo() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")

    assert (
        "if: github.event_name == 'pull_request' || github.repository == 'NousResearch/hermes-agent'"
        in workflow
    )
    assert "build:\n    if: github.repository == 'NousResearch/hermes-agent'" not in workflow


def test_docker_publish_remains_upstream_only() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")

    assert (
        "publish:\n    if: github.repository == 'NousResearch/hermes-agent'"
        in workflow
    )
    assert "merge:\n    if: github.repository == 'NousResearch/hermes-agent'" in workflow