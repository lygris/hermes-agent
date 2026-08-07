"""Regression tests for CI runtime/tooling environment passthroughs."""

from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_run_tests_preserves_prebuilt_docker_image_override() -> None:
    script = (ROOT / "scripts" / "run_tests.sh").read_text(encoding="utf-8")

    assert '${HERMES_TEST_IMAGE:+HERMES_TEST_IMAGE="$HERMES_TEST_IMAGE"}' in script


def test_docs_site_workflow_installs_required_npm_engine() -> None:
    workflow = (ROOT / ".github" / "workflows" / "docs-site-checks.yml").read_text(
        encoding="utf-8"
    )

    assert "node-version: 22" in workflow
    assert "npm install -g npm@11.17.0" in workflow