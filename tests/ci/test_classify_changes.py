"""Tests for scripts/ci/classify_changes.py.

Check some common patterns of file modifications and the CI lanes they should run.
We should always fail open. We may run a lane we didn't need, never skip one a
change could have broken.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[2] / "scripts" / "ci" / "classify_changes.py"
_spec = importlib.util.spec_from_file_location("classify_changes", _PATH)
if _spec is None or _spec.loader is None:
    raise ImportError("Failed to load classify_changes.py")
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
classify = _mod.classify
ci_review_files = _mod.ci_review_files

DEFAULT = {
    "python": True,
    "frontend": True,
    "docker_meta": True,
    "site": True,
    "scan": True,
    "deps": True,
    "npm_lock": True,
    "mcp_catalog": False,
    "a2a": True,
    "a2a_only": False,
    "ci_only": False,
    "docker_only": False,
    "ci_review": True,
}


def _lanes(
    python=False,
    frontend=False,
    site=False,
    scan=False,
    deps=False,
    npm_lock=False,
    mcp_catalog=False,
    a2a=False,
    a2a_only=False,
    ci_only=False,
    docker_only=False,
    docker_meta=False,
    ci_review=False,
) -> dict[str, bool]:
    return {
        "python": python,
        "frontend": frontend,
        "docker_meta": docker_meta,
        "site": site,
        "scan": scan,
        "deps": deps,
        "npm_lock": npm_lock,
        "mcp_catalog": mcp_catalog,
        "a2a": a2a,
        "a2a_only": a2a_only,
        "ci_only": ci_only,
        "docker_only": docker_only,
        "ci_review": ci_review,
    }


CASES = {
    "docs-only → nothing heavy": (["README.md", "docs/guide.md"], _lanes()),
    "python source → python": (["run_agent.py"], _lanes(python=True, scan=True)),
    "dep manifest → python": (["pyproject.toml"], _lanes(python=True, scan=True, deps=True)),
    "uv.lock → python": (["uv.lock"], _lanes(python=True)),
    "ts package → frontend": (["apps/desktop/src/app.tsx"], _lanes(frontend=True)),
    "ui-tui → frontend": (["ui-tui/src/entry.ts"], _lanes(frontend=True)),
    # Lockfile bump shifts every TS package's tree, but not the Python suite.
    "root lockfile → frontend, not python": (["package-lock.json"], _lanes(frontend=True, npm_lock=True)),
    "nested lockfile → npm_lock": (["website/package-lock.json"], _lanes(site=True, npm_lock=True)),
    "docker gitnexus lockfile → docker meta + npm_lock": (
        ["docker/gitnexus/package-lock.json"],
        _lanes(docker_meta=True, npm_lock=True, docker_only=True),
    ),
    "website → site": (["website/docs/intro.md"], _lanes(site=True)),
    # SKILL.md reads like docs, but the skill-doc tests read skills/, so a
    # skill edit must still run Python.
    "skill md → python + site": (["skills/github/SKILL.md"], _lanes(python=True, site=True)),
    "dockerfile → docker meta": (
        ["Dockerfile"],
        _lanes(docker_meta=True, docker_only=True),
    ),
    "docker source and tests → focused Docker": (
        ["Dockerfile", "tests/docker/test_git_lfs_runtime.py"],
        _lanes(python=True, scan=True, docker_meta=True, docker_only=True),
    ),
    "docker test alone → broad Python fallback": (
        ["tests/docker/test_git_lfs_runtime.py"],
        _lanes(python=True, scan=True),
    ),
    "mixed Docker and product source → broad Python plus Docker": (
        ["Dockerfile", "run_agent.py"],
        _lanes(python=True, scan=True, docker_meta=True),
    ),
    "removed Dockerfile → broad Python plus Docker": (
        ["removed\tDockerfile\t"],
        _lanes(python=True, docker_meta=True),
    ),
    # Unknown top-level file keeps Python on rather than risk a silent skip.
    "unknown toplevel → python": (["Makefile"], _lanes(python=True)),
    "mixed docs+python → python": (["README.md", "agent/x.py"], _lanes(python=True, scan=True)),
    "mixed docs+frontend → frontend": (["README.md", "apps/x.tsx"], _lanes(frontend=True)),
    # Supply-chain lanes
    ".pth file → scan": (["evil.pth"], _lanes(python=True, scan=True)),
    "setup.py → scan": (["setup.py"], _lanes(python=True, scan=True)),
    "mcp catalog manifest → mcp_catalog": (
        ["optional-mcps/foo/manifest.yaml"],
        _lanes(python=True, mcp_catalog=True),
    ),
    "mcp_catalog.py → mcp_catalog": (
        ["hermes_cli/mcp_catalog.py"],
        _lanes(python=True, scan=True, mcp_catalog=True),
    ),
    "a2a plugin source → focused a2a validation, not broad python": (
        ["plugins/platforms/a2a/protocol.py"],
        _lanes(scan=True, a2a=True, a2a_only=True),
    ),
    "a2a modified tsv → focused a2a validation": (
        ["modified\tplugins/platforms/a2a/protocol.py\t"],
        _lanes(scan=True, a2a=True, a2a_only=True),
    ),
    "a2a added tsv → focused a2a validation": (
        ["added\tplugins/platforms/a2a/new_helper.py\t"],
        _lanes(scan=True, a2a=True, a2a_only=True),
    ),
    "a2a docs → site + a2a validation": (
        ["website/docs/user-guide/messaging/a2a.md"],
        _lanes(site=True, a2a=True, a2a_only=True),
    ),
    "a2a implementation+tests+docs → focused a2a validation": (
        [
            "plugins/platforms/a2a/adapter.py",
            "plugins/platforms/a2a/protocol.py",
            "plugins/platforms/a2a/tools.py",
            "tests/plugins/test_a2a_plugin.py",
            "tests/plugins/test_a2a_phase23.py",
            "website/docs/user-guide/messaging/a2a.md",
        ],
        _lanes(site=True, scan=True, a2a=True, a2a_only=True),
    ),
    "a2a test change → focused a2a validation": (
        ["tests/plugins/test_a2a_phase23.py"],
        _lanes(scan=True, a2a=True, a2a_only=True),
    ),
    "shared conftest → broad python fallback": (
        ["tests/conftest.py"],
        _lanes(python=True, scan=True),
    ),
    "shared gateway import path → broad python fallback": (
        ["gateway/config.py"],
        _lanes(python=True, scan=True),
    ),
    "mixed a2a + shared core → broad python fallback plus a2a": (
        ["plugins/platforms/a2a/protocol.py", "gateway/platforms/base.py"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "a2a security module → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/security.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "a2a security docs → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/security.md\t"],
        _lanes(python=True, a2a=True),
    ),
    "future a2a auth module → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/auth_policy.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future a2a oauth module → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/oauth.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future a2a token verifier → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/token_verifier.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future a2a hmac signer → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/hmac_signer.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future a2a crypto keys → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/crypto_keys.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future a2a policy module → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/policy_rules.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future a2a schema module → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/schema.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future a2a openapi module → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/openapi_client.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future a2a contract module → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/contract.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future generated a2a path → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/generated/client.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "benign a2a tokenized non-risk implementation stays focused": (
        ["modified\tplugins/platforms/a2a/context_menu.py\t"],
        _lanes(scan=True, a2a=True, a2a_only=True),
    ),
    "benign a2a substring does not trip tiny token match": (
        ["modified\tplugins/platforms/a2a/keynote_helper.py\t"],
        _lanes(scan=True, a2a=True, a2a_only=True),
    ),
    "future a2a ci-sensitive path → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/ci_workflow.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future previous a2a auth path → broad python fallback plus a2a": (
        ["renamed\tplugins/platforms/a2a/protocol.py\tplugins/platforms/a2a/auth_policy.py"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "future previous a2a oidc session path → broad python fallback plus a2a": (
        ["renamed\tplugins/platforms/a2a/protocol.py\tplugins/platforms/a2a/oidc_session.py"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "mixed benign and risky a2a paths → broad python fallback plus a2a": (
        [
            "modified\tplugins/platforms/a2a/protocol.py\t",
            "modified\tplugins/platforms/a2a/security.py\t",
        ],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "a2a file deletion metadata → broad python fallback plus a2a": (
        ["removed\tplugins/platforms/a2a/protocol.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "a2a file rename metadata → broad python fallback plus a2a": (
        ["renamed\tplugins/platforms/a2a/protocol_v2.py\tplugins/platforms/a2a/protocol.py"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "a2a python renamed to docs → broad python fallback plus a2a": (
        ["renamed\tdocs/a2a_protocol.md\tplugins/platforms/a2a/protocol.py"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "a2a docs renamed to unrelated prose → broad python fallback plus a2a": (
        ["renamed\tREADME.md\twebsite/docs/user-guide/messaging/a2a.md"],
        _lanes(python=True, site=True, a2a=True),
    ),
    "docs deletion metadata → broad python fallback": (
        ["removed\tdocs/guide.md\t"],
        _lanes(python=True),
    ),
    "python deletion metadata → broad python fallback": (
        ["removed\trun_agent.py\t"],
        _lanes(python=True, scan=True),
    ),
    "copied a2a source metadata → broad python fallback plus a2a": (
        ["copied\tplugins/platforms/a2a/protocol_copy.py\tplugins/platforms/a2a/protocol.py"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "unknown status tsv → broad python fallback plus a2a": (
        ["frobnicated\tplugins/platforms/a2a/protocol.py\t"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "malformed status tsv → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/protocol.py"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "modified tsv with previous filename → broad python fallback plus a2a": (
        ["modified\tplugins/platforms/a2a/protocol.py\tdocs/old_protocol.md"],
        _lanes(python=True, scan=True, a2a=True),
    ),
    "workflow renamed out → ci_review and broad python fallback": (
        ["renamed\tREADME.md\t.github/workflows/ci.yml"],
        _lanes(python=True, ci_review=True),
    ),
    # CI-sensitive files require explicit review label.
    "eslint config → ci_review": (
        ["apps/desktop/eslint.config.mjs"],
        _lanes(frontend=True, ci_review=True),
    ),
    "shared eslint config → ci_review": (
        ["eslint.config.shared.mjs"],
        _lanes(python=True, ci_review=True),
    ),
    "ui-tui eslint config → ci_review": (
        ["ui-tui/eslint.config.mjs"],
        _lanes(frontend=True, ci_review=True),
    ),
    "web eslint config → ci_review": (
        ["web/eslint.config.js"],
        _lanes(frontend=True, ci_review=True),
    ),
    "shared package eslint config → ci_review": (
        ["apps/shared/eslint.config.mjs"],
        _lanes(frontend=True, ci_review=True),
    ),
    "bootstrap-installer eslint config → ci_review": (
        ["apps/bootstrap-installer/eslint.config.mjs"],
        _lanes(frontend=True, ci_review=True),
    ),
    "prettier config → ci_review": (
        [".prettierrc"],
        _lanes(python=True, ci_review=True),
    ),
    "workflow yml → ci_review + python only": (
        [".github/workflows/typecheck.yml"],
        _lanes(python=True, ci_only=True, ci_review=True),
    ),
    "a2a workflow yml → ci_review + python + a2a": (
        [".github/workflows/a2a-plugin.yml"],
        _lanes(python=True, a2a=True, ci_only=True, ci_review=True),
    ),
    "actionlint config → ci_review + python only": (
        [".github/actionlint.yaml"],
        _lanes(python=True, ci_only=True, ci_review=True),
    ),
    "composite action → ci_review + python only": (
        [".github/actions/retry/action.yml"],
        _lanes(python=True, ci_only=True, ci_review=True),
    ),
    # Normal desktop source doesn't trigger ci_review.
    "desktop src → no ci_review": (
        ["apps/desktop/src/app.tsx"],
        _lanes(frontend=True),
    ),
    # CI config stays in the single always-on job/topology path, not product
    # JS/docs/Docker lanes; empty/blank diffs still fail open to everything.
    ".github change → focused CI + ci_review": (
        [".github/workflows/tests.yml"],
        _lanes(python=True, ci_only=True, ci_review=True),
    ),
    "action change → focused CI + ci_review": (
        [".github/actions/detect-changes/action.yml"],
        _lanes(python=True, ci_only=True, ci_review=True),
    ),
    "CI implementation and tests → focused CI": (
        [
            "modified\t.github/workflows/ci.yml\t",
            "modified\tscripts/ci/classify_changes.py\t",
            "added\ttests/ci/test_new_contract.py\t",
        ],
        _lanes(python=True, scan=True, ci_only=True, ci_review=True),
    ),
    "mixed workflow and product source → broad Python": (
        [".github/workflows/ci.yml", "run_agent.py"],
        _lanes(python=True, scan=True, ci_review=True),
    ),
    "removed workflow → broad Python fallback": (
        ["removed\t.github/workflows/ci.yml\t"],
        _lanes(python=True, ci_review=True),
    ),
    "empty diff → all": ([], DEFAULT),
    "blank lines → all": (["", "  "], DEFAULT),
}


@pytest.mark.parametrize("files,expected", CASES.values(), ids=CASES.keys())
def test_classify(files, expected):
    assert classify(files) == expected


def test_ci_review_files_returns_only_sensitive_paths_sorted_and_unique():
    assert ci_review_files([
        "apps/desktop/src/app.tsx",
        ".github/workflows/ci.yml",
        "apps/desktop/eslint.config.mjs",
        ".github/workflows/ci.yml",
    ]) == [
        ".github/workflows/ci.yml",
        "apps/desktop/eslint.config.mjs",
    ]


def test_ci_review_files_includes_sensitive_previous_filename():
    assert ci_review_files([
        "renamed\tREADME.md\t.github/workflows/ci.yml",
        "renamed\tdocs/action.md\t.github/actions/detect-changes/action.yml",
    ]) == [
        ".github/actions/detect-changes/action.yml",
        ".github/workflows/ci.yml",
    ]
