"""Tests for scripts/ci/classify_changes.py.

Check some common patterns of file modifications and the CI lanes they should run.
We should always fail open. We may run a lane we didn't need, never skip one a
change could have broken.
"""

from __future__ import annotations

import importlib.util
import re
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
    "python_prod": True,
    "frontend": True,
    "docker": True,
    "docker_meta": True,
    "nix": True,
    "site": True,
    "scan": True,
    "deps": True,
    "uv_lock": True,
    "npm_lock": True,
    "installer": True,
    "rust": True,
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
    uv_lock=False,
    npm_lock=False,
    installer=False,
    rust=False,
    mcp_catalog=False,
    a2a=False,
    a2a_only=False,
    ci_only=False,
    docker_only=False,
    docker_meta=False,
    ci_review=False,
    python_prod=None,
    nix=None,
    docker=None,
) -> dict[str, bool]:
    # python_prod tracks python except for tests-only diffs; default it to
    # python so the majority of cases don't need to spell it out.
    # python_prod tracks python except for tests-only diffs; default it to
    # python so the majority of cases don't need to spell it out.
    #
    # docker and nix are derived: both build the product, so both ride on
    # python_prod and frontend. The image ships the built web assets, and the
    # flake bundles the compiled ui-tui. Pass either explicitly to override.
    _python_prod = python if python_prod is None else python_prod
    _product = _python_prod or frontend
    return {
        "python": python,
        "python_prod": python if python_prod is None else python_prod,
        "docker": (docker_meta or _product) if docker is None else docker,
        "nix": _product if nix is None else nix,
        "frontend": frontend,
        "docker_meta": docker_meta,
        "site": site,
        "scan": scan,
        "deps": deps,
        "uv_lock": uv_lock,
        "npm_lock": npm_lock,
        "installer": installer,
        "rust": rust,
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
    "dep manifest → python": (["pyproject.toml"], _lanes(python=True, scan=True, deps=True, uv_lock=True)),
    "uv.lock → python": (["uv.lock"], _lanes(python=True, uv_lock=True)),
    "ts package → frontend": (["apps/desktop/src/app.tsx"], _lanes(frontend=True)),
    "ui-tui → frontend": (["ui-tui/src/entry.ts"], _lanes(frontend=True)),
    # Lockfile bump shifts every TS package's tree, but not the Python suite.
    "root lockfile → frontend, not python": (["package-lock.json"], _lanes(frontend=True, npm_lock=True)),
    "nested lockfile → npm_lock": (["website/package-lock.json"], _lanes(site=True, npm_lock=True)),
    "docker gitnexus lockfile → docker meta + npm_lock": (
        ["docker/gitnexus/package-lock.json"],
        _lanes(docker_meta=True, npm_lock=True, docker_only=True),
    ),
    "website → site": (["website/docs/intro.md"], _lanes(python=True, site=True)),
    # A website file the Python suite cannot read stays site-only.
    "website config → site": (["website/docusaurus.config.ts"], _lanes(site=True)),
    # uv lock --check re-resolves against PyPI, so it must stay off for any
    # diff that can't desync the lockfile — a registry blip on a docs PR
    # otherwise shows up as a blocking "uv.lock out of sync" red X.
    "docs → no uv_lock": (
        ["website/docs/developer-guide/plugins/index.md"],
        _lanes(python=True, site=True),
    ),
    "frontend → no uv_lock": (["apps/desktop/src/store/profile.ts"], _lanes(frontend=True)),
    # The published CIMD document is asserted about by the Python suite, so a
    # lone edit there must not skip the lane that would catch a bad edit.
    "cimd document → python + site": (
        ["website/static/oauth/client-metadata.json"],
        _lanes(python=True, site=True),
    ),
    # A new docs page must reach llms.txt, and the generator that puts it there
    # has its own tests. Skipping Python on either is how the index drifted to
    # 53% coverage while every PR stayed green.
    "docs page → python + site": (
        ["website/docs/user-guide/bot-mode.md"],
        _lanes(python=True, site=True),
    ),
    "docs generator → python + site": (
        ["website/scripts/generate-llms-txt.py"],
        _lanes(python=True, scan=True, site=True),
    ),
    # SKILL.md reads like docs, but the skill-doc tests read skills/, so a
    # skill edit must still run Python.
    "skill md → python + site": (["skills/github/SKILL.md"], _lanes(python=True, site=True)),
    "dockerfile → docker meta": (
        ["Dockerfile"],
        _lanes(docker_meta=True, docker_only=True),
    ),
    "docker source and tests → focused Docker": (
        ["Dockerfile", "tests/docker/test_git_lfs_runtime.py"],
        _lanes(python=True, scan=True, docker_meta=True, docker_only=True, python_prod=False, nix=False),
    ),
    "docker test alone → broad Python fallback": (
        ["tests/docker/test_git_lfs_runtime.py"],
        _lanes(python=True, scan=True, python_prod=False, docker=False, nix=False),
    ),
    "mixed Docker and product source → broad Python plus Docker": (
        ["Dockerfile", "run_agent.py"],
        _lanes(python=True, scan=True, docker_meta=True),
    ),
    "removed Dockerfile → broad Python plus Docker": (
        ["removed\tDockerfile\t"],
        _lanes(python=True, docker_meta=True, python_prod=False, nix=False),
    ),
    # Only the flake reads these, so they run nix alone. No Python test opens
    # them, unlike pyproject.toml and uv.lock below.
    "nix module → nix only": (["nix/homeManagerModules.nix"], _lanes(nix=True)),
    "flake.nix → nix only": (["flake.nix"], _lanes(nix=True)),
    "flake.lock → nix only": (["flake.lock"], _lanes(nix=True)),
    # A flake-only file must not mask a Python change beside it.
    "nix + python → both": (["nix/checks.nix", "agent/x.py"], _lanes(python=True, scan=True)),
    # Nine checks run the built binary, so product Python is a nix input even
    # when the diff touches no file under nix/.
    "product python → nix": (["hermes_cli/config.py"], _lanes(python=True, scan=True)),
    # tests/ is not packaged, so the built binary cannot change.
    "tests-only → no nix": (
        ["tests/agent/test_foo.py"],
        _lanes(python=True, python_prod=False, scan=True),
    ),
    # Prose cannot change the closure or the binary.
    "docs-only → no nix": (["README.md"], _lanes()),
    # install.ps1 is a shell script Python never imports, but it's also not
    # provably prose, so python stays on (fail-open) alongside the Windows lane.
    "install.ps1 → installer": (["scripts/install.ps1"], _lanes(python=True, installer=True)),
    "installer test → installer": (
        ["scripts/tests/test-install-ps1-longpath.ps1"],
        _lanes(python=True, installer=True),
    ),
    "python source alone → no installer lane": (["run_agent.py"], _lanes(python=True, scan=True)),
    # `.rs` lives under apps/, so it matches `frontend` too. That lane builds
    # TypeScript and cannot notice a Rust error — before `rust` existed it was
    # the ONLY lane a Rust change ran, and the crate's tests never executed.
    "rust source → rust": (
        ["apps/bootstrap-installer/src-tauri/src/powershell.rs"],
        _lanes(frontend=True, rust=True),
    ),
    "cargo lockfile → rust": (
        ["apps/bootstrap-installer/src-tauri/Cargo.lock"],
        _lanes(frontend=True, rust=True),
    ),
    # Non-.rs files in the crate still change what cargo builds.
    "tauri config → rust": (
        ["apps/bootstrap-installer/src-tauri/tauri.conf.json"],
        _lanes(frontend=True, rust=True),
    ),
    "ts source alone → no rust lane": (
        ["apps/bootstrap-installer/src/main.tsx"],
        _lanes(frontend=True),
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
        _lanes(scan=True, a2a=True, a2a_only=True, python_prod=False, docker=False, nix=False),
    ),
    "a2a modified tsv → focused a2a validation": (
        ["modified\tplugins/platforms/a2a/protocol.py\t"],
        _lanes(scan=True, a2a=True, a2a_only=True, python_prod=False, docker=False, nix=False),
    ),
    "a2a added tsv → focused a2a validation": (
        ["added\tplugins/platforms/a2a/new_helper.py\t"],
        _lanes(scan=True, a2a=True, a2a_only=True, python_prod=False, docker=False, nix=False),
    ),
    "a2a docs → site + a2a validation": (
        ["website/docs/user-guide/messaging/a2a.md"],
        _lanes(site=True, a2a=True, a2a_only=True, python_prod=False, docker=False, nix=False),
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
        _lanes(site=True, scan=True, a2a=True, a2a_only=True, python_prod=False, docker=False, nix=False),
    ),
    "a2a test change → focused a2a validation": (
        ["tests/plugins/test_a2a_phase23.py"],
        _lanes(scan=True, a2a=True, a2a_only=True),
    ),
    "shared conftest → broad python fallback": (
        ["tests/conftest.py"],
        _lanes(python=True, scan=True, python_prod=False, docker=False, nix=False),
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
        _lanes(python=True, a2a=True, python_prod=False, docker=False, nix=False),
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
        _lanes(scan=True, a2a=True, a2a_only=True, python_prod=False, docker=False, nix=False),
    ),
    "benign a2a substring does not trip tiny token match": (
        ["modified\tplugins/platforms/a2a/keynote_helper.py\t"],
        _lanes(scan=True, a2a=True, a2a_only=True, python_prod=False, docker=False, nix=False),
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
        _lanes(python=True, python_prod=False, docker=False, nix=False),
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
        ["renamed\tREADME.md\t.github/workflows/ci.yaml"],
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
    "CI control-plane script → focused CI + ci_review": (
        ["scripts/ci/classify_changes.py"],
        _lanes(python=True, scan=True, ci_only=True, ci_review=True),
    ),
    "CI implementation and tests → focused CI": (
        [
            "modified\t.github/workflows/ci.yaml\t",
            "modified\tscripts/ci/classify_changes.py\t",
            "added\ttests/ci/test_new_contract.py\t",
        ],
        _lanes(python=True, scan=True, ci_only=True, ci_review=True),
    ),
    "mixed workflow and product source → broad Python": (
        [".github/workflows/ci.yaml", "run_agent.py"],
        _lanes(python=True, scan=True, ci_review=True),
    ),
    "removed workflow → broad Python fallback": (
        ["removed\t.github/workflows/ci.yaml\t"],
        _lanes(python=True, ci_review=True),
    ),
    "empty diff → all": ([], DEFAULT),
    "blank lines → all": (["", "  "], DEFAULT),
}


@pytest.mark.parametrize("files,expected", CASES.values(), ids=CASES.keys())
def test_classify(files, expected):
    assert classify(files) == expected


_REPO = Path(__file__).resolve().parents[2]


def _yaml(rel: str) -> dict:
    yaml = pytest.importorskip("yaml")
    return yaml.safe_load((_REPO / rel).read_text(encoding="utf-8"))


def test_every_lane_reaches_the_composite_action():
    """The action is the one surface every consumer reads, so it must carry all
    of them — ci.yaml, nix.yml and docker.yml each re-export a different subset.
    """
    lanes = set(classify(["run_agent.py"]))
    action_outputs = set(_yaml(".github/actions/detect-changes/action.yml")["outputs"])
    assert lanes - action_outputs == set(), "lane(s) missing from the composite action's outputs"


def test_ci_jobs_only_gate_on_detect_outputs_that_detect_actually_declares():
    """An ``if`` that reads an undeclared output resolves to the empty string.

    The lane then reports "skipping" on every PR, forever, and nothing goes red
    — there is no error for referencing an output a job never declared. That is
    exactly how the ``rust`` lane shipped dead: the classifier emitted it and
    the composite action re-exported it, but ci.yaml's ``detect`` job did not,
    so ``needs.detect.outputs.rust`` was never anything but "".
    """
    ci = _yaml(".github/workflows/ci.yaml")
    if "detect" in ci["jobs"]:
        declared = set(ci["jobs"]["detect"]["outputs"])
        pattern = r"needs\.detect\.outputs\.(\w+)"
    else:
        # The private mirror folds detection into the required single job, so
        # its consumers read steps.classify.outputs directly. Keep this
        # contract check valid for both the upstream split and mirror shape.
        declared = set(_yaml(".github/actions/detect-changes/action.yml")["outputs"])
        pattern = r"steps\.classify\.outputs\.(\w+)"

    referenced: set[str] = set()
    for job in ci["jobs"].values():
        for expr in _iter_if_expressions(job):
            referenced.update(re.findall(pattern, expr))

    assert referenced, "found no detect-gated jobs — the walk is broken, not the wiring"
    assert referenced - declared == set(), "job(s) gate on an output detect never declares"


def _iter_if_expressions(job: object):
    """Yield every ``if:`` string in a job, including inside its steps."""
    if not isinstance(job, dict):
        return
    if isinstance(cond := job.get("if"), str):
        yield cond
    for step in job.get("steps", []) or []:
        if isinstance(step, dict) and isinstance(cond := step.get("if"), str):
            yield cond


def test_ci_review_files_returns_only_sensitive_paths_sorted_and_unique():
    assert ci_review_files([
        "apps/desktop/src/app.tsx",
        ".github/workflows/ci.yaml",
        "apps/desktop/eslint.config.mjs",
        ".github/workflows/ci.yaml",
    ]) == [
        ".github/workflows/ci.yaml",
        "apps/desktop/eslint.config.mjs",
    ]


def test_ci_review_files_includes_sensitive_previous_filename():
    assert ci_review_files([
        "renamed\tREADME.md\t.github/workflows/ci.yaml",
        "renamed\tdocs/action.md\t.github/actions/detect-changes/action.yml",
    ]) == [
        ".github/actions/detect-changes/action.yml",
        ".github/workflows/ci.yaml",
    ]
