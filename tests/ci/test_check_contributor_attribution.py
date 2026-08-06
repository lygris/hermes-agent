"""Tests for contributor attribution CI helper behavior."""

from __future__ import annotations

import importlib.util
from pathlib import Path

HELPER = Path(__file__).resolve().parents[2] / "scripts" / "ci" / "check_contributor_attribution.py"
spec = importlib.util.spec_from_file_location("check_contributor_attribution", HELPER)
assert spec and spec.loader
check_contributor_attribution = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_contributor_attribution)


def test_codex_nesseth_machine_account_is_ignored() -> None:
    assert check_contributor_attribution.is_ignored_email("codex@nesseth.org")


def test_regular_human_email_is_not_ignored() -> None:
    assert not check_contributor_attribution.is_ignored_email("person@example.com")


def test_missing_review_status_does_not_instruct_release_py_author_map() -> None:
    status = check_contributor_attribution.build_review_status([("person@example.com", "Person")])

    assert "scripts/add_contributor.py" in status
    assert "scripts/release.py AUTHOR_MAP" not in status
    assert "machine account" in status
