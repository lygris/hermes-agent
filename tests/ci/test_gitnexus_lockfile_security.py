"""Contracts for the Docker GitNexus runtime lockfile security gate."""

from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path
from typing import Any

_CHECKER = Path(__file__).resolve().parents[2] / "scripts" / "ci" / "check_gitnexus_lockfile_security.py"
_spec = importlib.util.spec_from_file_location("check_gitnexus_lockfile_security", _CHECKER)
if _spec is None or _spec.loader is None:
    raise ImportError("Failed to load check_gitnexus_lockfile_security.py")
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _copy_gitnexus_runtime(tmp_path: Path) -> Path:
    target = tmp_path / "docker" / "gitnexus"
    target.mkdir(parents=True)
    for name in ("package.json", "package-lock.json"):
        shutil.copy2(_REPO_ROOT / "docker" / "gitnexus" / name, target / name)
    return tmp_path


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def test_gitnexus_lockfile_security_contract_accepts_current_runtime_pin(tmp_path: Path) -> None:
    root = _copy_gitnexus_runtime(tmp_path)

    assert _mod.check(root, skip_audit=True) == []


def test_gitnexus_lockfile_security_contract_rejects_broad_exception_policy(tmp_path: Path) -> None:
    root = _copy_gitnexus_runtime(tmp_path)
    package_json = root / "docker" / "gitnexus" / "package.json"
    data = _read_json(package_json)
    data["auditExceptions"] = ["*"]
    _write_json(package_json, data)

    errors = _mod.check(root, skip_audit=True)

    assert any("exceptions or allowlists" in error for error in errors)


def test_gitnexus_lockfile_security_contract_rejects_changed_direct_pin(tmp_path: Path) -> None:
    root = _copy_gitnexus_runtime(tmp_path)
    package_json = root / "docker" / "gitnexus" / "package.json"
    data = _read_json(package_json)
    data["dependencies"]["gitnexus"] = "^1.6.9"
    _write_json(package_json, data)

    errors = _mod.check(root, skip_audit=True)

    assert any("dependencies must remain" in error and "1.6.9" in error for error in errors)


def test_gitnexus_lockfile_security_contract_rejects_changed_transitive_version(tmp_path: Path) -> None:
    root = _copy_gitnexus_runtime(tmp_path)
    package_lock = root / "docker" / "gitnexus" / "package-lock.json"
    data = _read_json(package_lock)
    data["packages"]["node_modules/adm-zip"]["version"] = "0.5.16"
    _write_json(package_lock, data)

    errors = _mod.check(root, skip_audit=True)

    assert any("adm-zip must resolve only to ['0.6.0']" in error for error in errors)


def test_gitnexus_lockfile_security_contract_rejects_new_high_audit_finding(tmp_path: Path) -> None:
    root = _copy_gitnexus_runtime(tmp_path)
    audit = tmp_path / "audit.json"
    _write_json(
        audit,
        {
            "vulnerabilities": {
                "new-runtime-package": {
                    "severity": "high",
                    "nodes": ["node_modules/new-runtime-package"],
                    "via": [
                        {
                            "source": 1234567,
                            "name": "new-runtime-package",
                            "severity": "high",
                            "range": "<9.9.9",
                            "title": "Synthetic high finding",
                        }
                    ],
                    "fixAvailable": False,
                }
            },
            "metadata": {"vulnerabilities": {"high": 1, "critical": 0, "total": 1}},
        },
    )

    errors = _mod.check(root, audit_json=audit)

    assert any("new-runtime-package" in error and "high/critical" in error for error in errors)


def test_gitnexus_lockfile_security_contract_accepts_empty_audit_report(tmp_path: Path) -> None:
    root = _copy_gitnexus_runtime(tmp_path)
    audit = tmp_path / "audit.json"
    _write_json(audit, {"vulnerabilities": {}, "metadata": {"vulnerabilities": {"high": 0, "critical": 0}}})

    assert _mod.check(root, audit_json=audit) == []
