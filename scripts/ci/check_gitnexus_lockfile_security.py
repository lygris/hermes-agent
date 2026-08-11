#!/usr/bin/env python3
"""Fail-closed security contract for the Docker GitNexus runtime lockfile."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

GITNEXUS_ROOT = Path("docker/gitnexus")
PACKAGE_JSON = GITNEXUS_ROOT / "package.json"
PACKAGE_LOCK = GITNEXUS_ROOT / "package-lock.json"

EXPECTED_DEPENDENCIES = {"gitnexus": "1.6.9"}
EXPECTED_OVERRIDES: dict[str, Any] = {
    "gitnexus": "1.6.9",
    "@huggingface/transformers": {
        ".": "4.2.0",
        "onnxruntime-node": "1.27.0",
        "sharp": "0.35.3",
    },
    "onnxruntime-node": "1.27.0",
    "adm-zip": "0.6.0",
    "sharp": "0.35.3",
}
EXPECTED_PACKAGE_VERSIONS = {
    "gitnexus": {"1.6.9"},
    "@huggingface/transformers": {"4.2.0"},
    "onnxruntime-node": {"1.27.0"},
    "onnxruntime-common": {"1.24.0-dev.20251116-b39e144322", "1.27.0"},
    "onnxruntime-web": {"1.26.0-dev.20260416-b7804b056c"},
    "adm-zip": {"0.6.0"},
    "sharp": {"0.35.3"},
}
FORBIDDEN_POLICY_KEYS = {
    "advisoryAllowlist",
    "advisoryIgnore",
    "allowlist",
    "audit",
    "auditConfig",
    "auditExceptions",
    "auditIgnore",
    "ignoreAdvisories",
    "ignoredAdvisories",
    "osv",
    "osvScanner",
    "securityExceptions",
    "vulnerabilityAllowlist",
    "vulnerabilityExceptions",
    "vulnerabilityIgnore",
}


def _load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def _package_name_from_lock_path(lock_path: str) -> str | None:
    if lock_path == "":
        return None
    marker = "node_modules/"
    if marker not in lock_path:
        return None
    tail = lock_path.rsplit(marker, 1)[1]
    parts = tail.split("/")
    if not parts or not parts[0]:
        return None
    if parts[0].startswith("@") and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def _collect_lock_versions(lock: dict[str, Any]) -> dict[str, dict[str, set[str]]]:
    found: dict[str, dict[str, set[str]]] = {}
    packages = lock.get("packages")
    if not isinstance(packages, dict):
        return found
    for lock_path, meta in packages.items():
        if not isinstance(lock_path, str) or not isinstance(meta, dict):
            continue
        name = meta.get("name") if isinstance(meta.get("name"), str) else None
        name = name or _package_name_from_lock_path(lock_path)
        version = meta.get("version")
        if not name or not isinstance(version, str):
            continue
        found.setdefault(name, {}).setdefault(version, set()).add(lock_path)
    return found


def validate_static_contract(package_json: dict[str, Any], package_lock: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    forbidden_present = sorted(FORBIDDEN_POLICY_KEYS & set(package_json))
    if forbidden_present:
        errors.append(
            "docker/gitnexus/package.json must not carry vulnerability-scan "
            f"exceptions or allowlists; found {forbidden_present!r}"
        )

    dependencies = package_json.get("dependencies")
    if dependencies != EXPECTED_DEPENDENCIES:
        errors.append(
            "docker/gitnexus/package.json dependencies must remain the reviewed "
            f"GitNexus runtime pin {EXPECTED_DEPENDENCIES!r}; found {dependencies!r}"
        )

    overrides = package_json.get("overrides")
    if overrides != EXPECTED_OVERRIDES:
        errors.append(
            "docker/gitnexus/package.json overrides must remain the exact reviewed "
            f"vulnerability-remediation set {EXPECTED_OVERRIDES!r}; found {overrides!r}"
        )

    if package_lock.get("lockfileVersion") != 3:
        errors.append(
            "docker/gitnexus/package-lock.json must remain npm lockfileVersion 3; "
            f"found {package_lock.get('lockfileVersion')!r}"
        )

    root = package_lock.get("packages", {}).get("")
    if not isinstance(root, dict):
        errors.append("docker/gitnexus/package-lock.json is missing the root package entry")
    elif root.get("dependencies") != EXPECTED_DEPENDENCIES:
        errors.append(
            "docker/gitnexus/package-lock.json root dependencies must mirror "
            f"{EXPECTED_DEPENDENCIES!r}; found {root.get('dependencies')!r}"
        )

    versions = _collect_lock_versions(package_lock)
    for name, expected_versions in EXPECTED_PACKAGE_VERSIONS.items():
        actual_versions = set(versions.get(name, {}))
        if actual_versions != expected_versions:
            paths = {
                version: sorted(paths)
                for version, paths in versions.get(name, {}).items()
            }
            errors.append(
                f"{name} must resolve only to {sorted(expected_versions)!r} in "
                "docker/gitnexus/package-lock.json; "
                f"found versions {sorted(actual_versions)!r} at {paths!r}"
            )

    return errors


def validate_npm_audit_report(report: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    vulnerabilities = report.get("vulnerabilities")
    if not isinstance(vulnerabilities, dict):
        metadata = report.get("metadata", {}).get("vulnerabilities", {})
        high = metadata.get("high", 0) if isinstance(metadata, dict) else 0
        critical = metadata.get("critical", 0) if isinstance(metadata, dict) else 0
        if high or critical:
            errors.append(
                "npm audit reported high/critical findings but did not include "
                f"a vulnerabilities map: high={high} critical={critical}"
            )
        return errors

    for package, finding in sorted(vulnerabilities.items()):
        if not isinstance(finding, dict):
            continue
        severities = {finding.get("severity")}
        via_details: list[str] = []
        for via in finding.get("via", []):
            if isinstance(via, dict):
                severities.add(via.get("severity"))
                advisory = via.get("source") or via.get("url") or "unknown-advisory"
                via_details.append(
                    f"{advisory} {via.get('name') or package} "
                    f"{via.get('range') or ''} {via.get('title') or ''}".strip()
                )
            else:
                via_details.append(str(via))
        if severities & {"high", "critical"}:
            nodes = finding.get("nodes") or []
            errors.append(
                f"npm audit high/critical finding for {package}: "
                f"severity={finding.get('severity')!r} nodes={nodes!r} "
                f"via={via_details!r} fixAvailable={finding.get('fixAvailable')!r}"
            )
    return errors


def run_npm_audit(root: Path) -> tuple[int, str, str]:
    returncode = 127
    stdout = ""
    stderr = ""
    try:
        proc = subprocess.run(
            ["npm", "audit", "--package-lock-only", "--audit-level=high", "--json"],
            cwd=root,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except FileNotFoundError as exc:
        stderr = str(exc)
    else:
        returncode = proc.returncode
        stdout = proc.stdout
        stderr = proc.stderr
    return returncode, stdout, stderr


def check(root: Path, *, skip_audit: bool = False, audit_json: Path | None = None) -> list[str]:
    package_json_path = root / PACKAGE_JSON
    package_lock_path = root / PACKAGE_LOCK
    errors: list[str] = []

    try:
        package_json = _load_json(package_json_path)
    except (OSError, json.JSONDecodeError) as exc:
        return [f"failed to read {package_json_path}: {exc}"]
    try:
        package_lock = _load_json(package_lock_path)
    except (OSError, json.JSONDecodeError) as exc:
        return [f"failed to read {package_lock_path}: {exc}"]

    errors.extend(validate_static_contract(package_json, package_lock))

    if audit_json is not None:
        try:
            report = _load_json(audit_json)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"failed to read npm audit JSON {audit_json}: {exc}")
        else:
            errors.extend(validate_npm_audit_report(report))
    elif not skip_audit:
        audit_root = package_lock_path.parent
        returncode, stdout, stderr = run_npm_audit(audit_root)
        if stdout:
            try:
                report = json.loads(stdout)
            except json.JSONDecodeError as exc:
                errors.append(f"npm audit returned non-JSON output: {exc}: {stdout[:500]!r}")
            else:
                errors.extend(validate_npm_audit_report(report))
        if returncode not in {0, 1}:
            errors.append(f"npm audit failed before producing findings: rc={returncode} stderr={stderr[:1000]!r}")
        elif returncode == 1 and not stdout:
            errors.append(f"npm audit reported findings without JSON output: stderr={stderr[:1000]!r}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--skip-audit", action="store_true")
    parser.add_argument("--audit-json", type=Path)
    args = parser.parse_args(argv)

    errors = check(args.root.resolve(), skip_audit=args.skip_audit, audit_json=args.audit_json)
    if errors:
        for error in errors:
            print(f"::error::{error}", file=sys.stderr)
        return 1
    print("GitNexus Docker runtime lockfile security contract OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
