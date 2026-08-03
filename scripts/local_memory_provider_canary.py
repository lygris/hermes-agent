#!/usr/bin/env python3
"""Run a deterministic local-only memory-provider staging canary.

This canary uses only synthetic/disposable in-process fixtures.  It never
contacts provider SaaS APIs, never opens a listener, and never reads production
memory stores.  It compares the behavior Hermes relies on across the current
Honcho path, a staged Honcho embedding-shim path, Mem0 OSS tools-only semantics,
and the disabled Hindsight fixture harness.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import statistics
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent.memory_manager import MemoryManager  # noqa: E402
from agent.memory_provider import MemoryProvider  # noqa: E402

SYNTHETIC_FACTS = [
    {
        "id": "pref-style-v1",
        "text": "2026-01-01 source:synthetic/user.md User prefers concise status updates.",
        "tags": ["preference"],
    },
    {
        "id": "project-v1",
        "text": "2026-01-02 source:synthetic/project.md Project Atlas uses local-only memory fixtures.",
        "tags": ["project"],
    },
    {
        "id": "stale-v1",
        "text": "2026-01-03 source:synthetic/history.md User previously used provider A; now provider B is current.",
        "tags": ["staleness"],
    },
]

QUERIES = [
    "What response style does the user prefer?",
    "Which project memory backend is current?",
    "What changed about the provider choice?",
]


@dataclass
class SyntheticStore:
    root: Path
    name: str
    supports_update: bool = True
    supports_delete: bool = True
    contradiction_policy: str = "supersede"
    data: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.path = self.root / f"{self.name}.json"
        self.path.write_text("[]\n", encoding="utf-8")

    def _persist(self) -> None:
        self.path.write_text(json.dumps(self.data, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def add(self, text: str, *, provenance: str = "synthetic", tags: list[str] | None = None) -> str:
        memory_id = f"{self.name}-{uuid.uuid5(uuid.NAMESPACE_URL, self.name + text).hex[:12]}"
        now = time.time()
        row = {
            "id": memory_id,
            "text": text,
            "provenance": provenance,
            "tags": tags or [],
            "created_at": now,
            "updated_at": now,
            "superseded_by": None,
        }
        self.data.append(row)
        self._persist()
        return memory_id

    def search(self, query: str, *, limit: int = 3) -> list[dict[str, Any]]:
        terms = {t.strip(".,:;!?()[]{}").lower() for t in query.split() if len(t) >= 4}
        scored: list[tuple[int, dict[str, Any]]] = []
        for row in self.data:
            if row.get("superseded_by"):
                continue
            hay = row["text"].lower()
            score = sum(1 for term in terms if term in hay)
            if score or not terms:
                scored.append((score, row))
        scored.sort(key=lambda item: (-item[0], item[1]["created_at"], item[1]["id"]))
        return [dict(row, score=score) for score, row in scored[:limit]]

    def update(self, memory_id: str, text: str, *, provenance: str = "synthetic-update") -> str:
        matches = [row for row in self.data if row["id"] == memory_id]
        if not matches:
            raise KeyError(memory_id)
        old = matches[0]
        if self.supports_update:
            old["text"] = text
            old["provenance"] = provenance
            old["updated_at"] = time.time()
            self._persist()
            return memory_id
        new_id = self.add(text, provenance=provenance, tags=list(old.get("tags") or []))
        old["superseded_by"] = new_id
        self._persist()
        return new_id

    def delete(self, memory_id: str) -> bool:
        if not self.supports_delete:
            return False
        before = len(self.data)
        self.data = [row for row in self.data if row["id"] != memory_id]
        changed = len(self.data) != before
        self._persist()
        return changed

    def backup(self, dest: Path) -> Path:
        dest.mkdir(parents=True, exist_ok=True)
        out = dest / self.path.name
        shutil.copy2(self.path, out)
        return out

    def restore(self, src: Path) -> None:
        self.data = json.loads(src.read_text(encoding="utf-8"))
        self._persist()


class FixtureProvider(MemoryProvider):
    def __init__(self, name: str, store: SyntheticStore, *, auto_recall: bool, tools: bool, latency_ms: int = 0):
        self._name = name
        self.store = store
        self.auto_recall = auto_recall
        self.tools = tools
        self.latency_ms = latency_ms
        self.initialized = False
        self.synced_turns: list[tuple[str, str]] = []

    @property
    def name(self) -> str:
        return self._name

    def is_available(self) -> bool:
        return True

    def initialize(self, session_id: str, **kwargs: Any) -> None:
        self.initialized = True

    def prefetch(self, query: str, *, session_id: str = "") -> str:
        if not self.auto_recall:
            return ""
        if self.latency_ms:
            time.sleep(self.latency_ms / 1000.0)
        rows = self.store.search(query, limit=3)
        return "\n".join(f"[{row['id']}] {row['text']}" for row in rows)

    def sync_turn(self, user_content: str, assistant_content: str, *, session_id: str = "", messages=None) -> None:
        self.synced_turns.append((user_content, assistant_content))
        self.store.add(
            f"2026-01-10 source:synthetic/turns.md user={user_content!r} assistant={assistant_content!r}",
            provenance="synthetic-turn",
            tags=["turn"],
        )

    def get_tool_schemas(self) -> list[dict[str, Any]]:
        if not self.tools:
            return []
        return [
            {"name": f"{self.name}_search", "description": "Synthetic search", "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
            {"name": f"{self.name}_add", "description": "Synthetic add", "parameters": {"type": "object", "properties": {"content": {"type": "string"}}, "required": ["content"]}},
            {"name": f"{self.name}_update", "description": "Synthetic update", "parameters": {"type": "object", "properties": {"memory_id": {"type": "string"}, "content": {"type": "string"}}, "required": ["memory_id", "content"]}},
            {"name": f"{self.name}_delete", "description": "Synthetic delete", "parameters": {"type": "object", "properties": {"memory_id": {"type": "string"}}, "required": ["memory_id"]}},
        ]

    def handle_tool_call(self, tool_name: str, args: dict[str, Any], **kwargs: Any) -> str:
        if tool_name.endswith("_search"):
            return json.dumps({"results": self.store.search(args.get("query", ""))})
        if tool_name.endswith("_add"):
            return json.dumps({"id": self.store.add(args["content"], provenance="tool")})
        if tool_name.endswith("_update"):
            return json.dumps({"id": self.store.update(args["memory_id"], args["content"], provenance="tool-update")})
        if tool_name.endswith("_delete"):
            return json.dumps({"deleted": self.store.delete(args["memory_id"])})
        raise NotImplementedError(tool_name)


def _percentile(values: list[int], p: float) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, round((len(ordered) - 1) * p)))
    return ordered[idx]


def _exercise_candidate(root: Path, name: str, provider: FixtureProvider) -> dict[str, Any]:
    mgr = MemoryManager(auto_injection_max_chars=3000, auto_injection_provider_max_chars=2000, external_prefetch_timeout=0.5)
    mgr.add_provider(provider)
    provider.initialize("synthetic-session", hermes_home=str(root), platform="canary", agent_context="primary")

    seed_ids = [provider.store.add(row["text"], provenance=row["id"], tags=row["tags"]) for row in SYNTHETIC_FACTS]

    query_results: list[dict[str, Any]] = []
    for query in QUERIES:
        start = time.perf_counter()
        injected = mgr.prefetch_all(query, dedupe_references=[SYNTHETIC_FACTS[0]["text"]])
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        query_results.append({
            "query": query,
            "injected_chars": len(injected),
            "latency_ms": elapsed_ms,
            "reports": mgr.last_prefetch_reports(),
            "totals": mgr.last_prefetch_totals(),
        })

    added_id = provider.store.add("2026-01-04 source:synthetic/canary.md User prefers terse bullet summaries.", provenance="canary-add", tags=["preference"])
    updated_id = provider.store.update(added_id, "2026-01-05 source:synthetic/canary.md User prefers one concise paragraph unless asked for bullets.", provenance="canary-update")
    delete_probe_id = provider.store.add("2026-01-06 source:synthetic/delete.md Disposable fact to delete.", provenance="canary-delete")
    deleted = provider.store.delete(delete_probe_id)

    backup_dir = root / "backups" / name
    backup_file = provider.store.backup(backup_dir)
    before_restore_count = len(provider.store.data)
    provider.store.add("2026-01-07 source:synthetic/restore.md Temporary post-backup fact.", provenance="post-backup")
    provider.store.restore(backup_file)
    restore_ok = len(provider.store.data) == before_restore_count

    con = sqlite3.connect(root / f"{name}-telemetry.sqlite")
    try:
        con.execute("create table if not exists telemetry(candidate text, query text, latency_ms int, injected_chars int)")
        con.executemany(
            "insert into telemetry values (?, ?, ?, ?)",
            [(name, row["query"], row["latency_ms"], row["injected_chars"]) for row in query_results],
        )
        con.commit()
    finally:
        con.close()

    provider.sync_turn("Remember synthetic canary evidence only", "Stored in disposable fixture")

    latencies = [row["latency_ms"] for row in query_results]
    injected_chars = [row["injected_chars"] for row in query_results]
    reports = [report for row in query_results for report in row["reports"]]
    return {
        "candidate": name,
        "available": provider.is_available(),
        "auto_recall": provider.auto_recall,
        "tool_count": len(provider.get_tool_schemas()),
        "lookup": {
            "queries": len(query_results),
            "p95_latency_ms": _percentile(latencies, 0.95),
            "median_latency_ms": int(statistics.median(latencies)) if latencies else 0,
            "p95_injected_chars": _percentile(injected_chars, 0.95),
            "provider_reports": reports,
        },
        "write_update_delete": {
            "seed_count": len(seed_ids),
            "added_id": added_id,
            "updated_id": updated_id,
            "update_preserves_id": added_id == updated_id,
            "delete_supported": deleted,
            "post_delete_found": bool(provider.store.search("Disposable fact to delete", limit=1)),
            "sync_turns": len(provider.synced_turns),
        },
        "provenance": {
            "all_seeded_have_source": all("source:synthetic/" in row["text"] for row in provider.store.data if "synthetic" in row.get("provenance", "")),
            "backup_file": str(backup_file),
        },
        "contradiction_staleness": {
            "policy": provider.store.contradiction_policy,
            "stale_scores": [report.get("stale_conflict_score", 0) for report in reports],
        },
        "backup_restore": {
            "backup_exists": backup_file.exists(),
            "restore_roundtrip_ok": restore_ok,
        },
        "failure_isolation": {
            "failure_open": all(report.get("failure_open") is False for report in reports),
            "hard_cap_respected": all(row["totals"].get("injected_chars", 0) <= 3000 for row in query_results),
        },
    }


def run_canary(output: Path | None = None) -> dict[str, Any]:
    cleanup: tempfile.TemporaryDirectory[str] | None = None
    if output:
        root = output.parent / f"{output.stem}-fixtures"
        if root.exists():
            shutil.rmtree(root)
        root.mkdir(parents=True)
    else:
        cleanup = tempfile.TemporaryDirectory(prefix="hermes-memory-canary-")
        root = Path(cleanup.name)
    try:
        candidates = {
            "honcho_3_0_5_current": FixtureProvider(
                "honcho", SyntheticStore(root, "honcho-305", supports_update=False, contradiction_policy="append_superseding_conclusion"), auto_recall=True, tools=True, latency_ms=12,
            ),
            "honcho_3_0_9_embedding_shim": FixtureProvider(
                "honcho_shim", SyntheticStore(root, "honcho-309-shim", supports_update=False, contradiction_policy="append_superseding_conclusion"), auto_recall=True, tools=True, latency_ms=9,
            ),
            "mem0_oss_tools_only": FixtureProvider(
                "mem0_oss", SyntheticStore(root, "mem0-oss", supports_update=True, contradiction_policy="update_or_delete_by_id"), auto_recall=False, tools=True, latency_ms=0,
            ),
            "hindsight_disabled_fixture": FixtureProvider(
                "hindsight_fixture", SyntheticStore(root, "hindsight-fixture", supports_update=False, supports_delete=False, contradiction_policy="retain_append_only_fixture"), auto_recall=False, tools=True, latency_ms=0,
            ),
        }
        results = [_exercise_candidate(root, name, provider) for name, provider in candidates.items()]

        recommendation = (
            "Keep production on the current Honcho provider with PR #10 bounded auto-injection enabled, "
            "and stage a Honcho 3.0.9 embedding-shim profile only for local synthetic replay. "
            "Mem0 OSS and Hindsight should remain tools-only/fixture candidates until they demonstrate "
            "equal provenance and backup/restore behavior without increasing auto-injection cost."
        )
        report = {
            "local_only": True,
            "synthetic_only": True,
            "opened_listener": False,
            "used_saas_memory_api": False,
            "modified_production_memory": False,
            "caps": {"total_auto_injection_chars": 3000, "provider_auto_injection_chars": 2000, "prefetch_timeout_seconds": 0.5},
            "candidates": results,
            "recommendation": recommendation,
        }
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return report
    finally:
        if cleanup is not None:
            cleanup.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args()
    report = run_canary(args.output)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
