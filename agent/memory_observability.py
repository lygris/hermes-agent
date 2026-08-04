"""Provider-neutral observability and bounds for automatic memory injection.

This module intentionally records only sizes, timings, counters, and heuristic
scores. It never logs recalled memory text, user profile text, or provider
payloads.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence


TRUNCATION_MARKER = "\n… [auto-injection truncated; use explicit memory/wiki tools for more]"

_WORD_RE = re.compile(r"[A-Za-z0-9_]{3,}")
_DATE_RE = re.compile(r"\b(?:20\d{2}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]20\d{2})\b")
_URL_OR_PATH_RE = re.compile(r"(?:https?://|/[^\s]+|[A-Za-z]:\\)")
_ID_RE = re.compile(r"\b(?:id|source|session|task|commit|sha|url|path|file|created|updated)\b", re.I)
_CONFLICT_RE = re.compile(
    r"\b(?:stale|outdated|obsolete|deprecated|conflict(?:s|ing)?|contradict(?:s|ion|ory)?|"
    r"superseded|no longer|previously|used to|now\b|current(?:ly)?)\b",
    re.I,
)


def estimate_tokens_from_chars(chars: int) -> int:
    """Cheap, provider-neutral token estimate used only for telemetry."""
    return int(math.ceil(max(0, chars) / 4.0))


def deterministic_truncate(text: str, limit: int, *, marker: str = TRUNCATION_MARKER) -> tuple[str, bool]:
    """Return ``text`` truncated to ``limit`` chars, preserving determinism.

    The cut prefers a whitespace boundary near the cap but never exceeds the
    requested hard limit. ``limit <= 0`` means empty string.
    """
    text = text or ""
    try:
        limit = int(limit)
    except Exception:
        limit = 0
    if limit <= 0:
        return "", bool(text)
    if len(text) <= limit:
        return text, False
    if limit <= len(marker) + 8:
        return text[:limit], True
    head_budget = limit - len(marker)
    head = text[:head_budget]
    cut = max(head.rfind("\n"), head.rfind(" "))
    if cut >= int(head_budget * 0.75):
        head = head[:cut].rstrip()
    else:
        head = head.rstrip()
    out = head + marker
    if len(out) > limit:
        out = out[:limit]
    return out, True


def _normalize_line(line: str) -> str:
    words = _WORD_RE.findall((line or "").lower())
    return " ".join(words)


def dedupe_against_references(text: str, references: Sequence[str] | None) -> tuple[str, int, int]:
    """Drop obvious duplicate lines already present in reference snippets.

    This is intentionally conservative: only line-level near-verbatim overlap is
    removed. It catches repeated USER/MEMORY facts and Agent-Wiki snippets
    without trying to semantically rewrite provider output.

    Returns ``(deduped_text, dropped_chars, dropped_lines)``.
    """
    text = text or ""
    if not text.strip() or not references:
        return text, 0, 0

    ref_norms: set[str] = set()
    for ref in references:
        for line in str(ref or "").splitlines():
            norm = _normalize_line(line)
            if len(norm) >= 24:
                ref_norms.add(norm)

    if not ref_norms:
        return text, 0, 0

    kept: list[str] = []
    dropped_chars = 0
    dropped_lines = 0
    for line in text.splitlines():
        norm = _normalize_line(line)
        if len(norm) >= 24 and norm in ref_norms:
            dropped_chars += len(line) + 1
            dropped_lines += 1
            continue
        kept.append(line)
    return "\n".join(kept), dropped_chars, dropped_lines


def provenance_score(text: str) -> float:
    """Heuristic 0..1 score for whether auto context carries provenance."""
    text = text or ""
    if not text.strip():
        return 0.0
    signals = 0
    if _DATE_RE.search(text):
        signals += 1
    if _URL_OR_PATH_RE.search(text):
        signals += 1
    if _ID_RE.search(text):
        signals += 1
    if re.search(r"\b(?:source|provenance|verified|observed|created_at|updated_at)\b", text, re.I):
        signals += 1
    return min(1.0, signals / 4.0)


def stale_conflict_score(text: str) -> float:
    """Heuristic 0..1 score for stale/contradictory recall risk."""
    text = text or ""
    if not text.strip():
        return 0.0
    matches = len(_CONFLICT_RE.findall(text))
    # A few temporal words are normal; repeated stale/conflict language is a signal.
    return min(1.0, matches / 6.0)


def sanitize_report_value(value: Any) -> Any:
    """Keep observability reports free of recalled text and secrets."""
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, str):
        # Provider names/status labels are fine; arbitrary long strings are not.
        if len(value) <= 96 and not any(ch in value for ch in "\n\r\t"):
            return value
        digest = hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:12]
        return {"sha256_12": digest, "chars": len(value)}
    if isinstance(value, Mapping):
        return {str(k): sanitize_report_value(v) for k, v in value.items()}
    if isinstance(value, Iterable):
        return [sanitize_report_value(v) for v in value]
    return str(type(value).__name__)


@dataclass
class ProviderPrefetchReport:
    provider: str
    status: str
    raw_chars: int = 0
    sanitized_chars: int = 0
    deduped_chars: int = 0
    injected_chars: int = 0
    estimated_tokens: int = 0
    latency_ms: int = 0
    api_call_count: int = 0
    timeout_count: int = 0
    error_count: int = 0
    dedupe_dropped_chars: int = 0
    dedupe_dropped_lines: int = 0
    truncated: bool = False
    failure_open: bool = False
    provenance_score: float = 0.0
    stale_conflict_score: float = 0.0

    def as_sanitized_dict(self) -> dict[str, Any]:
        return sanitize_report_value(self.__dict__)


@dataclass
class AutoInjectionReport:
    injected_chars: int = 0
    estimated_tokens: int = 0
    total_cap_chars: int = 0
    provider_cap_chars: int = 0
    truncated: bool = False
    source_chars: dict[str, int] = field(default_factory=dict)

    def as_sanitized_dict(self) -> dict[str, Any]:
        return sanitize_report_value(self.__dict__)
