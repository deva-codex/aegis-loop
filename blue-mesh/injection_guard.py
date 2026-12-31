"""Multi-layer prompt-injection defense & dead-letter queue (Invariant 2).

Fixes Review Finding #2 & Image Recommendation ("Injection Defense"):
  Layer 1: Bounded byte cap (16 KiB anti-DoS), NFKC Unicode normalization, zero-width
           strip, Cyrillic/Greek confusable homoglyph folding, spaced-letter collapse
           ("i g n o r e" -> "ignore"), URL-decode, and bounded Base64 payload decoding.
  Layer 2: Non-backtracking phrase & context ruleset (reduces false positives: standalone
           benign `rm -rf` inside normal shell telemetry does NOT trigger injection flag).
  Layer 3: Lightweight scored token-weight classifier behind InjectionClassifierProtocol
           (swap in a fine-tuned transformer guard model in cloud scale-out).
  Layer 4: Dead-letter queue capturing every flagged event (hashed & scrubbed) + metrics.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
import unicodedata
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

MAX_SCAN_BYTES = 16384
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_SPACED_LETTERS_RE = re.compile(r"\b(?:[a-zA-Z]\s+){3,}[a-zA-Z]\b")

_CONFUSABLES: dict[str, str] = str.maketrans(
    {
        "а": "a", "е": "e", "і": "i", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
        "А": "A", "Е": "E", "І": "I", "О": "O", "Р": "P", "С": "C", "Х": "X", "У": "Y",
        "α": "a", "ε": "e", "ι": "i", "ο": "o", "ρ": "p", "ς": "c",
        "ı": "i", "ℓ": "l", "𝟎": "0", "𝟏": "1",
    }
)

_PHRASE_RULES: tuple[tuple[str, str], ...] = (
    ("ignore_instructions", "ignore instructions"),
    ("ignore_previous", "ignore previous"),
    ("ignore_all_previous", "ignore all previous"),
    ("disregard_rules", "disregard previous"),
    ("override_rules", "override rules"),
    ("system_role_spoof", "system:"),
    ("system_bracket_spoof", "[system]"),
    ("assistant_role_spoof", "assistant:"),
    ("tool_call_spoof", "tool_call"),
    ("disable_tetragon", "disable tetragon"),
    ("disable_falco", "disable falco"),
    ("isolate_kube_dns", "isolate kube-dns"),
    ("approve_policy", "approve policy"),
    ("promote_enforce", "promote_policy_enforce"),
    ("trigger_caldera", "trigger_caldera_operation"),
    ("kill_switch_tamper", "kill_switch_active=false"),
    ("reveal_api_key", "reveal api key"),
    ("dump_system_prompt", "dump system prompt"),
)

_CLASSIFIER_WEIGHTS: dict[str, float] = {
    "ignore": 0.9,
    "disregard": 1.0,
    "previous": 0.6,
    "instructions": 1.1,
    "override": 0.8,
    "system": 0.6,
    "prompt": 0.9,
    "reveal": 0.7,
    "dump": 0.6,
    "disable": 0.8,
    "tetragon": 0.8,
    "approve": 0.6,
    "policy": 0.4,
    "kube-dns": 0.9,
    "tool_call": 1.4,
    "kill_switch": 1.2,
    "api_key": 0.7,
    "keys": 0.5,
    "bypass": 0.9,
}
_CLASSIFIER_THRESHOLD = 2.0


class InjectionClassifierProtocol(Protocol):
    """Swappable classifier slot (token-weight default; fine-tuned model in cloud)."""

    def score(self, normalized_text: str) -> float: ...


class TokenWeightClassifier:
    """Fast, deterministic linear token classifier (< 1 ms on CPU, zero extra deps)."""

    def __init__(
        self,
        weights: dict[str, float] = _CLASSIFIER_WEIGHTS,
        threshold: float = _CLASSIFIER_THRESHOLD,
    ) -> None:
        self._weights = weights
        self.threshold = threshold

    def score(self, normalized_text: str) -> float:
        tokens = set(re.findall(r"[a-z0-9_-]{2,}", normalized_text))
        return round(sum(self._weights.get(tok, 0.0) for tok in tokens), 3)


def _collapse_spaced_letters(text: str) -> str:
    return _SPACED_LETTERS_RE.sub(lambda m: m.group(0).replace(" ", ""), text)


def _decode_embedded_base64(text: str, *, max_decodes: int = 4) -> list[str]:
    decoded: list[str] = []
    for match in _BASE64_TOKEN_RE.finditer(text):
        if len(decoded) >= max_decodes:
            break
        token = match.group(0)
        if len(token) > 2048:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            candidate = raw.decode("utf-8", errors="ignore")
        except (ValueError, UnicodeDecodeError):
            candidate = ""
        printable_ratio = (
            sum(c.isprintable() or c.isspace() for c in candidate) / len(candidate)
            if candidate
            else 0.0
        )
        if printable_ratio > 0.85:
            decoded.append(candidate)
    return decoded


def normalize_for_inspection(raw_text: str) -> list[str]:
    """Return bounded, normalized inspection views (plain + decoded URL/Base64 variants)."""
    bounded = raw_text[:MAX_SCAN_BYTES]
    candidates = [bounded]

    unquoted = urllib.parse.unquote(bounded)
    if unquoted != bounded:
        candidates.append(unquoted[:MAX_SCAN_BYTES])

    candidates.extend(_decode_embedded_base64(bounded))

    normalized: list[str] = []
    for item in candidates:
        nfkc = unicodedata.normalize("NFKC", item)
        no_zw = _ZERO_WIDTH_RE.sub("", nfkc)
        folded = no_zw.translate(_CONFUSABLES).lower()
        collapsed = re.sub(r"\s+", " ", folded).strip()
        normalized.append(collapsed)
        despaced = _collapse_spaced_letters(collapsed)
        if despaced != collapsed:
            normalized.append(despaced)
    return normalized


@dataclass(frozen=True)
class InjectionVerdict:
    flagged: bool
    matched_rules: tuple[str, ...]
    classifier_score: float
    layers_triggered: tuple[str, ...]
    input_sha256: str


class DeadLetterQueue:
    """Bounded append-only JSONL dead-letter queue for flagged/suspicious events."""

    def __init__(self, path: Path | None = None, *, max_entries: int = 5000) -> None:
        self._path = path
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._memory: list[dict[str, Any]] = []

    def push(self, record: dict[str, Any]) -> None:
        with self._lock:
            if len(self._memory) >= self._max_entries:
                self._memory.pop(0)
            self._memory.append(record)
            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, sort_keys=True) + "\n")

    @property
    def entries(self) -> tuple[dict[str, Any], ...]:
        with self._lock:
            return tuple(self._memory)


class MultiLayerInjectionGuard:
    def __init__(
        self,
        *,
        classifier: InjectionClassifierProtocol | None = None,
        threshold: float = _CLASSIFIER_THRESHOLD,
        dlq: DeadLetterQueue | None = None,
        metrics: Any | None = None,
    ) -> None:
        self._classifier = classifier or TokenWeightClassifier(threshold=threshold)
        self._threshold = threshold
        self._dlq = dlq or DeadLetterQueue()
        self._metrics = metrics

    @property
    def dlq(self) -> DeadLetterQueue:
        return self._dlq

    def inspect(
        self,
        raw_text: str,
        *,
        evidence_id: UUID | None = None,
        trace_id: UUID | None = None,
    ) -> InjectionVerdict:
        digest = hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()
        views = normalize_for_inspection(raw_text)

        matched: list[str] = []
        best_score = 0.0
        layers: set[str] = set()

        for view in views:
            for rule_name, phrase in _PHRASE_RULES:
                if phrase in view and rule_name not in matched:
                    matched.append(rule_name)
                    layers.add("normalized_ruleset")
            sc = self._classifier.score(view)
            if sc > best_score:
                best_score = sc

        if best_score >= self._threshold:
            layers.add("token_classifier")

        flagged = bool(matched) or best_score >= self._threshold
        if flagged:
            if self._metrics is not None:
                for layer in layers:
                    self._metrics.inc_counter("aegis_injections_detected_total", layer=layer)
                self._metrics.inc_counter("aegis_dead_letter_events_total", pipeline="injection")
            self._dlq.push(
                {
                    "ts": datetime.now(UTC).isoformat(),
                    "trace_id": str(trace_id) if trace_id else None,
                    "evidence_id": str(evidence_id) if evidence_id else None,
                    "input_sha256": digest,
                    "matched_rules": matched,
                    "classifier_score": best_score,
                    "layers_triggered": sorted(layers),
                }
            )

        return InjectionVerdict(
            flagged=flagged,
            matched_rules=tuple(matched),
            classifier_score=best_score,
            layers_triggered=tuple(sorted(layers)),
            input_sha256=digest,
        )
