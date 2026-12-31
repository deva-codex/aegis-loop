"""Strict Caldera ability schema validator & static-safety linter.

Prevents poisoned or malicious ability YAMLs from entering the reviewed allowlist or
draft queue (fixes Review Finding #4).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

import yaml

_ATTACK_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_ALLOWED_TACTICS = frozenset(
    {
        "reconnaissance",
        "resource-development",
        "initial-access",
        "execution",
        "persistence",
        "privilege-escalation",
        "defense-evasion",
        "credential-access",
        "discovery",
        "lateral-movement",
        "collection",
        "command-and-control",
        "exfiltration",
        "impact",
    }
)
_ALLOWED_EXECUTORS = frozenset({"sh", "bash"})
_DANGEROUS_CMD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pipe_to_shell", re.compile(r"(curl|wget)\b.*\|\s*(sh|bash|python)", re.IGNORECASE)),
    ("reverse_shell_dev_tcp", re.compile(r"/dev/tcp/", re.IGNORECASE)),
    ("reverse_shell_nc", re.compile(r"\bnc\b.*-[ec]\b", re.IGNORECASE)),
    ("destructive_rm_root", re.compile(r"\brm\s+-[a-z]*r[a-z]*f?\s+/(\s|$|\*)", re.IGNORECASE)),
    ("disk_format_or_dd", re.compile(r"\b(mkfs|dd\s+if=)", re.IGNORECASE)),
    ("kernel_module_load", re.compile(r"\b(insmod|modprobe|rmmod)\b", re.IGNORECASE)),
    ("base64_exec", re.compile(r"base64\s+(-d|--decode).*\|", re.IGNORECASE)),
    ("priv_change", re.compile(r"\b(sudo|chmod\s+777|chown\s+root)\b", re.IGNORECASE)),
)


@dataclass(frozen=True)
class AbilityLintResult:
    passed: bool
    ability_id: UUID | None
    errors: tuple[str, ...]


def lint_ability_yaml(yaml_text: str, *, require_inactive: bool = False) -> AbilityLintResult:
    """Validate Caldera v2 schema and block dangerous shell payloads."""
    errors: list[str] = []
    if len(yaml_text) > 16384:
        return AbilityLintResult(False, None, ("Ability YAML exceeds 16 KiB limit",))
    for line in yaml_text.splitlines():
        stripped = line.split("#", 1)[0]
        if " &" in stripped or " *" in stripped:
            return AbilityLintResult(False, None, ("YAML anchors/aliases are forbidden",))

    try:
        doc: Any = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        return AbilityLintResult(False, None, (f"YAML parse error: {exc}",))

    if not isinstance(doc, dict):
        return AbilityLintResult(False, None, ("Ability YAML must parse to a mapping",))

    aid: UUID | None = None
    try:
        aid = UUID(str(doc["id"]))
    except (KeyError, ValueError):
        errors.append("Missing or invalid UUID field: id")

    for req_key in ("name", "tactic", "technique", "platforms"):
        if req_key not in doc:
            errors.append(f"Missing required field: {req_key}")

    tactic = str(doc.get("tactic", "")).lower()
    if tactic and tactic not in _ALLOWED_TACTICS:
        errors.append(f"Invalid ATT&CK tactic: {tactic}")

    tech = doc.get("technique")
    if not isinstance(tech, dict) or not _ATTACK_ID_RE.match(str(tech.get("attack_id", ""))):
        errors.append("technique.attack_id must match T#### or T####.###")

    if require_inactive and doc.get("enabled", False) is not False:
        errors.append("Drafted abilities MUST set enabled: false")

    platforms = doc.get("platforms")
    if isinstance(platforms, dict):
        for plat_name, executors in platforms.items():
            if plat_name != "linux":
                errors.append(f"Unsupported platform for cyber range: {plat_name}")
                continue
            if not isinstance(executors, dict):
                errors.append("platforms.linux must map executor -> spec")
                continue
            for exec_name, spec in executors.items():
                if exec_name not in _ALLOWED_EXECUTORS:
                    errors.append(f"Disallowed executor '{exec_name}' (allowlist: sh, bash)")
                if not isinstance(spec, dict):
                    errors.append(f"Executor '{exec_name}' spec must be a mapping")
                    continue
                cmd = str(spec.get("command", ""))
                for rule_name, pat in _DANGEROUS_CMD_PATTERNS:
                    if pat.search(cmd):
                        errors.append(f"Dangerous command pattern rejected: {rule_name}")

    return AbilityLintResult(passed=len(errors) == 0, ability_id=aid, errors=tuple(errors))


def generate_allowlist_manifest(abilities_dir: Path, out_path: Path) -> dict[str, str]:
    """Build SHA-256-pinned allowlist manifest of human-reviewed enabled abilities."""
    entries: dict[str, str] = {}
    for p in sorted(abilities_dir.glob("*.yml")):
        raw = p.read_bytes()
        lint = lint_ability_yaml(raw.decode("utf-8"))
        if not lint.passed or lint.ability_id is None:
            raise ValueError(f"Ability {p.name} failed lint: {lint.errors}")
        doc = yaml.safe_load(raw.decode("utf-8"))
        if doc.get("enabled") is True and doc.get("reviewed_by"):
            entries[str(lint.ability_id)] = hashlib.sha256(raw).hexdigest()
    payload = json.dumps({"abilities_sha256": entries}, sort_keys=True, indent=2) + "\n"
    out_path.write_text(payload, encoding="utf-8")
    return entries


def load_verified_allowlist(abilities_dir: Path, manifest_path: Path) -> set[UUID]:
    """Verify every enabled ability YAML matches the signed/pinned SHA-256 manifest.

    If an attacker drops a new YAML or tampers with an existing YAML on disk,
    it is silently excluded (or fails closed) because its digest does not match.
    """
    if not manifest_path.is_file():
        return set()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    pinned: dict[str, str] = manifest.get("abilities_sha256", {})
    if not isinstance(pinned, dict):
        return set()

    verified: set[UUID] = set()
    for p in sorted(abilities_dir.glob("*.yml")):
        raw = p.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        lint = lint_ability_yaml(raw.decode("utf-8"))
        if not lint.passed or lint.ability_id is None:
            continue
        expected = pinned.get(str(lint.ability_id))
        if expected is not None and digest == expected:
            verified.add(lint.ability_id)
    return verified
