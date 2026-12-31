"""Dual-path Sigma translator (ADR-008):
1. Wazuh 5.0.0 native Sigma-compatible rule mapped from OCSF v1.10.0 -> WCS field names.
2. OpenSearch DSL query JSON (uses pySigma + pySigma-backend-opensearch when installed;
   includes a deterministic stdlib translator for simple equality/startswith rules so both
   forms can always be unit-tested offline).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import yaml

OCSF_TO_WCS: dict[str, str] = {
    "process.file.path": "process.executable",
    "process.name": "process.name",
    "process.container.namespace": "kubernetes.namespace",
    "actor.process.container.namespace": "kubernetes.namespace",
    "file.path": "file.path",
    "api.resource_type": "kubernetes.audit.resource",
    "api.operation": "event.action",
    "actor.user.name": "user.name",
}


def load_sigma_rule(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Sigma rule must be a YAML mapping: {path}")
    for key in ("title", "id", "logsource", "detection"):
        if key not in data:
            raise ValueError(f"Sigma rule missing required key '{key}': {path}")
    return data


def to_wazuh5_wcs_sigma(rule: dict[str, Any]) -> dict[str, Any]:
    """Translate OCSF field keys in `detection` to Wazuh 5.0.0 WCS field names."""
    mapped_detection: dict[str, Any] = {}
    for block_name, block_val in rule["detection"].items():
        if block_name == "condition" or not isinstance(block_val, dict):
            mapped_detection[block_name] = block_val
            continue
        new_block: dict[str, Any] = {}
        for raw_key, match_val in block_val.items():
            if "|" in raw_key:
                field_part, modifier = raw_key.split("|", 1)
                wcs_field = OCSF_TO_WCS.get(field_part, field_part)
                new_block[f"{wcs_field}|{modifier}"] = match_val
            else:
                new_block[OCSF_TO_WCS.get(raw_key, raw_key)] = match_val
        mapped_detection[block_name] = new_block

    return {
        "title": rule["title"],
        "id": rule["id"],
        "status": rule.get("status", "test"),
        "description": rule.get("description", ""),
        "logsource": rule["logsource"],
        "detection": mapped_detection,
        "level": rule.get("level", "medium"),
        "tags": rule.get("tags", []),
        "x-aegis-target": "wazuh-5.0-wcs",
    }


def to_opensearch_dsl(rule_yaml: str) -> dict[str, Any]:
    """Compile Sigma YAML into OpenSearch DSL JSON (pySigma first, deterministic fallback)."""
    try:
        from sigma.backends.opensearch import OpenSearchLuceneBackend
        from sigma.collection import SigmaCollection

        collection = SigmaCollection.from_yaml(rule_yaml)
        backend = OpenSearchLuceneBackend()
        queries = backend.convert(collection)
        return {"engine": "pysigma-opensearch", "queries": queries}
    except ImportError:
        parsed = yaml.safe_load(rule_yaml)
        selection = parsed["detection"].get("selection", {})
        must_clauses: list[dict[str, Any]] = []
        for raw_key, value in selection.items():
            values = value if isinstance(value, list) else [value]
            if raw_key.endswith("|startswith"):
                field = raw_key.removesuffix("|startswith")
                must_clauses.append(
                    {
                        "bool": {
                            "should": [{"prefix": {field: str(v)}} for v in values],
                            "minimum_should_match": 1,
                        }
                    }
                )
            else:
                must_clauses.append({"terms": {raw_key: [str(v) for v in values]}})
        return {
            "engine": "stdlib-fallback",
            "query": {"bool": {"must": must_clauses}},
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Translate canonical Sigma rules (WCS + DSL)")
    parser.add_argument("rule_dir", type=Path)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    for path in sorted(args.rule_dir.glob("*.yml")):
        raw = path.read_text(encoding="utf-8")
        rule = load_sigma_rule(path)
        wcs = to_wazuh5_wcs_sigma(rule)
        dsl = to_opensearch_dsl(raw)
        (args.out_dir / f"{path.stem}.wazuh5.yml").write_text(
            yaml.safe_dump(wcs, sort_keys=False), encoding="utf-8"
        )
        (args.out_dir / f"{path.stem}.opensearch.json").write_text(
            json.dumps(dsl, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print(f"Translated Sigma rules from {args.rule_dir} -> {args.out_dir}")


if __name__ == "__main__":
    main()
