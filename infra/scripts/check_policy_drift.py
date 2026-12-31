"""CI drift detector syncing contracts/mcp_tools.py and purple-judge/policies/aegis_gate.rego."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from contracts.mcp_tools import MCP_TOOL_REGISTRY, PROTECTED_NAMESPACES  # noqa: E402


def main() -> int:
    rego = (REPO_ROOT / "purple-judge/policies/aegis_gate.rego").read_text(encoding="utf-8")
    errors: list[str] = []

    for tool_name, spec in sorted(MCP_TOOL_REGISTRY.items()):
        pattern = rf'"{re.escape(tool_name)}"\s*:\s*\{{[^}}]*?"max_rate"\s*:\s*(\d+)'
        match = re.search(pattern, rego, re.DOTALL)
        if not match:
            errors.append(f"Tool '{tool_name}' missing from aegis_gate.rego tool_specs")
            continue
        rego_rate = int(match.group(1))
        if rego_rate != spec.max_rate_per_window:
            errors.append(
                f"Rate mismatch '{tool_name}': python={spec.max_rate_per_window} rego={rego_rate}"
            )

    for ns in sorted(PROTECTED_NAMESPACES):
        if f'"{ns}"' not in rego:
            errors.append(f"Protected namespace '{ns}' missing from aegis_gate.rego")

    if errors:
        for err in errors:
            print(f"DRIFT ERROR: {err}", file=sys.stderr)
        return 1
    print(
        f"OK: {len(MCP_TOOL_REGISTRY)} tools and "
        f"{len(PROTECTED_NAMESPACES)} protected namespaces in sync"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
