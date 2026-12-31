# AEGIS-LOOP — Phase 7: Blue Multi-Agent Engine

## State-Machine Diagram

```mermaid
stateDiagram-v2
    [*] --> Triage
    Triage --> ManualReview: injection_suspected (0 action tools)
    Triage --> Hunt: clean typed SanitizedTriageDTO
    Hunt --> Detect: gap found
    Detect --> SandboxValidate: draft observe YAML
    SandboxValidate --> AwaitingHuman: AL3 gate (default / range-prod / enforce)
    AwaitingHuman --> Remediate: human approval token
    AwaitingHuman --> [*]: rejected
    Remediate --> Verify: health probe check
    Verify --> ManualReview: 5xx > 5% (auto-rollback 1x)
    Verify --> ClosedMitigated: healthy + Judge replay passed
```

## Deliverables
- `blue-mesh/config/model_pricing.yaml` (\$30/mo, \$27 kill-switch, \$0.50/incident)
- `blue-mesh/prompts/pinned_prompts.json` (version-pinned prompts)
- `blue-mesh/model_router.py` (native adapter, NO LiteLLM, allowlisted base URLs, priority queue + 60s dedupe, circuit breaker, caching hook)
- `blue-mesh/audit_middleware.py` (secret scrubber, OTel GenAI `v0.1.0` attrs, SHA-256 hash chain)
- `blue-mesh/containment.py` (quarantine NetPol, SA token revocation, single auto-rollback, deterministic anti-ASI09 PR scorecard)
- `blue-mesh/workflow.py` (tool-less `Triage` boundary, `LangGraph 1.3.6` `StateGraph` with `interrupt_before=["remediate"]`)
- `blue-mesh/eval/build_eval_set.py` (50 prompt-injection + 5 benign + 5 attack cases)
- `tests/test_phase7_blue_mesh.py`
