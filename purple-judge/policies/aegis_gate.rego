package aegis.gate

import rego.v1

policy_version := "v0.1.0"

protected_namespaces := {
	"kube-system",
	"kube-public",
	"kube-node-lease",
	"blue-mesh",
	"purple-judge",
	"telemetry",
	"red-plane",
}

mutating_effects := {
	"apply_observe",
	"apply_enforce",
	"contain",
	"restore",
	"emulate",
}

tool_specs := {
	"query_siem": {
		"effect": "read",
		"max_rate": 30,
		"allowed_callers": {"hunter-node", "detection-eng-node", "verification-node", "purple-judge"},
		"requires_human_always": false,
		"max_ttl": 0,
	},
	"inspect_process_lineage": {
		"effect": "read",
		"max_rate": 30,
		"allowed_callers": {"hunter-node", "detection-eng-node", "verification-node", "purple-judge"},
		"requires_human_always": false,
		"max_ttl": 0,
	},
	"search_cti": {
		"effect": "read",
		"max_rate": 30,
		"allowed_callers": {"hunter-node", "detection-eng-node", "red-planner"},
		"requires_human_always": false,
		"max_ttl": 0,
	},
	"draft_sigma_rule": {
		"effect": "propose",
		"max_rate": 10,
		"allowed_callers": {"detection-eng-node"},
		"requires_human_always": false,
		"max_ttl": 0,
	},
	"draft_tetragon_policy": {
		"effect": "propose",
		"max_rate": 10,
		"allowed_callers": {"detection-eng-node"},
		"requires_human_always": false,
		"max_ttl": 0,
	},
	"open_rule_pr": {
		"effect": "propose",
		"max_rate": 5,
		"allowed_callers": {"purple-judge"},
		"requires_human_always": false,
		"max_ttl": 0,
	},
	"validate_in_sandbox": {
		"effect": "test",
		"max_rate": 10,
		"allowed_callers": {"detection-eng-node", "verification-node", "purple-judge"},
		"requires_human_always": false,
		"max_ttl": 0,
	},
	"apply_policy_observe": {
		"effect": "apply_observe",
		"max_rate": 3,
		"allowed_callers": {"remediation-node", "purple-judge"},
		"requires_human_always": false,
		"max_ttl": 3600,
	},
	"promote_policy_enforce": {
		"effect": "apply_enforce",
		"max_rate": 2,
		"allowed_callers": {"remediation-node", "purple-judge"},
		"requires_human_always": true,
		"max_ttl": 0,
	},
	"isolate_pod": {
		"effect": "contain",
		"max_rate": 2,
		"allowed_callers": {"remediation-node"},
		"requires_human_always": false,
		"max_ttl": 3600,
	},
	"revoke_sa_token": {
		"effect": "contain",
		"max_rate": 2,
		"allowed_callers": {"remediation-node"},
		"requires_human_always": true,
		"max_ttl": 0,
	},
	"rollback_action": {
		"effect": "restore",
		"max_rate": 2,
		"allowed_callers": {"remediation-node", "verification-node", "purple-judge"},
		"requires_human_always": false,
		"max_ttl": 0,
	},
	"trigger_caldera_operation": {
		"effect": "emulate",
		"max_rate": 4,
		"allowed_callers": {"red-planner", "purple-judge"},
		"requires_human_always": false,
		"max_ttl": 0,
	},
	"draft_ability": {
		"effect": "propose",
		"max_rate": 5,
		"allowed_callers": {"red-planner"},
		"requires_human_always": false,
		"max_ttl": 0,
	},
}

default kill_switch_active := false

kill_switch_active if {
	data.aegis.kill_switch_active == true
}

default enable_al4_range_dev := false

enable_al4_range_dev if {
	data.aegis.enable_al4_range_dev == true
}

default pause_agents := false

pause_agents if {
	data.aegis.pause_agents == true
}

default allow := false

allow if {
	count(deny) == 0
}

spec := tool_specs[input.tool_name]

# 1. Unknown tool -> fail closed
deny contains "UNKNOWN_TOOL" if {
	not tool_specs[input.tool_name]
}

# 2. Invariant 2: Triage node holds zero tool authority
deny contains "TRIAGE_NODE_FORBIDDEN" if {
	input.caller == "triage-node"
}

# 3. Tier 2 Kill Switch blocks every mutating tool immediately
deny contains "KILL_SWITCH_ACTIVE" if {
	kill_switch_active
	spec.effect in mutating_effects
}

# 4. Tier 1 soft pause blocks AL4 mutations while leaving AL1 reads active
deny contains "AGENTS_PAUSED" if {
	pause_agents
	spec.effect in mutating_effects
	object.get(input, "human_approval_token_valid", false) != true
}

# 5. Caller allowlist
deny contains "CALLER_NOT_AUTHORIZED" if {
	spec
	not input.caller in spec.allowed_callers
}

# 6. Protected namespace denylist for mutating actions
deny contains "PROTECTED_NAMESPACE" if {
	spec.effect in mutating_effects
	input.namespace in protected_namespaces
}

# 7. Target namespace allowlist for mutating actions
deny contains "INVALID_TARGET_NAMESPACE" if {
	spec.effect in mutating_effects
	not input.namespace in {"range-dev", "range-prod"}
}

# 8. Rate limiting (ASI08) — fail closed if counter omitted
deny contains "RATE_COUNTER_REQUIRED" if {
	spec
	not is_number(object.get(input, "recent_count", null))
}

deny contains "RATE_LIMIT_EXCEEDED" if {
	spec
	is_number(object.get(input, "recent_count", null))
	input.recent_count >= spec.max_rate
}

# 9. TTL bound (Invariant 5) — fail closed if TTL omitted
deny contains "TTL_REQUIRED" if {
	spec.max_ttl > 0
	not is_number(object.get(input, "ttl_seconds", null))
}

deny contains "TTL_EXCEEDS_LIMIT" if {
	spec.max_ttl > 0
	is_number(object.get(input, "ttl_seconds", null))
	input.ttl_seconds > spec.max_ttl
}

deny contains "TTL_TOO_SHORT" if {
	spec.max_ttl > 0
	is_number(object.get(input, "ttl_seconds", null))
	input.ttl_seconds < 60
}

# 10. Actions that always require a validated human approval token
deny contains "HUMAN_APPROVAL_REQUIRED" if {
	spec.requires_human_always == true
	object.get(input, "human_approval_token_valid", false) != true
}

# 11. Promote enforce requires passing sandbox run AND non-empty pod selector (ASI09)
deny contains "SANDBOX_PASS_REQUIRED" if {
	input.tool_name == "promote_policy_enforce"
	object.get(input, "passing_sandbox_run", false) != true
}

deny contains "EMPTY_POD_SELECTOR" if {
	input.tool_name == "promote_policy_enforce"
	count(object.get(input, "pod_selector", {})) == 0
}

# 12. AL4 opt-in gating for observe & isolate_pod
deny contains "HUMAN_APPROVAL_REQUIRED_PROD" if {
	input.tool_name in {"apply_policy_observe", "isolate_pod"}
	input.namespace == "range-prod"
	object.get(input, "human_approval_token_valid", false) != true
}

deny contains "AL4_DISABLED_IN_RANGE_DEV" if {
	input.tool_name in {"apply_policy_observe", "isolate_pod"}
	input.namespace == "range-dev"
	not enable_al4_range_dev
	object.get(input, "human_approval_token_valid", false) != true
}

# 13. Caldera strictly blocked in range-prod except human-approved Judge replay
deny contains "CALDERA_PROD_DENIED" if {
	input.tool_name == "trigger_caldera_operation"
	input.namespace == "range-prod"
	object.get(input, "mode", "") != "judge_replay"
}

deny contains "CALDERA_PROD_HUMAN_TOKEN_REQUIRED" if {
	input.tool_name == "trigger_caldera_operation"
	input.namespace == "range-prod"
	object.get(input, "human_approval_token_valid", false) != true
}

# 14. Observe mode must not carry enforcement actions
deny contains "OBSERVE_MODE_ONLY_POST" if {
	input.tool_name == "apply_policy_observe"
	object.get(input, "action_mode", "") != "Post"
}

# 15. Drafted Caldera abilities must stay inactive (enabled == false)
deny contains "DRAFT_ABILITY_MUST_BE_INACTIVE" if {
	input.tool_name == "draft_ability"
	object.get(input, "enabled", true) != false
}

# 16. ADR-012: Auto-rollback limited to 1x per incident (fail closed if counter omitted)
deny contains "AUTO_ROLLBACK_LIMIT_EXCEEDED" if {
	input.tool_name == "rollback_action"
	input.reason == "health_degraded"
	object.get(input, "auto_rollback_count", 99) >= 1
}

blast_radius_level := "critical" if {
	input.namespace in protected_namespaces
} else := "high" if {
	input.tool_name in {"promote_policy_enforce", "revoke_sa_token"}
} else := "medium" if {
	input.tool_name in {"isolate_pod", "apply_policy_observe", "trigger_caldera_operation"}
} else := "low"

decision := {
	"allow": allow,
	"policy_version": policy_version,
	"reasons": deny,
	"kill_switch_active": kill_switch_active,
	"blast_radius_level": blast_radius_level,
}
