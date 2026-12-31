package aegis.gate_test

import rego.v1

import data.aegis.gate

test_al1_query_siem_allowed if {
	res := gate.decision with input as {
		"caller": "hunter-node",
		"tool_name": "query_siem",
		"namespace": "range-prod",
		"recent_count": 0,
	}
	res.allow == true
	count(res.reasons) == 0
}

test_triage_node_denied_every_tool if {
	res := gate.decision with input as {
		"caller": "triage-node",
		"tool_name": "query_siem",
		"namespace": "range-dev",
		"recent_count": 0,
	}
	res.allow == false
	"TRIAGE_NODE_FORBIDDEN" in res.reasons
}

test_unknown_tool_denied if {
	res := gate.decision with input as {
		"caller": "remediation-node",
		"tool_name": "exec_shell_command",
		"namespace": "range-dev",
		"recent_count": 0,
	}
	res.allow == false
	"UNKNOWN_TOOL" in res.reasons
}

test_kill_switch_blocks_mutating_allows_read if {
	mut := gate.decision with input as {
		"caller": "remediation-node",
		"tool_name": "isolate_pod",
		"namespace": "range-dev",
		"recent_count": 0,
		"ttl_seconds": 900,
		"human_approval_token_valid": true,
	} with data.aegis.kill_switch_active as true
	mut.allow == false
	"KILL_SWITCH_ACTIVE" in mut.reasons

	rd := gate.decision with input as {
		"caller": "hunter-node",
		"tool_name": "query_siem",
		"namespace": "range-prod",
		"recent_count": 0,
	} with data.aegis.kill_switch_active as true
	rd.allow == true
}

test_isolate_pod_protected_namespace_denied if {
	res := gate.decision with input as {
		"caller": "remediation-node",
		"tool_name": "isolate_pod",
		"namespace": "kube-system",
		"recent_count": 0,
		"ttl_seconds": 900,
		"human_approval_token_valid": true,
	}
	res.allow == false
	"PROTECTED_NAMESPACE" in res.reasons
	res.blast_radius_level == "critical"
}

test_isolate_pod_al4_off_by_default_in_range_dev if {
	res_off := gate.decision with input as {
		"caller": "remediation-node",
		"tool_name": "isolate_pod",
		"namespace": "range-dev",
		"recent_count": 0,
		"ttl_seconds": 900,
		"human_approval_token_valid": false,
	}
	res_off.allow == false
	"AL4_DISABLED_IN_RANGE_DEV" in res_off.reasons

	res_on := gate.decision with input as {
		"caller": "remediation-node",
		"tool_name": "isolate_pod",
		"namespace": "range-dev",
		"recent_count": 0,
		"ttl_seconds": 900,
		"human_approval_token_valid": false,
	} with data.aegis.enable_al4_range_dev as true
	res_on.allow == true
}

test_isolate_pod_rate_limit_enforced if {
	res := gate.decision with input as {
		"caller": "remediation-node",
		"tool_name": "isolate_pod",
		"namespace": "range-dev",
		"recent_count": 2,
		"ttl_seconds": 900,
		"human_approval_token_valid": true,
	}
	res.allow == false
	"RATE_LIMIT_EXCEEDED" in res.reasons
}

test_promote_enforce_requires_human_sandbox_and_selector if {
	bad := gate.decision with input as {
		"caller": "remediation-node",
		"tool_name": "promote_policy_enforce",
		"namespace": "range-prod",
		"recent_count": 0,
		"human_approval_token_valid": false,
		"passing_sandbox_run": false,
		"pod_selector": {},
	}
	bad.allow == false
	"HUMAN_APPROVAL_REQUIRED" in bad.reasons
	"SANDBOX_PASS_REQUIRED" in bad.reasons
	"EMPTY_POD_SELECTOR" in bad.reasons

	good := gate.decision with input as {
		"caller": "remediation-node",
		"tool_name": "promote_policy_enforce",
		"namespace": "range-prod",
		"recent_count": 0,
		"human_approval_token_valid": true,
		"passing_sandbox_run": true,
		"pod_selector": {"app": "billing-worker"},
	}
	good.allow == true
}

test_caldera_prod_only_human_approved_judge_replay if {
	deny_emul := gate.decision with input as {
		"caller": "red-planner",
		"tool_name": "trigger_caldera_operation",
		"namespace": "range-prod",
		"mode": "emulate",
		"recent_count": 0,
		"human_approval_token_valid": false,
	}
	deny_emul.allow == false
	"CALDERA_PROD_DENIED" in deny_emul.reasons
	"CALDERA_PROD_HUMAN_TOKEN_REQUIRED" in deny_emul.reasons

	allow_replay := gate.decision with input as {
		"caller": "purple-judge",
		"tool_name": "trigger_caldera_operation",
		"namespace": "range-prod",
		"mode": "judge_replay",
		"recent_count": 0,
		"human_approval_token_valid": true,
	}
	allow_replay.allow == true
}

test_auto_rollback_limited_to_once_per_incident if {
	first := gate.decision with input as {
		"caller": "verification-node",
		"tool_name": "rollback_action",
		"namespace": "range-prod",
		"reason": "health_degraded",
		"auto_rollback_count": 0,
		"recent_count": 0,
	}
	first.allow == true

	second := gate.decision with input as {
		"caller": "verification-node",
		"tool_name": "rollback_action",
		"namespace": "range-prod",
		"reason": "health_degraded",
		"auto_rollback_count": 1,
		"recent_count": 0,
	}
	second.allow == false
	"AUTO_ROLLBACK_LIMIT_EXCEEDED" in second.reasons
}

test_draft_ability_must_be_inactive if {
	res := gate.decision with input as {
		"caller": "red-planner",
		"tool_name": "draft_ability",
		"namespace": "range-dev",
		"recent_count": 0,
		"enabled": true,
	}
	res.allow == false
	"DRAFT_ABILITY_MUST_BE_INACTIVE" in res.reasons
}

test_omitted_fields_fail_closed if {
	res := gate.decision with input as {
		"caller": "remediation-node",
		"tool_name": "isolate_pod",
		"namespace": "range-dev",
	}
	res.allow == false
	"RATE_COUNTER_REQUIRED" in res.reasons
	"TTL_REQUIRED" in res.reasons
	"AL4_DISABLED_IN_RANGE_DEV" in res.reasons
}
