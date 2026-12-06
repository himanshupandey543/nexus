package nexus

default decision := {"decision": "DENY", "reason_code": "ACTION_NOT_ALLOWLISTED"}

decision := {"decision": "DENY", "reason_code": "AGENT_REVOKED"} if {
	input.agent_status != "active"
}

decision := {"decision": "ALLOW", "reason_code": "APPROVAL_VERIFIED"} if {
	input.agent_status == "active"
	input.action in {"transfer", "external_write", "delete"}
	input.approval_verified == true
}

decision := {"decision": "REQUIRE_APPROVAL", "reason_code": "SENSITIVE_ACTION"} if {
	input.agent_status == "active"
	input.action in {"transfer", "external_write", "delete"}
	input.approval_verified == false
}

decision := {"decision": "ALLOW", "reason_code": "ACTIVE_AGENT_READ_ACTION"} if {
	input.agent_status == "active"
	input.action in {"read", "list", "inspect"}
}
