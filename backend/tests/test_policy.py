import json

import pytest
from fastapi import HTTPException

from app import main
from app.main import Principal, evaluate_policy_engine, policy_decision, security_checks


def test_revoked_agent_is_denied():
    assert policy_decision("revoked", "read", "doc:1", None) == {
        "decision": "DENY",
        "reason_code": "AGENT_REVOKED",
    }


def test_unknown_action_fails_closed():
    assert policy_decision("active", "run_shell", "host", None) == {
        "decision": "DENY",
        "reason_code": "ACTION_NOT_ALLOWLISTED",
    }


def test_sensitive_action_requires_matching_approval():
    class Record:
        status = "approved"
        action = "transfer"
        resource = "wallet:ops"
        amount_minor = None

    assert (
        policy_decision("active", "transfer", "wallet:ops", Record())["decision"]
        == "ALLOW"
    )
    assert (
        policy_decision("active", "delete", "wallet:ops", Record())["decision"]
        == "REQUIRE_APPROVAL"
    )
    assert (
        policy_decision("active", "transfer", "wallet:other", Record())["decision"]
        == "REQUIRE_APPROVAL"
    )


def test_read_only_action_is_allowed_for_active_agent():
    assert policy_decision("active", "inspect", "agent:abc", None) == {
        "decision": "ALLOW",
        "reason_code": "ACTIVE_AGENT_READ_ACTION",
    }


def test_opa_decision_is_used_and_receives_exact_approval_state(monkeypatch):
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def read(self):
            return b'{"result":{"decision":"ALLOW","reason_code":"APPROVAL_VERIFIED"}}'

    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["input"] = json.loads(request.data)["input"]
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr(main, "OPA_URL", "http://opa:8181")
    monkeypatch.setattr(main.urllib.request, "urlopen", fake_urlopen)

    class Approval:
        status = "approved"
        action = "transfer"
        resource = "wallet:abc"
        amount_minor = 25

    result = evaluate_policy_engine("active", "transfer", "wallet:abc", Approval(), 25)
    assert result == {"decision": "ALLOW", "reason_code": "APPROVAL_VERIFIED"}
    assert captured["url"] == "http://opa:8181/v1/data/nexus/decision"
    assert captured["input"]["approval_verified"] is True
    assert captured["timeout"] == 3


def test_opa_unavailable_fails_closed(monkeypatch):
    monkeypatch.setattr(main, "OPA_URL", "http://opa:8181")
    monkeypatch.setattr(
        main.urllib.request,
        "urlopen",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("offline")),
    )
    with pytest.raises(HTTPException) as unavailable:
        evaluate_policy_engine("active", "read", "agent:abc", None)
    assert unavailable.value.status_code == 503


def test_security_checks_run_against_active_policy_engine(monkeypatch):
    monkeypatch.setattr(main, "OPA_URL", "")
    result = security_checks(Principal("u", "org", "u@example.test", "Owner", "s"))
    assert result["passed"] is True
    assert len(result["checks"]) == 4
    assert all(item["passed"] for item in result["checks"])
