"""The CBAC client: one POST to /cbac/v2/authorize."""

import pytest

from adna_validation import cbac

CALL = {
    "agent_id": "did:agent",
    "tool_name": "refund",
    "intent_id": "intent-1",
    "interaction_id": "call-1",
    "user_query": "Refund order 4821",
    "arguments": {"amount": 4000},
    "mcp_did": "did:validation-service",
}


class Answer:
    def __init__(self, body, status=200):
        self.body, self.status_code = body, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self.body


def test_cbac_is_asked_once_with_its_key_and_gives_its_decision(monkeypatch):
    posted = []

    def post(url, json, headers, timeout):
        posted.append((url, json, headers))
        return Answer(
            {
                "success": True,
                "message": "Denied: ...",
                "data": {"decision": "deny", "status_code": 4101},
            }
        )

    monkeypatch.setattr(cbac.requests, "post", post)

    assert cbac.authorize("https://cbac.example", "the-cbac-key", **CALL) == ("deny", 4101)
    assert posted == [
        (
            "https://cbac.example/cbac/v2/authorize",
            {**CALL, "callee_type": "tool"},
            {"X-CBAC-Key": "the-cbac-key"},
        )
    ]


@pytest.mark.parametrize(
    "answer",
    [
        Answer(
            {
                "success": False,
                "message": "boom",
                "data": {"decision": "error", "status_code": 9001},
            }
        ),
        Answer({"success": False, "message": "boom", "data": None}, status=500),
    ],
)
def test_no_decision_from_cbac_raises(monkeypatch, answer):
    monkeypatch.setattr(cbac.requests, "post", lambda url, json, headers, timeout: answer)

    with pytest.raises(RuntimeError):
        cbac.authorize("https://cbac.example", "the-cbac-key", **CALL)
