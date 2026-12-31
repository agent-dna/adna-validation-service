"""The ADNA Gateway for MCP: what it says to a Service on /mcp/check and /mcp/answered."""

import asyncio
import json

import pytest
from agentdna.error import (
    ADMIN_SAFELIST_CHECK_FAILED,
    GRADE_VERIFICATION_FAILED_HEAVY,
    RESULT_OK,
    TOOL_EXECUTION_FAILED,
)
from agentdna.http import build_http_call_payload
from agentdna.mcp.metadata import workflow_from_metadata, workflow_to_metadata
from agentdna.mcp.payload import build_mcp_tool_call_payload
from agentdna.mcp.relay.propagation import _descends_from
from agentdna.types import load_workflow
from starlette.testclient import TestClient

from adna_gateway import validator
from adna_gateway.services import SERVICE_KEY_HEADER
from adna_gateway.validator import check, create_app, mcp_answered, mcp_check

REFUND = {"payment_intent": "pi_1", "amount": 4000}


def signed_tools_call(user, agent, name="refund", arguments=REFUND, sent_arguments=None):
    """The person asks, the agent's relay signs a tools/call: the JSON-RPC body a Service receives.
    The workflow is the agent's signed call."""
    task = user.build(
        payload=build_http_call_payload("POST", "/request", '{"order": "4821"}', "application/json")
    )
    call = agent.build(
        payload=build_mcp_tool_call_payload(name, arguments), previous_workflows=task
    )
    body = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments if sent_arguments is None else sent_arguments,
            "_meta": {"progressToken": 3, **workflow_to_metadata(call)},
        },
    }
    return json.dumps(body), call


def tool_result(text, is_error=False):
    """The MCP server's JSON-RPC answer."""
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": is_error,
                "_meta": {"server": "kept"},
            },
        }
    )


def test_mcp_check_allows_and_says_what_to_forward(user, agent, second_agent, recorded, cbac):
    body, call = signed_tools_call(user, agent)
    verdict = asyncio.run(mcp_check(second_agent, body, cbac.url, cbac.key))

    assert verdict["allowed"]
    forwarded = json.loads(verdict["body"])
    assert forwarded == {  # the agent's tools/call, without its signed workflow
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "refund", "arguments": REFUND, "_meta": {"progressToken": 3}},
    }
    allowed = load_workflow(json.loads(verdict["workflow"]))
    assert allowed.get_latest_envelope().from_ == second_agent.get_actor_id()
    assert allowed.get_latest_envelope().parent_envelope[0].hash == call.get_latest_envelope().hash
    assert verdict["run_id"] == call.get_root_envelope().run_id

    assert call.get_latest_envelope().interaction_id
    assert cbac.calls == [
        {
            "cbac_url": cbac.url,
            "cbac_key": cbac.key,
            "agent_id": agent.get_actor_id(),
            "tool_name": "refund",
            "intent_id": call.id,
            "interaction_id": call.get_latest_envelope().interaction_id,  # this one call
            "user_query": '{"order": "4821"}',  # only the person's body, as on /check
            "arguments": REFUND,
            "mcp_did": second_agent.get_actor_id(),
        }
    ]
    assert recorded == []


def test_mcp_check_accepts_a_tools_description_but_does_not_send_it_to_cbac(
    user, agent, second_agent, recorded, registered_service, cbac
):
    body, _ = signed_tools_call(user, agent)
    app = create_app(
        second_agent,
        admin_service_key="the-admin-service-key",
        database_url=registered_service.database_url,
        cbac_url=cbac.url,
        cbac_key=cbac.key,
    )
    with TestClient(
        app, headers=registered_service.headers
    ) as client:  # as a Service that has it sends it
        verdict = client.post(
            "/adna-gateway/v1/mcp/check",
            json={"body": body, "description": "Refund a Stripe payment."},
        ).json()

    assert verdict["allowed"]
    assert "description" not in cbac.calls[0]


def test_mcp_check_refusals_are_signed_and_recorded(
    user, agent, second_agent, recorded, monkeypatch, cbac
):
    cbac.answer = ("deny", 4101)
    body, _ = signed_tools_call(user, agent)

    # CBAC says no: only its decision and code are recorded, never its message
    verdict = asyncio.run(mcp_check(second_agent, body, cbac.url, cbac.key))
    assert (verdict["allowed"], verdict["status"], verdict["code"]) == (False, 403, 4101)
    assert recorded[-1].get_latest_envelope().payload == "CBAC said deny (4101)"

    # Someone in the workflow not safelisted
    monkeypatch.setattr(
        validator, "_fetch_denylist", lambda url, actor_ids, key: [agent.get_actor_id()]
    )
    body, _ = signed_tools_call(user, agent)  # each call is signed anew: a copy is refused
    verdict = asyncio.run(mcp_check(second_agent, body))
    assert verdict["code"] == ADMIN_SAFELIST_CHECK_FAILED

    assert len(recorded) == 2


def test_mcp_check_refuses_what_is_not_a_signed_tools_call_without_recording(
    user, agent, second_agent, recorded
):
    body, call = signed_tools_call(user, agent)
    unsigned = json.loads(body)
    del unsigned["params"]["_meta"]["agentdna"]
    tools_list = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}

    for not_signed in (json.dumps(unsigned), json.dumps(tools_list), "not json", "[]"):
        verdict = asyncio.run(mcp_check(second_agent, not_signed))
        assert (verdict["allowed"], verdict["status"], verdict["code"]) == (False, 400, 0)
    assert recorded == []


def test_mcp_check_verifies_every_signature_and_does_not_record_a_forged_workflow(
    user, agent, second_agent, recorded
):
    body, _ = signed_tools_call(user, agent)
    forged = body.replace("4821", "9999")  # the person's request, changed under their signature

    verdict = asyncio.run(mcp_check(second_agent, forged))

    assert (verdict["allowed"], verdict["status"], verdict["code"]) == (
        False,
        403,
        GRADE_VERIFICATION_FAILED_HEAVY,
    )
    assert recorded == []


def test_mcp_answered_signs_the_result_on_the_agents_call_so_the_relay_accepts_it(
    user, agent, second_agent, recorded
):
    body, call = signed_tools_call(user, agent)
    verdict = asyncio.run(mcp_check(second_agent, body))

    result = asyncio.run(mcp_answered(second_agent, verdict["workflow"], 200, tool_result("re_1")))

    answer = json.loads(result["body"])
    assert (answer["jsonrpc"], answer["id"]) == ("2.0", 7)
    assert answer["result"]["content"] == [{"type": "text", "text": "re_1"}]
    assert answer["result"]["_meta"]["server"] == "kept"

    # What the agent's relay checks: signed directly on its call, and genuine
    successor = workflow_from_metadata(answer["result"]["_meta"])
    assert successor is not None
    assert _descends_from(successor, call)
    assert agent.verify(successor) == RESULT_OK

    signed = json.loads(successor.get_latest_envelope().payload)
    assert signed == {
        "type": "mcp_result",
        "version": "1.0",
        "method": "tools/call",
        "status": "success",
        "result": {"content": [{"type": "text", "text": "re_1"}], "isError": False},
    }
    assert successor.get_latest_envelope().from_ == second_agent.get_actor_id()
    assert recorded == []  # a success is recorded when the person's code records the task


def test_a_replayed_tools_call_is_refused_without_recording(user, agent, second_agent, recorded):
    pytest.importorskip("agentdna.replay")  # from the SDK version that added it
    body, _ = signed_tools_call(user, agent)

    assert asyncio.run(mcp_check(second_agent, body))["allowed"]
    replayed = asyncio.run(mcp_check(second_agent, body))

    assert (replayed["allowed"], replayed["status"]) == (False, 403)
    assert recorded == []


def test_a_tool_may_answer_an_hour_after_its_allowed(
    user, agent, second_agent, recorded, monkeypatch
):
    replay = pytest.importorskip("agentdna.replay")  # from the SDK version that added it
    body, _ = signed_tools_call(user, agent)
    allowed = asyncio.run(mcp_check(second_agent, body))["workflow"]

    an_hour_later = replay._current_time() + 3600
    monkeypatch.setattr(replay, "_current_time", lambda: an_hour_later)
    result = asyncio.run(mcp_answered(second_agent, allowed, 200, tool_result("re_1")))

    assert "agentdna" in json.loads(result["body"])["result"]["_meta"]


def test_mcp_answered_signs_and_records_a_tool_error(user, agent, second_agent, recorded):
    body, call = signed_tools_call(user, agent)
    verdict = asyncio.run(mcp_check(second_agent, body))

    result = asyncio.run(
        mcp_answered(second_agent, verdict["workflow"], 200, tool_result("card declined", True))
    )

    successor = workflow_from_metadata(json.loads(result["body"])["result"]["_meta"])
    assert successor is not None
    step = successor.get_latest_envelope()
    assert step.status_code == TOOL_EXECUTION_FAILED  # the relay takes it as the tool's answer
    assert json.loads(step.payload)["status"] == "error"
    assert _descends_from(successor, call)
    assert recorded == [successor]


def test_mcp_answered_records_an_http_or_jsonrpc_error_and_passes_it_through(
    user, agent, second_agent, recorded
):
    body, call = signed_tools_call(user, agent)
    allowed = asyncio.run(mcp_check(second_agent, body))["workflow"]
    jsonrpc_error = json.dumps(
        {"jsonrpc": "2.0", "id": 7, "error": {"code": -32602, "message": "Unknown tool: refund"}}
    )

    assert asyncio.run(mcp_answered(second_agent, allowed, 502, "bad Service")) == {
        "recorded": True
    }
    assert asyncio.run(mcp_answered(second_agent, allowed, 200, jsonrpc_error)) == {
        "recorded": True
    }
    asyncio.run(mcp_answered(second_agent, allowed, 403, reason="no Stripe key for this run"))

    assert [step.get_latest_envelope().payload for step in recorded] == [
        "the MCP server answered 502",
        "Unknown tool: refund",
        "no Stripe key for this run",
    ]
    for step in recorded:
        assert step.get_latest_envelope().status_code == TOOL_EXECUTION_FAILED
        assert _descends_from(step, call)


def event_stream(*messages, newline="\n"):
    """An MCP server's answer as an event stream (text/event-stream), one event per message."""
    return "".join(
        f"event: message{newline}data: {message}{newline}{newline}" for message in messages
    )


def test_mcp_answered_reads_an_answer_sent_as_an_event_stream_and_answers_json(
    user, agent, second_agent, recorded
):
    body, call = signed_tools_call(user, agent)
    allowed = asyncio.run(mcp_check(second_agent, body))["workflow"]
    progress = json.dumps(
        {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}
    )

    for newline in ("\n", "\r\n"):
        streamed = event_stream(progress, tool_result("KAN-1"), newline=newline)
        result = asyncio.run(mcp_answered(second_agent, allowed, 200, streamed))

        answer = json.loads(result["body"])  # JSON, whatever the MCP server sent
        assert (answer["jsonrpc"], answer["id"]) == ("2.0", 7)
        assert answer["result"]["content"] == [{"type": "text", "text": "KAN-1"}]
        assert answer["result"]["_meta"]["server"] == "kept"
        successor = workflow_from_metadata(answer["result"]["_meta"])
        assert successor is not None
        assert _descends_from(successor, call)
        assert json.loads(successor.get_latest_envelope().payload)["status"] == "success"
    assert recorded == []

    # A JSON-RPC error in the stream is recorded, as when it comes as JSON
    jsonrpc_error = json.dumps(
        {"jsonrpc": "2.0", "id": 7, "error": {"code": -32602, "message": "Unknown tool"}}
    )
    streamed = event_stream(progress, jsonrpc_error)
    assert asyncio.run(mcp_answered(second_agent, allowed, 200, streamed)) == {"recorded": True}
    assert [step.get_latest_envelope().payload for step in recorded] == ["Unknown tool"]

    # A stream with no answer in it: nothing to sign
    streamed = event_stream(progress)
    assert asyncio.run(mcp_answered(second_agent, allowed, 200, streamed)) == {"recorded": True}
    assert recorded[-1].get_latest_envelope().payload == "the MCP server answered 200"


def test_mcp_answered_signs_nothing_on_a_step_that_is_not_its_own_allowed_for_a_tools_call(
    user, agent, second_agent, recorded
):
    body, call = signed_tools_call(user, agent)
    not_the_services = agent.build(
        payload='{"allowed": "tools/call refund"}', previous_workflows=call
    )
    rest_allowed = asyncio.run(
        check(
            second_agent,
            "/x",
            json.dumps(
                {
                    "agentdna": {
                        "intent_workflow": agent.build(
                            payload=build_http_call_payload("POST", "/x", "{}", "application/json"),
                            previous_workflows=user.build(payload="y"),
                        ).serialize()
                    }
                }
            ),
        )
    )["workflow"]

    for workflow in (call.serialize(), not_the_services.serialize(), rest_allowed, "not json"):
        assert "error" in asyncio.run(mcp_answered(second_agent, workflow, 200, tool_result("x")))
        assert "error" in asyncio.run(mcp_answered(second_agent, workflow, 500))
    assert recorded == []


def test_mcp_answers_over_http(user, agent, second_agent, recorded, registered_service):
    client = TestClient(
        create_app(
            second_agent,
            admin_service_key="the-admin-service-key",
            database_url=registered_service.database_url,
        ),
        headers=registered_service.headers,
    )
    body, _ = signed_tools_call(user, agent)

    verdict = client.post("/adna-gateway/v1/mcp/check", json={"body": body}).json()
    assert verdict["allowed"]

    result = client.post(
        "/adna-gateway/v1/mcp/answered",
        json={"workflow": verdict["workflow"], "status": 200, "body": tool_result("re_1")},
    ).json()
    assert "agentdna" in json.loads(result["body"])["result"]["_meta"]


def test_mcp_writes_server_in_and_server_out_under_the_agents_call(
    user, agent, second_agent, recorded, evidence_rows
):
    body, call = signed_tools_call(user, agent)
    verdict = asyncio.run(mcp_check(second_agent, body, headers={}))  # the agent sent no key
    stripe = "http://stripe-mcp:9001/mcp"
    asyncio.run(
        mcp_answered(
            second_agent,
            verdict["workflow"],
            200,
            tool_result("re_1"),
            headers={"Authorization": "Bearer the-stripe-key"},
            destination=stripe,
        )
    )

    check_row, answer_row = evidence_rows()
    the_agents_call = call.get_latest_envelope().signature
    assert (check_row["source"], check_row["request_id"]) == ("server_in", the_agents_call)
    assert [c["check_type"] for c in check_row["checks"]] == ["grade", "safelist", "cbac"]
    assert (answer_row["source"], answer_row["request_id"]) == ("server_out", the_agents_call)
    assert (answer_row["destination"], answer_row["auth_status"]) == (stripe, "accepted")
    assert answer_row["checks"] is None and answer_row["res_info"] is None
    assert "the-stripe-key" not in json.dumps(answer_row)


def test_the_calls_a_tool_made_are_recorded_under_the_agents_call(
    user, agent, second_agent, recorded, evidence_rows
):
    # 1. A server running the SDK reports two calls to the same site: refused, then accepted
    body, call = signed_tools_call(user, agent)
    verdict = asyncio.run(mcp_check(second_agent, body))
    calendar_call = {
        "headers": {"authorization": "Bearer the-calendar-key"},
        "destination": "calendar.test",
    }
    client = TestClient(create_app(second_agent, admin_service_key="unused", database_url="unused"))
    answer = client.post(
        "/adna-gateway/v1/mcp/answered",
        json={
            "workflow": verdict["workflow"],
            "status": 200,
            "body": tool_result("3 meetings"),
            "backend_calls": [{**calendar_call, "status": 401}, {**calendar_call, "status": 200}],
        },
    ).json()
    assert "body" in answer  # signed, as without them

    # 2. Both are on record under the agent's call, with a fingerprint and never the key
    refused, accepted = evidence_rows()
    assert (refused["status_code"], refused["auth_status"]) == (401, "rejected")
    assert (accepted["status_code"], accepted["auth_status"]) == (200, "accepted")
    for row in (refused, accepted):
        assert (row["source"], row["destination"]) == ("server_out", "calendar.test")
        assert row["request_id"] == call.get_latest_envelope().signature
        assert row["credential_id"] and "the-calendar-key" not in json.dumps(row)


def test_mcp_check_records_the_credential_row_once_done_with_what_each_check_found(
    user, agent, second_agent, recorded, check_rows, monkeypatch, cbac
):
    intent_ids = []

    def signed_call():  # each call is signed anew: a copy is refused
        body, call = signed_tools_call(user, agent)
        intent_ids.append(call.id)
        return body

    key = {"Authorization": "Bearer the-agents-key"}

    def failed(check_type, answer):  # its message is the reason the Service was given
        return (check_type, "failed", answer["reason"])

    grade, safelist, cbac_passed = (
        ("grade", "passed", ""),
        ("safelist", "passed", ""),
        ("cbac", "passed", ""),
    )

    asyncio.run(mcp_check(second_agent, signed_call(), cbac.url, cbac.key, key))
    asyncio.run(mcp_check(second_agent, signed_call(), None, "", key))  # CBAC off
    cbac.answer = ("deny", 4101)
    denied = asyncio.run(mcp_check(second_agent, signed_call(), cbac.url, cbac.key, key))
    cbac.error = RuntimeError("CBAC is down")
    cbac_down = asyncio.run(mcp_check(second_agent, signed_call(), cbac.url, cbac.key, key))
    cbac.answer, cbac.error = ("allow", 4301), None
    forged = signed_call().replace("4821", "9999")
    not_genuine = asyncio.run(mcp_check(second_agent, forged, cbac.url, cbac.key, key))
    monkeypatch.setattr(
        validator, "_fetch_denylist", lambda url, actor_ids, key: [agent.get_actor_id()]
    )
    not_safelisted = asyncio.run(mcp_check(second_agent, signed_call(), cbac.url, cbac.key, key))

    def admin_down(url, actor_ids, key):
        raise ConnectionError("provenance layer down")

    monkeypatch.setattr(validator, "_fetch_denylist", admin_down)
    safelist_down = asyncio.run(mcp_check(second_agent, signed_call(), cbac.url, cbac.key, key))

    assert [row["intent_id"] for row in check_rows] == intent_ids
    assert [row["checks"] for row in check_rows] == [  # in the order they ran
        [grade, safelist, cbac_passed],
        [grade, safelist, ("cbac", "disabled", "")],  # CBAC off
        [grade, safelist, failed("cbac", denied)],
        [
            grade,
            safelist,
            failed("cbac", cbac_down),
        ],  # couldn't run: failed, and the reason says so
        [failed("grade", not_genuine), ("safelist", "skipped", ""), ("cbac", "skipped", "")],
        [grade, failed("safelist", not_safelisted), ("cbac", "skipped", "")],
        [grade, failed("safelist", safelist_down), ("cbac", "skipped", "")],
    ]


def test_mcp_check_records_no_credential_row_without_headers_or_a_signed_call(
    user, agent, second_agent, recorded, check_rows
):
    body, _ = signed_tools_call(user, agent)
    tools_list = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

    asyncio.run(mcp_check(second_agent, body))  # the Service sent no headers
    asyncio.run(mcp_check(second_agent, tools_list, headers={}))  # nothing signed to file it under

    assert check_rows == []


def test_mcp_check_answers_only_a_registered_service_and_records_which_one_asked(
    user, agent, second_agent, recorded, registered_service, check_rows
):
    client = TestClient(
        create_app(
            second_agent,
            admin_service_key="the-admin-service-key",
            database_url=registered_service.database_url,
        )
    )
    body, _ = signed_tools_call(user, agent)
    call = {"body": body, "headers": {"Authorization": "Bearer the-agents-key"}}

    for headers in ({}, {SERVICE_KEY_HEADER: "not-registered"}):
        answer = client.post("/adna-gateway/v1/mcp/check", json=call, headers=headers)
        assert answer.status_code == 401
    assert recorded == [] and check_rows == []  # nothing checked, signed or recorded

    verdict = client.post(
        "/adna-gateway/v1/mcp/check", json=call, headers=registered_service.headers
    ).json()
    assert verdict["allowed"]
    assert [row["res_info"] for row in check_rows] == [
        {"name": "Support Kong", "key_hash": registered_service.key_hash}
    ]
