"""The ADNA Gateway: what it says to a Service on /check and /answered."""

import asyncio
import base64
import json

import httpx
from agentdna.auth.evidence import ResInfo
from agentdna.auth.outgoing_sealing import seal_outgoing_call
from agentdna.auth.sealing import SEALED_CREDENTIAL_HEADER
from agentdna.error import (
    ADMIN_SAFELIST_CHECK_FAILED,
    GRADE_VERIFICATION_FAILED_HEAVY,
    HTTP_CALL_SIGNED_FOR_ANOTHER_PATH,
    SEALED_CREDENTIAL_REFUSED,
    TOOL_EXECUTION_FAILED,
)
from agentdna.http import (
    answer_from_body,
    build_http_answer_payload,
    build_http_call_payload,
    workflow_from_body,
    workflow_to_body,
)
from agentdna.mcp.metadata import workflow_to_metadata
from agentdna.types import load_workflow
from starlette.testclient import TestClient

from adna_gateway import validator
from adna_gateway.services import SERVICE_KEY_HEADER
from adna_gateway.validator import answered, check, create_app

PDF = b"%PDF-1.7\n\xff\xfe\x00\x01 not text"


def signers_in_line(workflow):
    """Who signed each step, newest first. Fails if the workflow ever branches."""
    signers = []
    step = workflow.get_latest_envelope()
    while step:
        signers.append(step.from_)
        assert len(step.parent_envelope or []) <= 1
        step = step.parent_envelope[0] if step.parent_envelope else None
    return signers


def agent_call_root_run_id(verdict):
    """The run of the person's first step, read from the workflow the ADNA Gateway signed."""
    return load_workflow(json.loads(verdict["workflow"])).get_root_envelope().run_id


def agent_call_root_signer(verdict):
    """Who signed the person's first step, read from the workflow the ADNA Gateway signed."""
    return load_workflow(json.loads(verdict["workflow"])).get_root_envelope().from_


def agent_call(user, agent, path, data):
    """The person asks, the agent signs a call: the body a Service receives."""
    task = user.build(
        payload=build_http_call_payload(
            "POST", "/issues", '{"title": "Login bug"}', "application/json"
        )
    )
    call = build_http_call_payload("POST", path, json.dumps(data), "application/json")
    return json.dumps(workflow_to_body(agent.build(payload=call, previous_workflows=task)))


def test_validator_allows_and_says_what_to_forward(user, agent, second_agent, recorded, cbac):
    verdict = asyncio.run(
        check(
            second_agent,
            "/github/issues",
            agent_call(user, agent, "/github/issues", {"title": "x"}),
            cbac.url,
            cbac.key,
        )
    )

    assert verdict["allowed"]
    assert (verdict["method"], verdict["path"], verdict["content_type"]) == (
        "POST",
        "/github/issues",
        "application/json",
    )
    assert json.loads(verdict["body"]) == {"title": "x"}
    assert verdict["run_id"] == agent_call_root_run_id(verdict)
    assert verdict["signer_did"] == agent_call_root_signer(verdict)
    step = load_workflow(json.loads(verdict["workflow"]))
    assert signers_in_line(step) == [
        second_agent.get_actor_id(),
        agent.get_actor_id(),
        user.get_actor_id(),
    ]

    agents_call = step.get_latest_envelope().parent_envelope[0]
    assert agents_call.interaction_id
    assert cbac.calls == [
        {
            "cbac_url": cbac.url,
            "cbac_key": cbac.key,
            "agent_id": agent.get_actor_id(),
            "tool_name": "POST /github/issues",
            "intent_id": step.id,
            "interaction_id": agents_call.interaction_id,  # this one call
            "user_query": '{"title": "Login bug"}',  # only the person's body, not their signed call
            "arguments": {"title": "x"},
            "mcp_did": second_agent.get_actor_id(),
        }
    ]
    assert recorded == []


def test_validator_refusals_are_signed_and_recorded(
    user, agent, second_agent, recorded, monkeypatch, cbac
):
    cbac.answer = ("deny", 4101)
    body = agent_call(user, agent, "/github/issues", {"title": "x"})

    # CBAC says no: only its decision and code are recorded, never its message
    verdict = asyncio.run(check(second_agent, "/github/issues", body, cbac.url, cbac.key))
    assert (verdict["allowed"], verdict["status"], verdict["code"]) == (False, 403, 4101)
    assert recorded[-1].get_latest_envelope().payload == "CBAC said deny (4101)"

    # Signed for another path (each call is signed anew: a copy is refused)
    body = agent_call(user, agent, "/github/issues", {"title": "x"})
    verdict = asyncio.run(check(second_agent, "/github/repos/delete", body))
    assert verdict["code"] == HTTP_CALL_SIGNED_FOR_ANOTHER_PATH

    # Someone in the workflow not safelisted: every signer is checked, the person too
    asked = []
    monkeypatch.setattr(
        validator,
        "_fetch_denylist",
        lambda url, actor_ids, key: asked.extend(actor_ids) or [agent.get_actor_id()],
    )
    body = agent_call(user, agent, "/github/issues", {"title": "x"})
    verdict = asyncio.run(check(second_agent, "/github/issues", body))
    assert verdict["code"] == ADMIN_SAFELIST_CHECK_FAILED
    assert sorted(asked) == sorted([user.get_actor_id(), agent.get_actor_id()])

    assert len(recorded) == 3
    assert all(step.get_latest_envelope().from_ == second_agent.get_actor_id() for step in recorded)
    assert "workflow" not in verdict  # a refusal is on record; nothing travels back


def test_validator_refuses_a_body_with_no_workflow_without_recording(second_agent, recorded):
    verdict = asyncio.run(check(second_agent, "/github/issues", '{"title": "x"}'))

    assert (verdict["allowed"], verdict["status"]) == (False, 400)
    assert recorded == []


def test_validator_verifies_every_signature_and_does_not_record_a_forged_workflow(
    user, agent, second_agent, recorded
):
    body = agent_call(user, agent, "/github/issues", {"title": "x"}).replace(
        "Login bug", "Delete the repo"
    )
    verdict = asyncio.run(check(second_agent, "/github/issues", body))

    assert (verdict["allowed"], verdict["code"]) == (False, GRADE_VERIFICATION_FAILED_HEAVY)
    assert recorded == []


def test_validator_signs_the_apps_answer_on_its_own_allowed(user, agent, second_agent, recorded):
    verdict = asyncio.run(
        check(second_agent, "/github/issues", agent_call(user, agent, "/github/issues", {}))
    )

    result = asyncio.run(
        answered(second_agent, verdict["workflow"], 201, "application/json", '{"number": 12}')
    )

    workflow, status, content_type, answer = answer_from_body(json.dumps(result["body"]))
    assert (status, content_type, answer) == (
        201,
        "application/json",
        '{"number": 12}',
    )  # GitHub's real status
    service = second_agent.get_actor_id()
    assert signers_in_line(workflow) == [
        service,
        service,
        agent.get_actor_id(),
        user.get_actor_id(),
    ]
    assert recorded == []  # a success is recorded when the person's code records the task


def test_validator_forwards_and_signs_binary_bodies(user, agent, second_agent, recorded, cbac):
    task = user.build(payload="Upload the report")
    call = build_http_call_payload(
        "POST", "/files", base64.b64encode(PDF).decode(), "application/pdf", "base64"
    )
    body = json.dumps(workflow_to_body(agent.build(payload=call, previous_workflows=task)))

    verdict = asyncio.run(check(second_agent, "/files", body, cbac.url, cbac.key))
    assert verdict["encoding"] == "base64" and base64.b64decode(verdict["body"]) == PDF
    assert cbac.calls[0]["arguments"] == {"body": f"<binary, {len(PDF)} bytes>"}

    # The Service sends every app answer as base64: binary stays binary, text is signed as text
    result = asyncio.run(
        answered(
            second_agent,
            verdict["workflow"],
            200,
            "application/pdf",
            base64.b64encode(PDF).decode(),
            encoding="base64",
        )
    )
    assert answer_from_body(json.dumps(result["body"]))[3] == PDF

    result = asyncio.run(
        answered(
            second_agent,
            verdict["workflow"],
            200,
            "application/json",
            base64.b64encode(b'{"ok": true}').decode(),
            encoding="base64",
        )
    )
    signed = json.loads(
        load_workflow(json.loads(result["body"]["agentdna"]["intent_workflow"]))
        .get_latest_envelope()
        .payload
    )
    assert signed["body"] == '{"ok": true}' and "encoding" not in signed


def test_validator_records_an_app_error_on_its_own_allowed(user, agent, second_agent, recorded):
    verdict = asyncio.run(
        check(second_agent, "/github/issues", agent_call(user, agent, "/github/issues", {}))
    )

    assert asyncio.run(answered(second_agent, verdict["workflow"], 500, "text/plain", "boom")) == {
        "recorded": True
    }

    step = recorded[0].get_latest_envelope()
    assert (step.payload, step.status_code) == ("the app answered 500", TOOL_EXECUTION_FAILED)
    service = second_agent.get_actor_id()
    assert signers_in_line(recorded[0]) == [
        service,
        service,
        agent.get_actor_id(),
        user.get_actor_id(),
    ]


def test_validator_signs_nothing_on_a_step_that_is_not_its_own_allowed(
    user, agent, second_agent, recorded
):
    task = user.build(payload="y")
    not_the_services = agent.build(payload='{"allowed": "POST /x"}', previous_workflows=task)
    not_an_allowed = second_agent.build(
        payload=build_http_answer_payload("x", "text/plain", 200), previous_workflows=task
    )

    for workflow in (not_the_services, not_an_allowed):
        assert "error" in asyncio.run(
            answered(second_agent, workflow.serialize(), 201, "text/plain", "forged")
        )
        assert "error" in asyncio.run(answered(second_agent, workflow.serialize(), 500))
    assert recorded == []


def test_validator_answers_over_http(user, agent, second_agent, recorded, registered_service):
    client = TestClient(
        create_app(
            second_agent,
            admin_service_key="the-admin-service-key",
            database_url=registered_service.database_url,
        ),
        headers=registered_service.headers,
    )
    body = agent_call(user, agent, "/notes?day=mon", {})

    assert client.get("/health").json() == {"status": "ok"}

    verdict = client.post(
        "/adna-gateway/v1/check", json={"path": "/notes?day=mon", "body": body}
    ).json()
    assert verdict["allowed"]

    result = client.post(
        "/adna-gateway/v1/answered",
        json={
            "workflow": verdict["workflow"],
            "status": 200,
            "content_type": "application/json",
            "body": "{}",
        },
    ).json()
    assert list(result["body"]) == ["agentdna"]


def test_cbac_gets_plain_text_intent_as_it_is(user, agent):
    task = user.build(payload="Open an issue about the login bug")
    workflow = agent.build(
        payload=build_http_call_payload("POST", "/issues", "{}", "application/json"),
        previous_workflows=task,
    )

    assert validator._get_intent(workflow) == "Open an issue about the login bug"


# Credential rows


def test_the_validator_writes_server_in_and_server_out_under_the_agents_call(
    user, agent, second_agent, recorded, evidence_rows
):
    body = agent_call(user, agent, "/github/issues", {})
    verdict = asyncio.run(
        check(second_agent, "/github/issues", body, headers={})
    )  # the agent sent no key
    app = "https://api.github.com/repos/o/r/issues"
    asyncio.run(
        answered(
            second_agent,
            verdict["workflow"],
            201,
            "application/json",
            "{}",
            headers={"Authorization": "Bearer the-app-key"},
            destination=app,
        )
    )

    the_agents_call = (
        load_workflow(json.loads(verdict["workflow"])).get_latest_envelope().parent_envelope[0]
    )
    check_row, answer_row = evidence_rows()
    assert (check_row["source"], check_row["request_id"]) == (
        "server_in",
        the_agents_call.signature,
    )
    assert (check_row["auth_method"], check_row["auth_status"]) == (
        "none",
        "unknown",
    )  # the ADNA Gateway doesn't judge keys
    assert [c["check_type"] for c in check_row["checks"]] == ["grade", "safelist", "cbac"]
    assert (answer_row["source"], answer_row["request_id"]) == (
        "server_out",
        the_agents_call.signature,
    )
    assert (answer_row["destination"], answer_row["auth_status"]) == (app, "accepted")
    assert answer_row["checks"] is None and answer_row["res_info"] is None
    assert answer_row["credential_id"] and "the-app-key" not in json.dumps(
        answer_row
    )  # a fingerprint, never the key


def test_the_app_refusing_the_key_shows_rejected_and_no_headers_means_no_rows(
    user, agent, second_agent, recorded, evidence_rows
):
    body = agent_call(user, agent, "/github/issues", {})

    verdict = asyncio.run(
        check(second_agent, "/github/issues", body)
    )  # no headers given: no row from the check
    asyncio.run(
        answered(
            second_agent,
            verdict["workflow"],
            401,
            "application/json",
            "{}",
            headers={"Authorization": "Bearer expired"},
            destination="https://api.github.com",
        )
    )

    [server_out] = evidence_rows()
    assert (server_out["source"], server_out["auth_status"]) == ("server_out", "rejected")


def test_the_adna_gateway_stopping_a_call_after_the_yes_records_its_reason(
    user, agent, second_agent, recorded
):
    verdict = asyncio.run(
        check(second_agent, "/github/issues", agent_call(user, agent, "/github/issues", {}))
    )

    asyncio.run(
        answered(
            second_agent, verdict["workflow"], 403, reason="IBS: GitHub not allowed for this run"
        )
    )

    assert recorded[0].get_latest_envelope().payload == "IBS: GitHub not allowed for this run"


def test_validator_records_the_credential_row_once_done_with_what_each_check_found(
    user, agent, second_agent, recorded, check_rows, cbac
):
    # Each call is signed anew: a copy is refused
    genuine, misdirected, to_forge = (
        agent_call(user, agent, "/github/issues", {"title": "x"}) for _ in range(3)
    )
    forged = to_forge.replace("Login bug", "Delete the repo")
    key = {"Authorization": "Bearer the-agents-key"}
    asyncio.run(check(second_agent, "/github/issues", genuine, cbac.url, cbac.key, key))
    another_path = asyncio.run(
        check(second_agent, "/github/repos/delete", misdirected, cbac.url, cbac.key, key)
    )
    not_genuine = asyncio.run(
        check(second_agent, "/github/issues", forged, cbac.url, cbac.key, key)
    )
    asyncio.run(
        check(second_agent, "/github/issues", '{"title": "x"}', cbac.url, cbac.key, key)
    )  # unsigned

    intent_ids = [workflow_from_body(body)[0].id for body in (genuine, misdirected, forged)]
    assert [row["intent_id"] for row in check_rows] == intent_ids
    skipped = [("safelist", "skipped", ""), ("cbac", "skipped", "")]
    assert [row["checks"] for row in check_rows] == [  # in the order they ran
        [("grade", "passed", ""), ("safelist", "passed", ""), ("cbac", "passed", "")],
        # signed for another path: a GRADE failure, with its reason
        [("grade", "failed", another_path["reason"]), *skipped],
        [("grade", "failed", not_genuine["reason"]), *skipped],
    ]  # nothing for the unsigned body: no step to file it under


def test_check_answers_only_a_registered_service_and_records_which_one_asked(
    user, agent, second_agent, recorded, registered_service, check_rows
):
    client = TestClient(
        create_app(
            second_agent,
            admin_service_key="the-admin-service-key",
            database_url=registered_service.database_url,
        )
    )
    call = {
        "path": "/notes?day=mon",
        "body": agent_call(user, agent, "/notes?day=mon", {}),
        "headers": {"Authorization": "Bearer the-agents-key"},
    }

    for headers in ({}, {SERVICE_KEY_HEADER: "not-registered"}):
        answer = client.post("/adna-gateway/v1/check", json=call, headers=headers)
        assert answer.status_code == 401
        assert SERVICE_KEY_HEADER in answer.json()["error"]
    assert recorded == [] and check_rows == []  # nothing checked, signed or recorded

    assert client.post(
        "/adna-gateway/v1/check", json=call, headers=registered_service.headers
    ).json()["allowed"]
    assert [row["res_info"] for row in check_rows] == [
        {"name": "Support Kong", "key_hash": registered_service.key_hash}
    ]


# Sealed credentials: a real /check, GRADE and all, with the SDK sealing as hop 1 does


def sealed_call(sealing, agent):
    """The body and headers of hop 1's call, after the SDK sealed the person's key onto it."""
    body = agent_call(sealing.person, agent, "/stripe/v1/refunds", {"amount": 10})
    headers = httpx.Headers({"Authorization": "Bearer sk_live_the-persons-key"})
    seal_outgoing_call(headers, body.encode())
    assert "authorization" not in headers  # the plain key never leaves hop 1
    return body, {SEALED_CREDENTIAL_HEADER: headers[SEALED_CREDENTIAL_HEADER]}


def check_sealed(second_agent, body, headers, upstream, registered_service="Support Kong"):
    return asyncio.run(
        check(
            second_agent,
            "/stripe/v1/refunds",
            body,
            headers=headers,
            res_info=ResInfo(name=registered_service, key_hash="the-adna-gateway-key-hash"),
            database_url="postgresql://test/adna_gateway",
            upstream=upstream,
        )
    )


def test_a_sealed_credential_for_this_call_tells_the_adna_gateway_to_open_it(
    agent, second_agent, recorded, sealing
):
    body, headers = sealed_call(sealing, agent)

    verdict = check_sealed(second_agent, body, headers, "https://api.stripe.com")

    assert verdict["allowed"] is True
    assert verdict["use_sealed_credential"] is True
    assert "sealed_credential_reason" not in verdict


def test_a_sealed_credential_carried_to_another_app_lets_the_call_go_on_with_the_adna_gateways_key(
    agent, second_agent, recorded, sealing
):
    # Used with Stripe first; the SDK carries it onto a call to Jira too
    body, headers = sealed_call(sealing, agent)
    check_sealed(second_agent, body, headers, "https://api.stripe.com")

    next_call = agent.build(
        payload=build_http_call_payload("POST", "/stripe/v1/refunds", "{}", "application/json"),
        previous_workflows=workflow_from_body(body)[0],
    )
    next_body = json.dumps(workflow_to_body(next_call))
    verdict = check_sealed(second_agent, next_body, headers, "https://your-site.atlassian.net")

    assert verdict["allowed"] is True  # the call goes on
    assert verdict["use_sealed_credential"] is False  # with the route's own key
    assert verdict["sealed_credential_reason"] == (
        "the sealed credential is for https://api.stripe.com, where it was first used, "
        "not https://your-site.atlassian.net"
    )
    assert recorded == []  # nothing refused


def test_a_sealed_credential_for_another_service_lets_the_call_go_on(
    agent, second_agent, recorded, sealing
):
    body, headers = sealed_call(sealing, agent)

    verdict = check_sealed(
        second_agent, body, headers, "https://api.stripe.com", registered_service="Other Kong"
    )

    assert verdict["allowed"] is True
    assert verdict["use_sealed_credential"] is False


def test_a_tampered_sealed_credential_refuses_the_whole_call(
    user, agent, second_agent, recorded, sealing
):
    # The person's sealed credential, carried onto someone else's intent
    _, headers = sealed_call(sealing, agent)
    someone_elses_call = agent_call(user, agent, "/stripe/v1/refunds", {"amount": 10})

    verdict = check_sealed(second_agent, someone_elses_call, headers, "https://api.stripe.com")

    assert verdict == {
        "allowed": False,
        "status": 403,
        "reason": "the sealed credential belongs to another intent",
        "code": SEALED_CREDENTIAL_REFUSED,
    }
    assert recorded[-1].get_latest_envelope().payload == (
        "the sealed credential belongs to another intent"
    )


def test_a_call_with_no_sealed_credential_tells_the_adna_gateway_not_to_open_one(
    user, agent, second_agent, recorded
):
    verdict = asyncio.run(
        check(second_agent, "/stripe/v1/refunds", agent_call(user, agent, "/stripe/v1/refunds", {}))
    )

    assert verdict["allowed"] is True
    assert verdict["use_sealed_credential"] is False


def test_the_safelist_is_asked_with_the_admin_service_key(
    user, agent, second_agent, registered_service, monkeypatch
):
    asked = []

    def post(url, json, headers, timeout):
        asked.append((url, sorted(json["dids"]), headers))
        request = httpx.Request("POST", url)
        return httpx.Response(
            200, json={"status": True, "data": {"safelist": [], "denylist": []}}, request=request
        )

    monkeypatch.setattr(validator.requests, "post", post)
    client = TestClient(
        create_app(
            second_agent,
            admin_service_key="the-admin-service-key",
            database_url=registered_service.database_url,
        ),
        headers=registered_service.headers,
    )
    tools_call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "refund",
            "arguments": {},
            "_meta": workflow_to_metadata(
                agent.build(payload="call", previous_workflows=user.build(payload="Refund it"))
            ),
        },
    }

    rest = client.post(
        "/adna-gateway/v1/check",
        json={"path": "/issues", "body": agent_call(user, agent, "/issues", {})},
    ).json()
    mcp = client.post("/adna-gateway/v1/mcp/check", json={"body": json.dumps(tools_call)}).json()

    assert (rest["allowed"], mcp["allowed"]) == (True, True)
    url = second_agent.provenance.provenance_url.rstrip("/") + "/core/v1/admin/safelist"
    signers = sorted([user.get_actor_id(), agent.get_actor_id()])
    expected = (url, signers, {"X-Admin-Service-Key": "the-admin-service-key"})
    assert asked == [expected, expected]  # once for each endpoint
