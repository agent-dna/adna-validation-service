"""
The ADNA Gateway: the AgentDNA checks for a Service that can't run them itself
(Azure APIM, Apigee, AWS API Gateway, Kong, Envoy). The Service keeps routing
and forwarding; it sends each call here first and does what the answer says.

    app = create_app(adna_gateway_identity, admin_service_key=admin_service_key,
                     database_url=database_url, cbac_url=cbac_url, cbac_key=cbac_key)

Run it with any ASGI server, e.g. uvicorn. cbac_url None turns CBAC off.

Every Service is registered (scripts/register_service.py) and sends its key on /check and
/mcp/check, in the X-ADNA-Gateway-Key header. Without a registered key the answer is
401 {"error": "..."}, and nothing is checked, signed or recorded.

1. Before forwarding, the Service sends:

    POST /adna-gateway/v1/check   {"path": "/github/repos/o/r/issues?x=1", "body": "<the raw request body>",
                   "headers": {<what the caller sent>},                    # headers: for the credential row
                   "upstream": "https://api.github.com"}                   # the app the call goes to

A call that carries a sealed credential (x-agentdna-sealed in headers) has it
checked right after GRADE (sealed_credentials.py). Tampered with: the call is
refused, code 2201. Genuine but not for this call (another app, another Service,
expired): the call goes on, with "use_sealed_credential": false. Every yes says
which, so the Service follows one flag:

    "use_sealed_credential": true    open the sealed credential, put it on Authorization
    "use_sealed_credential": false   use the route's own key (IBS, a vault, ...), as
                                     without AgentDNA; "sealed_credential_reason" says why

Either way, never forward x-agentdna-sealed to the app.

and gets back a yes:

    {"allowed": true, "method": "POST", "path": "...", "content_type": "...", "body": "...", "encoding": "",
     "workflow": "...", "run_id": "...", "signer_did": "...", "use_sealed_credential": false}

Forward method, path, content_type and body to the app, never the request's
own, and keep workflow (it ends in the ADNA Gateway's signed "allowed"). If encoding is
"base64", the body is binary: decode it before forwarding. Or a no:

    {"allowed": false, "status": 403, "reason": "...", "code": 1001}

Answer the caller with that status. The refusal is already signed and recorded.

2. When the app answers, whatever the answer, the Service sends:

    POST /adna-gateway/v1/answered   {"workflow": "<the workflow from /check>", "status": 201, "content_type": "...", "body": "...",
                      "encoding": "base64", "headers": {<what the Service sent the app>},
                      "destination": "<the app's URL>"}

encoding: send "base64" with the body base64-encoded, so binary answers (a PDF)
arrive intact, or leave it out for a text body.

On success the ADNA Gateway signs the app's answer onto its "allowed" and returns
{"body": {...}}: send exactly that to the caller. On an error the ADNA Gateway
signs and records it, and returns {"recorded": true}: pass the app's answer through.
If the Service itself stops the call after the ADNA Gateway's yes (no key, say), it
sends {"workflow", "status": 403, "reason": "..."} and the reason is recorded.

MCP: for a Service in front of MCP servers, the same two calls, for a JSON-RPC
tools/call whose params._meta.agentdna holds a signed workflow. Other MCP
messages (initialize, tools/list, ...) and calls without a workflow aren't
AgentDNA's: the Service handles them as it would without AgentDNA.

1. Before forwarding, the Service sends:

    POST /adna-gateway/v1/mcp/check   {"body": "<the raw JSON-RPC request>", "headers": {<what the caller sent>},
                                     "upstream": "<the MCP server's URL>",
                                     "description": "<the tool's description>"}

and gets back a yes:

    {"allowed": true, "body": "<the tools/call to forward>", "workflow": "...", "run_id": "...",
     "use_sealed_credential": false}

Forward body to the MCP server (the agent's tools/call without its signed
workflow), and keep workflow. Or a no, as on /check: answer the caller with that status.

    {"allowed": false, "status": 403, "reason": "...", "code": 1001}

description is optional, and unused: CBAC takes tool descriptions from its own
policies. It is still accepted, so Services that send it keep working.

2. When the MCP server answers, whatever the answer, the Service sends:

    POST /adna-gateway/v1/mcp/answered   {"workflow": "<the workflow from /mcp/check>", "status": 200,
                          "body": "<the raw JSON-RPC answer>", "headers": {...}, "destination": "..."}

The MCP server may answer with JSON or as an event stream (text/event-stream):
send its body as it came. On a result, the ADNA Gateway signs it, with the tool's
output, onto the agent's call and returns {"body": "<the JSON-RPC answer>"},
always JSON: send exactly that to the caller, as application/json. On an HTTP
or JSON-RPC error it records the error and returns {"recorded": true}: pass the
answer through. A Service stopping the call itself sends "reason", as on /answered.

An MCP server running the AgentDNA SDK asks for itself, with no Service in front.
It also sends "backend_calls": the calls its tool made to its own backends, each as
{"headers", "destination", "status"}. They are recorded as server_out, under the
agent's call, as a Service's own call is.

GET /health answers {"status": "ok"} while the ADNA Gateway is up.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from urllib.parse import urljoin

import requests
from agentdna.auth.evidence import (
    CHECK_CBAC,
    CHECK_DISABLED,
    CHECK_FAILED,
    CHECK_GRADE,
    CHECK_PASSED,
    CHECK_SAFELIST,
    CHECK_SEALED_CREDENTIAL,
    CHECK_SKIPPED,
    Check,
    ResInfo,
)
from agentdna.auth.httpobserver import SOURCE_SERVER_OUT, record_call
from agentdna.core import AgentDNA
from agentdna.error import (
    ADMIN_SAFELIST_CHECK_FAILED,
    ADMIN_SAFELIST_CHECK_SERVER_ERROR,
    MIDDLEWARE_EXECUTION_FAILED,
    RESULT_OK,
    SEALED_CREDENTIAL_REFUSED,
    TOOL_EXECUTION_FAILED,
)
from agentdna.http import (
    RequestRefused,
    SignedRequest,
    body_from_text,
    body_to_text,
    build_http_answer_payload,
    record_failure,
    workflow_from_body,
    workflow_to_body,
)
from agentdna.mcp.metadata import AGENTDNA_META_KEY, workflow_from_metadata, workflow_to_metadata
from agentdna.mcp.server.observer import SOURCE_SERVER_IN
from agentdna.types import VERIFY_HEAVY, IntentWorkflow, load_workflow
from agentdna.verifier import verify_light
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from adna_gateway import cbac
from adna_gateway.sealed_credentials import (
    SealedCredentialVerdict,
    check_sealed_credential,
    find_sealed_credential,
)
from adna_gateway.services import SERVICE_KEY_HEADER, find_service

API_PREFIX = "/adna-gateway/v1"

# The safelist check, on the provenance layer
SAFELIST_PATH = "/core/v1/admin/safelist"
ADMIN_SERVICE_KEY_HEADER = "X-Admin-Service-Key"


def _skipped_checks(has_sealed_credential: bool = False) -> dict[str, Check]:
    """
    Every check, in the order they run, each skipped until it runs. When one fails,
    the rest stay skipped. Recorded on the credential row once the checks are done.
    The sealed credential check is only on a call that carries one: on any other
    call there is nothing to check, so it isn't on the row at all.
    """
    checks = {CHECK_GRADE: Check(CHECK_GRADE, CHECK_SKIPPED)}
    if has_sealed_credential:
        checks[CHECK_SEALED_CREDENTIAL] = Check(CHECK_SEALED_CREDENTIAL, CHECK_SKIPPED)
    checks[CHECK_SAFELIST] = Check(CHECK_SAFELIST, CHECK_SKIPPED)
    checks[CHECK_CBAC] = Check(CHECK_CBAC, CHECK_SKIPPED)
    return checks


def create_app(
    adna_gateway_identity,
    *,
    admin_service_key: str,
    database_url: str,
    cbac_url: str | None = None,
    cbac_key: str = "",
) -> Starlette:
    """
    The ADNA Gateway. adna_gateway_identity is the ADNA Gateway's own AgentDNA
    identity. admin_service_key: ADMIN_SERVICE_KEY, sent with every safelist check.
    database_url: Postgres, with the registered Services. cbac_url and cbac_key:
    the CBAC service (cbac.py), or cbac_url None for CBAC off.
    """

    async def check_endpoint(request: Request) -> JSONResponse:
        res_info = await find_service(database_url, request.headers.get(SERVICE_KEY_HEADER))
        if res_info is None:
            return _unauthorized_response()
        data = await request.json()
        return JSONResponse(
            await check(
                adna_gateway_identity,
                data["path"],
                data["body"],
                cbac_url,
                cbac_key,
                data.get("headers"),
                res_info,
                admin_service_key=admin_service_key,
                database_url=database_url,
                upstream=data.get("upstream"),
            )
        )

    async def answered_endpoint(request: Request) -> JSONResponse:
        data = await request.json()
        return JSONResponse(
            await answered(
                adna_gateway_identity,
                data["workflow"],
                data["status"],
                data.get("content_type", ""),
                data.get("body", ""),
                data.get("headers"),
                data.get("destination", ""),
                data.get("reason", ""),
                data.get("encoding", ""),
            )
        )

    async def mcp_check_endpoint(request: Request) -> JSONResponse:
        res_info = await find_service(database_url, request.headers.get(SERVICE_KEY_HEADER))
        if res_info is None:
            return _unauthorized_response()
        data = await request.json()
        return JSONResponse(
            await mcp_check(
                adna_gateway_identity,
                data["body"],
                cbac_url,
                cbac_key,
                data.get("headers"),
                res_info,
                admin_service_key=admin_service_key,
                database_url=database_url,
                upstream=data.get("upstream"),
            )
        )

    async def mcp_answered_endpoint(request: Request) -> JSONResponse:
        data = await request.json()
        return JSONResponse(
            await mcp_answered(
                adna_gateway_identity,
                data["workflow"],
                data["status"],
                data.get("body", ""),
                data.get("headers"),
                data.get("destination", ""),
                data.get("reason", ""),
                data.get("backend_calls"),
            )
        )

    async def health(request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    return Starlette(
        routes=[
            Route(f"{API_PREFIX}/check", check_endpoint, methods=["POST"]),
            Route(f"{API_PREFIX}/answered", answered_endpoint, methods=["POST"]),
            Route(f"{API_PREFIX}/mcp/check", mcp_check_endpoint, methods=["POST"]),
            Route(f"{API_PREFIX}/mcp/answered", mcp_answered_endpoint, methods=["POST"]),
            Route("/health", health, methods=["GET"]),
        ]
    )


async def check(
    adna_gateway_identity: AgentDNA,
    path: str,
    body: str,
    cbac_url: str | None = None,
    cbac_key: str = "",
    headers: dict | None = None,
    res_info: ResInfo | None = None,
    *,
    admin_service_key: str = "",
    database_url: str | None = None,
    upstream: str | None = None,
) -> dict:
    """
    Run every check on one call. The first no stops it. cbac_url None: CBAC is off.
    headers: what the caller sent the Service, for the credential row (server_in),
    recorded once the checks are done, with what each one found.
    res_info: the registered Service that asked, for the same row.
    admin_service_key: for the safelist check.
    database_url and upstream: for a sealed credential in headers, the registered
    keys and first uses to check it against, and the app the call goes to.
    """
    opened = workflow_from_body(body)  # to file the credential row under the agent's step
    sealed_credential = find_sealed_credential(headers)
    checks = _skipped_checks(has_sealed_credential=sealed_credential is not None)
    try:
        # Open, GRADE (every signature, back to the person), match (signed for this path?).
        # SignedRequest signs and records its own refusals (a forged workflow only logged).
        try:
            signed_request = await asyncio.to_thread(
                SignedRequest, adna_gateway_identity, body, path, VERIFY_HEAVY
            )
        except RequestRefused as refused:
            if refused.code:  # 0: no signed call at all, so no check ran
                # forged, or signed for another path
                checks[CHECK_GRADE] = Check(CHECK_GRADE, CHECK_FAILED, refused.reason)
            status = 400 if refused.code == 0 else 403
            return {
                "allowed": False,
                "status": status,
                "reason": refused.reason,
                "code": refused.code,
            }
        checks[CHECK_GRADE] = Check(CHECK_GRADE, CHECK_PASSED)

        workflow = signed_request.workflow

        # Sealed credential: right after GRADE, when the call carries one
        sealed_credential_verdict = None
        if sealed_credential is not None:
            sealed_credential_verdict = await _run_sealed_credential_check(
                adna_gateway_identity,
                sealed_credential,
                workflow,
                res_info,
                upstream,
                database_url,
                checks,
            )
            if sealed_credential_verdict.refuse_call:
                return await _record_refusal(
                    adna_gateway_identity,
                    workflow,
                    sealed_credential_verdict.reason,
                    SEALED_CREDENTIAL_REFUSED,
                )

        # Safelist and CBAC
        refused = await _run_safelist_and_cbac(
            adna_gateway_identity,
            workflow,
            f"{signed_request.method} {signed_request.path}",
            _get_cbac_arguments(signed_request.body),
            cbac_url,
            cbac_key,
            checks,
            admin_service_key,
        )
        if refused:
            return refused

        # Yes: sign it, and say exactly what to forward
        allowed = await asyncio.to_thread(
            adna_gateway_identity.build,
            payload=json.dumps({"allowed": f"{signed_request.method} {signed_request.path}"}),
            previous_workflows=workflow,
        )
        body, encoding = body_to_text(signed_request.body)
        return {
            "allowed": True,
            "method": signed_request.method,
            "path": signed_request.path,
            "content_type": signed_request.content_type,
            "body": body,
            "encoding": encoding,
            "workflow": allowed.serialize(),
            # The person's run, and who signed its first step: a Service sends both to IBS
            # (/user-auth/v1/token or /check), which checks the signer is that run's person
            "run_id": workflow.get_root_envelope().run_id,
            "signer_did": workflow.get_root_envelope().from_,
            **_sealed_credential_answer(sealed_credential_verdict),
        }
    finally:
        if opened and headers is not None:
            await _record_auth_evidence(adna_gateway_identity, opened[0], headers, checks, res_info)


async def answered(
    adna_gateway_identity: AgentDNA,
    workflow: str,
    status: int,
    content_type: str = "",
    body: str = "",
    headers: dict | None = None,
    destination: str = "",
    reason: str = "",
    encoding: str = "",
) -> dict:
    """
    The app answered. On success the app's answer is signed onto the ADNA Gateway's
    "allowed", and the body to send back is returned. On an error, the error is
    signed and recorded. Only the ADNA Gateway's own, genuine "allowed" is accepted, so
    nobody else can get an answer signed.

    headers and destination: what the Service sent the app, and where, for the
    credential row (server_out). reason: why the call failed, when the Service
    itself stopped it after the ADNA Gateway's yes (no key for the app, say).
    encoding: "base64" if the Service sent the body base64-encoded.
    """
    allowed = await _verify_allowed(adna_gateway_identity, workflow)
    if allowed is None:
        return {"error": 'not an "allowed" the ADNA Gateway signed'}

    # Credential row: which key went to the app, and what the app said about it.
    # Filed under the agent's call, like the rows before it.
    if headers is not None:
        agent_call = (allowed.get_latest_envelope().parent_envelope or [])[0]
        await asyncio.to_thread(
            record_call,
            adna_gateway_identity,
            agent_call,
            SOURCE_SERVER_OUT,
            headers,
            destination,
            status,
            intent_id=allowed.id,
        )

    if status >= 400:
        await asyncio.to_thread(
            record_failure,
            adna_gateway_identity,
            allowed,
            reason or f"the app answered {status}",
            TOOL_EXECUTION_FAILED,
        )
        return {"recorded": True}

    # Text is signed as text, a binary answer (a PDF) as base64
    body, encoding = body_to_text(body_from_text(body, encoding))
    answer = await asyncio.to_thread(
        adna_gateway_identity.build,
        payload=build_http_answer_payload(body, content_type, status, encoding),
        previous_workflows=allowed,
    )
    return {"body": workflow_to_body(answer)}


async def mcp_check(
    adna_gateway_identity: AgentDNA,
    body: str,
    cbac_url: str | None = None,
    cbac_key: str = "",
    headers: dict | None = None,
    res_info: ResInfo | None = None,
    *,
    admin_service_key: str = "",
    database_url: str | None = None,
    upstream: str | None = None,
) -> dict:
    """
    Run every check on one MCP tools/call, as check does on a REST call. The first no stops it.
    body: the JSON-RPC request the agent sent. headers: what it sent the Service, for the
    credential row (server_in), recorded once the checks are done, with what each one found.
    res_info: the registered Service that asked, for the credential row.
    admin_service_key: for the safelist check.
    database_url and upstream: as on check, for a sealed credential in headers.
    """
    opened = _parse_tools_call(body)
    if opened is None:  # nothing signed: no credential row, as nothing to file it under
        return {
            "allowed": False,
            "status": 400,
            "reason": "no signed tools/call in the body",
            "code": 0,
        }
    request, workflow, name, arguments = opened

    sealed_credential = find_sealed_credential(headers)
    checks = _skipped_checks(has_sealed_credential=sealed_credential is not None)
    try:
        # GRADE: every signature, back to the person. A forged workflow is only logged (verify logs it).
        code = await asyncio.to_thread(adna_gateway_identity.verify, workflow, VERIFY_HEAVY)
        if code != RESULT_OK:
            reason = "the signed workflow does not check out"
            checks[CHECK_GRADE] = Check(CHECK_GRADE, CHECK_FAILED, reason)
            return {"allowed": False, "status": 403, "reason": reason, "code": code}
        checks[CHECK_GRADE] = Check(CHECK_GRADE, CHECK_PASSED)

        # Sealed credential: right after GRADE, when the call carries one
        sealed_credential_verdict = None
        if sealed_credential is not None:
            sealed_credential_verdict = await _run_sealed_credential_check(
                adna_gateway_identity,
                sealed_credential,
                workflow,
                res_info,
                upstream,
                database_url,
                checks,
            )
            if sealed_credential_verdict.refuse_call:
                return await _record_refusal(
                    adna_gateway_identity,
                    workflow,
                    sealed_credential_verdict.reason,
                    SEALED_CREDENTIAL_REFUSED,
                )

        # Safelist and CBAC
        refused = await _run_safelist_and_cbac(
            adna_gateway_identity,
            workflow,
            name,
            arguments or {},
            cbac_url,
            cbac_key,
            checks,
            admin_service_key,
        )
        if refused:
            return refused

        # Yes: sign it, and say exactly what to forward
        allowed = await asyncio.to_thread(
            adna_gateway_identity.build,
            payload=json.dumps({"allowed": f"tools/call {name}"}),
            previous_workflows=workflow,
        )
        return {
            "allowed": True,
            "body": json.dumps(_strip_workflow(request)),
            "workflow": allowed.serialize(),
            "run_id": workflow.get_root_envelope().run_id,  # the person's run: a Service can fetch keys for it
            **_sealed_credential_answer(sealed_credential_verdict),
        }
    finally:
        if headers is not None:
            await _record_auth_evidence(adna_gateway_identity, workflow, headers, checks, res_info)


async def mcp_answered(
    adna_gateway_identity: AgentDNA,
    workflow: str,
    status: int,
    body: str = "",
    headers: dict | None = None,
    destination: str = "",
    reason: str = "",
    backend_calls: list[dict] | None = None,
) -> dict:
    """
    The MCP server answered a tools/call. The answer, with the tool's output, is
    signed onto the agent's call: the agent's relay accepts nothing else. Only the
    ADNA Gateway's own, genuine "allowed" for a tools/call is accepted, as on /answered.

    body: the JSON-RPC answer, as JSON or as an event stream; the signed answer is
    JSON either way. headers and destination: what the Service sent the
    MCP server, and where (server_out). reason: why the call failed, when the
    Service itself stopped it after the ADNA Gateway's yes. backend_calls: the
    calls the tool made to its own backends, from a server running the SDK.
    """
    allowed = await _verify_allowed(adna_gateway_identity, workflow)
    call = _get_agent_tool_call(allowed) if allowed else None
    if call is None:
        return {"error": 'not an "allowed" the ADNA Gateway signed for a tools/call'}

    # Credential row: which key went to the MCP server, filed under the agent's call
    if headers is not None:
        await asyncio.to_thread(
            record_call,
            adna_gateway_identity,
            call.get_latest_envelope(),
            SOURCE_SERVER_OUT,
            headers,
            destination,
            status,
            intent_id=call.id,
        )

    # Credential rows: which keys the tool used on its own backends, under the same call
    for backend_call in backend_calls or []:
        await asyncio.to_thread(
            record_call,
            adna_gateway_identity,
            call.get_latest_envelope(),
            SOURCE_SERVER_OUT,
            backend_call["headers"],
            backend_call["destination"],
            backend_call["status"],
            intent_id=call.id,
        )

    # No answer to sign: an HTTP error, a JSON-RPC error, or no JSON-RPC answer at all
    answer = _parse_jsonrpc_answer(body)
    result = answer.get("result")
    if status >= 400 or not isinstance(result, dict):
        error = answer.get("error")
        if not reason and isinstance(error, dict) and error.get("message"):
            reason = str(error["message"])
        await asyncio.to_thread(
            record_failure,
            adna_gateway_identity,
            call,
            reason or f"the MCP server answered {status}",
            TOOL_EXECUTION_FAILED,
        )
        return {"recorded": True}

    # The tool's result, signed. A tool error (isError) is signed and recorded as a
    # failure, as an AgentDNA MCP server does: the relay accepts it as the tool's answer.
    is_error = bool(result.get("isError", False))
    payload = json.dumps(
        {
            "type": "mcp_result",
            "version": "1.0",
            "method": "tools/call",
            "status": "error" if is_error else "success",
            "result": {key: value for key, value in result.items() if key != "_meta"},
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    if is_error:
        signed = await asyncio.to_thread(
            record_failure, adna_gateway_identity, call, payload, TOOL_EXECUTION_FAILED
        )
    else:
        signed = await asyncio.to_thread(
            adna_gateway_identity.build, payload=payload, previous_workflows=call
        )

    meta = result.get("_meta")
    meta = dict(meta) if isinstance(meta, dict) else {}
    agentdna_meta = meta.get(AGENTDNA_META_KEY)
    agentdna_meta = dict(agentdna_meta) if isinstance(agentdna_meta, dict) else {}
    agentdna_meta.update(workflow_to_metadata(signed)[AGENTDNA_META_KEY])
    meta[AGENTDNA_META_KEY] = agentdna_meta
    return {"body": json.dumps({**answer, "result": {**result, "_meta": meta}})}


async def _run_sealed_credential_check(
    adna_gateway_identity: AgentDNA,
    sealed_credential: str,
    workflow: IntentWorkflow,
    res_info: ResInfo | None,
    upstream: str | None,
    database_url: str | None,
    checks: dict[str, Check],
) -> SealedCredentialVerdict:
    """
    The sealed credential check, the same for a REST call and a tools/call
    (sealed_credentials.py). checks: where its result goes, for the credential row.
    """
    # 1. The check itself. It can't run (the database is down, say): not used, never a yes.
    try:
        verdict = await check_sealed_credential(
            adna_gateway_identity,
            sealed_credential,
            workflow,
            res_info,
            upstream,
            database_url,
        )
    except Exception as error:
        verdict = SealedCredentialVerdict.not_usable(
            f"could not check the sealed credential: {error}"
        )

    # 2. On the credential row: passed, or failed with why (tampered, or not for this call)
    if verdict.use:
        checks[CHECK_SEALED_CREDENTIAL] = Check(CHECK_SEALED_CREDENTIAL, CHECK_PASSED)
    else:
        checks[CHECK_SEALED_CREDENTIAL] = Check(
            CHECK_SEALED_CREDENTIAL, CHECK_FAILED, verdict.reason
        )
    return verdict


def _sealed_credential_answer(verdict: SealedCredentialVerdict | None) -> dict:
    """
    What a yes tells the Service about the sealed credential. Always the flag,
    so the Service follows it without looking for the header itself.
    """
    # 1. No sealed credential on the call: nothing to open
    if verdict is None:
        return {"use_sealed_credential": False}

    # 2. Not for this call: the Service uses the route's own key
    if not verdict.use:
        return {"use_sealed_credential": False, "sealed_credential_reason": verdict.reason}

    # 3. For this call: the Service opens it
    return {"use_sealed_credential": True}


async def _run_safelist_and_cbac(
    adna_gateway_identity: AgentDNA,
    workflow: IntentWorkflow,
    call: str,
    arguments: dict,
    cbac_url: str | None,
    cbac_key: str,
    checks: dict[str, Check],
    admin_service_key: str,
) -> dict | None:
    """
    The safelist and CBAC checks, the same for a REST call and a tools/call. A refusal, or None.
    checks: where each one's result goes, for the credential row.
    """
    agent_call = workflow.get_latest_envelope()

    # Safelist: an admin approved everyone who signed the workflow (as the MCP server checks)
    try:
        refused = await asyncio.to_thread(
            _fetch_denylist,
            adna_gateway_identity.provenance.provenance_url,
            workflow.list_actors(),
            admin_service_key,
        )
    except Exception as error:
        reason = f"could not check the safelist: {error}"
        checks[CHECK_SAFELIST] = Check(CHECK_SAFELIST, CHECK_FAILED, reason)
        return await _record_refusal(
            adna_gateway_identity, workflow, reason, ADMIN_SAFELIST_CHECK_SERVER_ERROR
        )
    if refused:
        reason = f"not safelisted: {', '.join(refused)}"
        checks[CHECK_SAFELIST] = Check(CHECK_SAFELIST, CHECK_FAILED, reason)
        return await _record_refusal(
            adna_gateway_identity, workflow, reason, ADMIN_SAFELIST_CHECK_FAILED
        )
    checks[CHECK_SAFELIST] = Check(CHECK_SAFELIST, CHECK_PASSED)

    # CBAC: the call fits what the person asked
    if not cbac_url:
        checks[CHECK_CBAC] = Check(CHECK_CBAC, CHECK_DISABLED)
        return None
    try:
        decision, status = await asyncio.to_thread(
            cbac.authorize,
            cbac_url,
            cbac_key,
            agent_id=agent_call.from_,
            tool_name=call,
            intent_id=workflow.id,
            interaction_id=agent_call.interaction_id,
            user_query=_get_intent(workflow),
            arguments=arguments,
            mcp_did=adna_gateway_identity.get_actor_id(),
        )
    except Exception as error:
        reason = f"could not run CBAC: {error}"
        checks[CHECK_CBAC] = Check(CHECK_CBAC, CHECK_FAILED, reason)
        return await _record_refusal(
            adna_gateway_identity, workflow, reason, MIDDLEWARE_EXECUTION_FAILED
        )
    if decision.lower() != "allow":
        # Only the decision and its code: CBAC's message may hold the call's arguments
        reason = f"CBAC said {decision} ({status})"
        checks[CHECK_CBAC] = Check(CHECK_CBAC, CHECK_FAILED, reason)
        return await _record_refusal(adna_gateway_identity, workflow, reason, status)
    checks[CHECK_CBAC] = Check(CHECK_CBAC, CHECK_PASSED)
    return None


async def _record_auth_evidence(
    adna_gateway_identity: AgentDNA,
    workflow: IntentWorkflow,
    headers: dict,
    checks: dict[str, Check],
    res_info: ResInfo | None,
) -> None:
    """
    Credential row: which key arrived with this call, and what each check found
    (checks, in the order they ran). Filed under the agent's signed step, the workflow's newest.
    The ADNA Gateway doesn't judge the key, so its status is unknown, as at an MCP server.
    """
    await asyncio.to_thread(
        record_call,
        adna_gateway_identity,
        workflow.get_latest_envelope(),
        SOURCE_SERVER_IN,
        headers,
        adna_gateway_identity.get_actor_id(),
        intent_id=workflow.id,
        checks=list(checks.values()),
        res_info=res_info,
    )


def _unauthorized_response() -> JSONResponse:
    return JSONResponse({"error": f"missing or unregistered {SERVICE_KEY_HEADER}"}, status_code=401)


async def _verify_allowed(adna_gateway_identity: AgentDNA, workflow: str) -> IntentWorkflow | None:
    """
    The workflow, if it ends in an "allowed" the ADNA Gateway signed, and checks out. Else None.
    Only the signature is checked, not the age: a slow tool may answer long after its "allowed".
    """
    try:
        allowed = load_workflow(json.loads(workflow))
        tip = allowed.get_latest_envelope()
        genuine = tip.from_ == adna_gateway_identity.get_actor_id() and "allowed" in json.loads(
            tip.payload
        )
    except Exception:
        return None
    if not genuine:
        return None
    if not await asyncio.to_thread(verify_light, adna_gateway_identity.provenance, allowed):
        return None
    return allowed


def _parse_tools_call(body: str) -> tuple[dict, IntentWorkflow, str, dict | None] | None:
    """The JSON-RPC tools/call, its signed workflow, the tool and its arguments. None if any is missing."""
    try:
        request = json.loads(body)
        params = request["params"]
        name = params["name"]
        arguments = params.get("arguments")
        if request.get("method") != "tools/call" or not isinstance(name, str):
            return None
        if arguments is not None and not isinstance(arguments, dict):
            return None
        workflow = workflow_from_metadata(params.get("_meta"))
    except Exception:
        return None
    if workflow is None or workflow.envelope is None:
        return None
    return request, workflow, name, arguments


def _strip_workflow(request: dict) -> dict:
    """The tools/call to forward: the agent's own, without the signed workflow."""
    params = dict(request["params"])
    meta = {key: value for key, value in params["_meta"].items() if key != AGENTDNA_META_KEY}
    if meta:
        params["_meta"] = meta
    else:
        del params["_meta"]
    return {**request, "params": params}


def _get_agent_tool_call(allowed: IntentWorkflow) -> IntentWorkflow | None:
    """The agent's tools/call under the ADNA Gateway's "allowed", as a workflow of its own. None if
    the step under it is not a tools/call."""
    parents = allowed.get_latest_envelope().parent_envelope or []
    if not parents:
        return None
    call = replace(allowed, envelope=parents[0])
    signed = _parse_latest_payload(call)
    if not isinstance(signed, dict) or signed.get("method") != "tools/call":
        return None
    return call


def _parse_latest_payload(workflow: IntentWorkflow) -> object:
    """What the newest step signed, read as JSON. None if it isn't JSON."""
    return _parse_json(workflow.get_latest_envelope().payload)


def _parse_json(text: str) -> object:
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def _parse_jsonrpc_answer(body: str) -> dict:
    """
    The JSON-RPC answer in an MCP server's reply: the body itself when it's JSON,
    or, in an event stream, the last message that answers (has a result or an
    error); notifications sent before it are skipped. {} if there's none.
    """
    answer = _parse_json(body)
    if isinstance(answer, dict):
        return answer
    for message in reversed(_parse_event_stream(body)):
        if isinstance(message, dict) and ("result" in message or "error" in message):
            return message
    return {}


def _parse_event_stream(body: str) -> list:
    """The data of each event in an event stream, read as JSON (None if it isn't)."""
    messages, data = [], []
    for line in [*(body or "").splitlines(), ""]:  # a blank line ends an event
        if not line:
            if data:
                messages.append(_parse_json("\n".join(data)))
                data = []
        elif line.startswith("data:"):
            data.append(line[5:].removeprefix(" "))
    return messages


async def _record_refusal(
    adna_gateway_identity: AgentDNA,
    workflow,
    reason: str,
    code: int,
) -> dict:
    """Sign the refusal onto the workflow and record it."""
    await asyncio.to_thread(record_failure, adna_gateway_identity, workflow, reason, code)
    return {"allowed": False, "status": 403, "reason": reason, "code": code}


def _fetch_denylist(provenance_url: str, actor_ids: list[str], admin_service_key: str) -> list[str]:
    """The actors the provenance layer has not safelisted. Without the key it answers 401."""
    response = requests.post(
        urljoin(provenance_url, SAFELIST_PATH),
        json={"dids": actor_ids},
        headers={ADMIN_SERVICE_KEY_HEADER: admin_service_key},
        timeout=60,
    )
    response.raise_for_status()
    answer = response.json()
    if not answer["status"]:
        raise RuntimeError("the provenance layer could not check the safelist")
    return answer["data"]["denylist"]


def _get_intent(workflow) -> str:
    """What the person asked: the body of their signed call, or their plain text."""
    payload = workflow.get_root_envelope().payload
    try:
        return json.loads(payload)["body"]
    except Exception:
        return payload


def _get_cbac_arguments(body: str | bytes) -> dict:
    """The signed body as CBAC's tool arguments: the JSON object, the text as is, or a binary body's size."""
    if isinstance(body, bytes):
        return {"body": f"<binary, {len(body)} bytes>"}
    try:
        value = json.loads(body)
    except ValueError:
        value = None
    return value if isinstance(value, dict) else {"body": body}
