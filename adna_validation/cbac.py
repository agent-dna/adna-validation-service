"""
CBAC: does the call fit what the person asked? One POST to the CBAC service:

    POST {cbac_url}/cbac/v2/authorize    X-CBAC-Key: <cbac_key>
    {"agent_id", "tool_name", "intent_id", "interaction_id", "user_query",
     "arguments", "callee_type", "mcp_did"}

answered by {"success", "message", "data": {"decision", "status_code"}}.
"""

from __future__ import annotations

from urllib.parse import urljoin

import requests

AUTHORIZE_PATH = "/cbac/v2/authorize"
CBAC_KEY_HEADER = "X-CBAC-Key"

# A cold CBAC service loads its models first: give it time rather than fail the call.
TIMEOUT_SECONDS = 300


def authorize(
    cbac_url: str,
    cbac_key: str,
    *,
    agent_id: str,
    tool_name: str,
    intent_id: str,
    interaction_id: str,
    user_query: str,
    arguments: dict,
    mcp_did: str,
) -> tuple[str, int]:
    """
    CBAC's decision on one call, "allow" or "deny", and its status code.
    Raises if CBAC couldn't be asked or reached no decision ("error").
    """
    response = requests.post(
        urljoin(cbac_url, AUTHORIZE_PATH),
        json={
            "agent_id": agent_id,
            "tool_name": tool_name,
            "intent_id": intent_id,
            "interaction_id": interaction_id,
            "user_query": user_query,
            "arguments": arguments,
            "callee_type": "tool",
            "mcp_did": mcp_did,
        },
        headers={CBAC_KEY_HEADER: cbac_key},
        timeout=TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    answer = response.json()
    if not answer["success"]:
        raise RuntimeError(f"CBAC reached no decision: {answer.get('message', '')}")
    return answer["data"]["decision"], answer["data"]["status_code"]
