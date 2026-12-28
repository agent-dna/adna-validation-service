import json
import secrets
from dataclasses import asdict, astuple
from pathlib import Path
from types import SimpleNamespace

import agentdna
import httpx
import pytest
from agentdna import configuration
from agentdna.auth import httpobserver
from agentdna.auth.key import ENV_KEY
from agentdna.auth.sink import ENV_FILE
from agentdna.core import AgentDNA
from agentdna.types import (
    ACTOR_TYPE_AGENT,
    ACTOR_TYPE_USER,
)
from joserfc.jwk import ECKey

from adna_gateway import cbac as cbac_client
from adna_gateway import validator
from adna_gateway.db import sealed_credentials as sealed_credential_upstreams
from adna_gateway.db import services
from adna_gateway.services import SERVICE_KEY_HEADER, hash_service_key

ONLINE_PROVENANCE_NODE = "https://chain-connector-2-dev.rubix.net"
DUMMY_API_KEY = "31c1fd3f-5f2e-4dd1-9693-529de70c8347"
TEST_POLICY_FILE = Path(__file__).parent / "data" / "dummy_skills.md"
CONFIG_DIR = str(Path(__file__).parent / "temp")


@pytest.fixture
def user():
    return AgentDNA(
        name=f"user-test-{secrets.token_hex(8)}",
        type=ACTOR_TYPE_USER,
        api_key=DUMMY_API_KEY,
        provenance_layer_url=ONLINE_PROVENANCE_NODE,
        skip_actor_id_registration=True,
        config_dir=CONFIG_DIR,
    )


@pytest.fixture
def agent():
    return AgentDNA(
        name=f"agent-test-{secrets.token_hex(8)}",
        type=ACTOR_TYPE_AGENT,
        api_key=DUMMY_API_KEY,
        provenance_layer_url=ONLINE_PROVENANCE_NODE,
        skip_actor_id_registration=True,
        agent_policy_file=TEST_POLICY_FILE,
        config_dir=CONFIG_DIR,
    )


@pytest.fixture
def second_agent():
    return AgentDNA(
        name=f"agent-test-{secrets.token_hex(8)}",
        type=ACTOR_TYPE_AGENT,
        api_key=DUMMY_API_KEY,
        provenance_layer_url=ONLINE_PROVENANCE_NODE,
        skip_actor_id_registration=True,
        agent_policy_file=TEST_POLICY_FILE,
        config_dir=CONFIG_DIR,
    )


@pytest.fixture
def recorded(second_agent, monkeypatch):
    """Safelist says yes; recorded steps are kept here instead of sent to the provenance layer."""
    steps = []
    monkeypatch.setattr(validator, "_fetch_denylist", lambda url, actor_ids: [])
    monkeypatch.setattr(second_agent, "record", steps.append)
    return steps


@pytest.fixture
def evidence_rows(monkeypatch, tmp_path):
    """Credential rows go to a local file. Whatever recording patches is put back afterwards."""
    from requests.adapters import HTTPAdapter

    rows = tmp_path / "evidence.jsonl"
    monkeypatch.setenv(ENV_KEY, "one-shared-value")
    monkeypatch.setenv(ENV_FILE, str(rows))
    monkeypatch.setattr(httpobserver, "_installed", False)
    saved = (httpx.Client.__init__, httpx.AsyncClient.__init__, HTTPAdapter.send)
    yield (
        lambda: (
            [json.loads(line) for line in rows.read_text().splitlines()] if rows.exists() else []
        )
    )
    httpx.Client.__init__, httpx.AsyncClient.__init__, HTTPAdapter.send = saved


@pytest.fixture
def check_rows(monkeypatch):
    """
    What each check endpoint's credential row is given: its intent_id, its checks in order, each
    as (check_type, status, message), and res_info as a dict. record_call is replaced by one
    with the SDK's signature, so nothing is observed or sent.
    """
    rows = []

    def record_call(
        dna, step, source, headers, host, status=None, *, intent_id, checks=None, res_info=None
    ):
        rows.append(
            {
                "intent_id": intent_id,
                "checks": [astuple(check) for check in checks] if checks is not None else None,
                "res_info": asdict(res_info) if res_info is not None else None,
            }
        )

    monkeypatch.setattr(validator, "record_call", record_call)
    return rows


@pytest.fixture
def resource_gateway(monkeypatch):
    """
    One registered resource_gateway, "Support Kong", in place of Postgres: the database_url for
    create_app, its key's hash, and the headers it sends (X-ADNA-Gateway-Key) on /check
    and /mcp/check.
    """
    key = "the-adna-gateway-key"

    async def get_service_name(database_url, hashed):
        return "Support Kong" if hashed == hash_service_key(key) else None

    monkeypatch.setattr(services, "get_service_name", get_service_name)
    return SimpleNamespace(
        database_url="postgresql://test/adna_gateway",
        key_hash=hash_service_key(key),
        headers={SERVICE_KEY_HEADER: key},
    )


@pytest.fixture
def cbac(monkeypatch):
    """
    CBAC, in place of the CBAC service: url and key to give the validator, every call it
    was asked to decide (calls), and its answer: (decision, status code), or error to raise.
    """
    fake = SimpleNamespace(
        url="http://cbac.test", key="the-cbac-key", calls=[], answer=("allow", 4301), error=None
    )

    def authorize(cbac_url, cbac_key, **call):
        fake.calls.append({"cbac_url": cbac_url, "cbac_key": cbac_key, **call})
        if fake.error:
            raise fake.error
        return fake.answer

    monkeypatch.setattr(cbac_client, "authorize", authorize)
    return fake


@pytest.fixture
def sealing(monkeypatch):
    """
    A person who seals to Support Kong, and the call their agent makes, sealed by
    the SDK's own outgoing sealing. The registered kids and first uses are kept
    here instead of Postgres.
    """
    resource_gateway_key = ECKey.generate_key("P-256", parameters={"kid": "gw-1"})

    # The SDK seals to the resource gateway set for the whole process; put it back after the test
    monkeypatch.setattr(
        configuration,
        "_resource_gateway_public_key",
        configuration.resource_gateway_public_key(),
    )
    agentdna.configure(resource_gateway_public_key=resource_gateway_key.as_dict(private=False))
    person = AgentDNA(
        name=f"user-test-{secrets.token_hex(8)}",
        type=ACTOR_TYPE_USER,
        api_key=DUMMY_API_KEY,
        provenance_layer_url=ONLINE_PROVENANCE_NODE,
        skip_actor_id_registration=True,
        config_dir=CONFIG_DIR,
    )
    first_uses = {}

    async def get_resource_gateway_kids(database_url, name):
        return {"gw-1"} if name == "Support Kong" else set()

    async def get_or_record_upstream(database_url, sealed_hash, upstream, expires_at, now):
        return first_uses.setdefault(sealed_hash, upstream)

    monkeypatch.setattr(services, "get_resource_gateway_kids", get_resource_gateway_kids)
    monkeypatch.setattr(
        sealed_credential_upstreams, "get_or_record_upstream", get_or_record_upstream
    )
    return SimpleNamespace(person=person, resource_gateway_key=resource_gateway_key)
