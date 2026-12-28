"""
The sealed credential check, right after GRADE. Tampered with (unreadable, from
another intent, not signed by its person): the call is refused. Genuine but not
for this call (another resource_gateway, expired, another app): the call goes on, and the
resource gateway uses its own key. Otherwise the resource gateway opens it.

Real sealed credentials, sealed by the SDK. The database (registered kids, first
uses) and the person's public key lookup are kept here instead.
"""

import asyncio
import base64
import json
import time
from types import SimpleNamespace

import pytest
from agentdna.auth.evidence import (
    CHECK_CBAC,
    CHECK_FAILED,
    CHECK_GRADE,
    CHECK_PASSED,
    CHECK_SAFELIST,
    CHECK_SEALED_CREDENTIAL,
    Check,
    ResInfo,
)
from agentdna.auth.outgoing_sealing import intent_root_for
from agentdna.auth.sealing import seal_credential
from joserfc.jwk import ECKey

from adna_gateway import sealed_credentials as sealed_credential_check
from adna_gateway import validator
from adna_gateway.db import sealed_credentials as sealed_credential_upstreams
from adna_gateway.db import services
from adna_gateway.sealed_credentials import (
    SealedCredentialVerdict,
    check_sealed_credential,
    find_sealed_credential,
    hash_sealed_credential,
    origin_of,
)

RESOURCE_GATEWAY = ResInfo(name="Support Kong", key_hash="the-adna-gateway-key-hash")
ANOTHER_RESOURCE_GATEWAY = ResInfo(name="Other Kong", key_hash="another-adna-gateway-key-hash")
DATABASE_URL = "postgresql://test/adna_gateway"
PRIYA_DID = "bafy-priya"
ROOT_STEP_SIGNATURE = "the-root-step-signature"
STRIPE = "https://api.stripe.com"
JIRA = "https://your-site.atlassian.net"


@pytest.fixture
def resource_gateway_key():
    """Support Kong's key pair: credentials are sealed to its public half."""
    return ECKey.generate_key("P-256", parameters={"kid": "gw-1"})


@pytest.fixture
def database(monkeypatch):
    """
    The registered kids and the first uses, kept here instead of Postgres.
    Support Kong has kid gw-1; Other Kong has kid gw-2.
    """
    kids_by_resource_gateway_name = {
        RESOURCE_GATEWAY.name: {"gw-1"},
        ANOTHER_RESOURCE_GATEWAY.name: {"gw-2"},
    }
    upstream_by_sealed_credential_hash = {}

    async def get_resource_gateway_kids(database_url, name):
        return kids_by_resource_gateway_name.get(name, set())

    async def get_or_record_upstream(
        database_url, sealed_credential_hash, upstream, expires_at, current_time
    ):
        return upstream_by_sealed_credential_hash.setdefault(sealed_credential_hash, upstream)

    monkeypatch.setattr(services, "get_resource_gateway_kids", get_resource_gateway_kids)
    monkeypatch.setattr(
        sealed_credential_upstreams, "get_or_record_upstream", get_or_record_upstream
    )
    return upstream_by_sealed_credential_hash


@pytest.fixture
def signed_by(monkeypatch):
    """
    Whose signature each sealed credential carries. The SDK's own check of it is
    tested in the SDK (tests/test_sealing.py): here, only who it names.
    """
    signer_by_signature = {"priyas-signature": PRIYA_DID, "rogues-signature": "bafy-rogue"}

    def is_signed_by_person(protected_header, person_did, provenance):
        return signer_by_signature.get(protected_header.get("sig")) == person_did

    monkeypatch.setattr(sealed_credential_check, "is_signed_by_person", is_signed_by_person)


@pytest.fixture
def service_identity():
    return SimpleNamespace(provenance=SimpleNamespace(provenance_url="https://provenance.test"))


def priyas_workflow(root_step_signature: str = ROOT_STEP_SIGNATURE):
    """A call's workflow, through GRADE: its root step is Priya's."""
    root_step = SimpleNamespace(signature=root_step_signature, from_=PRIYA_DID)
    return SimpleNamespace(get_root_envelope=lambda: root_step)


def seal(
    resource_gateway_key,
    signature="priyas-signature",
    root_step_signature=ROOT_STEP_SIGNATURE,
    **changed_header,
):
    """Priya's Stripe key, sealed to Support Kong by the SDK, with any header field changed."""
    sealed_credential = seal_credential(
        header_value="Bearer sk_live_priyas-stripe-key",
        intent_root=intent_root_for(root_step_signature),
        resource_gateway_public_key=resource_gateway_key.as_dict(private=False),
        lifetime_seconds=300,
        sign_as_person=lambda message: signature,
    )
    if not changed_header:
        return sealed_credential
    return with_header_fields(sealed_credential, **changed_header)


def with_header_fields(sealed_credential, **changed_header):
    """The sealed credential with fields of its readable header changed (anyone can)."""
    jwe_parts = sealed_credential.split(".")
    padded_header = jwe_parts[0] + "=" * (-len(jwe_parts[0]) % 4)
    protected_header = json.loads(base64.urlsafe_b64decode(padded_header))
    protected_header.update(changed_header)
    jwe_parts[0] = (
        base64.urlsafe_b64encode(json.dumps(protected_header).encode()).rstrip(b"=").decode()
    )
    return ".".join(jwe_parts)


def run_check(
    service_identity,
    sealed_credential,
    workflow=None,
    res_info=RESOURCE_GATEWAY,
    upstream=STRIPE,
    database_url=DATABASE_URL,
):
    return asyncio.run(
        check_sealed_credential(
            service_identity,
            sealed_credential,
            workflow or priyas_workflow(),
            res_info,
            upstream,
            database_url,
        )
    )


USE = SealedCredentialVerdict.passed()


def not_usable(reason):
    return SealedCredentialVerdict.not_usable(reason)


def tampered(reason):
    return SealedCredentialVerdict.tampered(reason)


# A sealed credential that passes


def test_a_sealed_credential_for_this_resource_gateway_intent_and_person_is_used(
    service_identity, resource_gateway_key, database, signed_by
):
    sealed_credential = seal(resource_gateway_key)

    assert run_check(service_identity, sealed_credential) == USE
    # Its first use recorded the app it is for, by its hash
    assert database == {hash_sealed_credential(sealed_credential): STRIPE}


# Tampered with: the whole call is refused


def test_not_a_sealed_credential_is_tampering(service_identity, database, signed_by):
    assert run_check(service_identity, "Bearer a-plain-token") == tampered(
        "not a sealed credential"
    )


def test_a_sealed_credential_from_another_intent_is_tampering(
    service_identity, resource_gateway_key, database, signed_by
):
    # Sealed for another intent, moved onto Priya's
    from_another_intent = seal(
        resource_gateway_key, root_step_signature="another-intents-root-step"
    )
    assert run_check(service_identity, from_another_intent) == tampered(
        "the sealed credential belongs to another intent"
    )


def test_a_sealed_credential_not_signed_by_the_intents_person_is_tampering(
    service_identity, resource_gateway_key, database, signed_by
):
    # A rogue agent sealed its own token into Priya's intent
    assert run_check(
        service_identity, seal(resource_gateway_key, signature="rogues-signature")
    ) == (tampered("the sealed credential is not signed by the intent's person"))


def test_tampering_is_found_before_anything_else_is_wrong(
    service_identity, resource_gateway_key, database, signed_by
):
    # Forged, and also for another resource gateway and expired: called forged
    forged = seal(
        resource_gateway_key,
        signature="rogues-signature",
        kid="gw-unknown",
        exp=int(time.time()) - 1,
    )
    assert run_check(service_identity, forged).refuse_call
    assert database == {}


# Genuine, but not for this call: the call goes on, with the resource gateway's own key


def test_a_sealed_credential_for_another_resource_gateway_is_not_used(
    service_identity, resource_gateway_key, database, signed_by
):
    # Sealed to Support Kong (gw-1), carried to Other Kong (gw-2)
    assert run_check(
        service_identity, seal(resource_gateway_key), res_info=ANOTHER_RESOURCE_GATEWAY
    ) == (not_usable("the sealed credential was sealed for another resource gateway"))


def test_a_kid_no_resource_gateway_registered_is_not_used(
    service_identity, resource_gateway_key, database, signed_by
):
    assert run_check(service_identity, seal(resource_gateway_key, kid="gw-unknown")) == not_usable(
        "the sealed credential was sealed for another resource gateway"
    )


def test_an_expired_sealed_credential_is_not_used(
    service_identity, resource_gateway_key, database, signed_by
):
    expired = seal(resource_gateway_key, exp=int(time.time()) - 1)
    assert run_check(service_identity, expired) == not_usable("the sealed credential has expired")


def test_a_sealed_credential_with_no_expiry_time_is_not_used(
    service_identity, resource_gateway_key, database, signed_by
):
    assert run_check(service_identity, seal(resource_gateway_key, exp="tomorrow")) == not_usable(
        "the sealed credential has no expiry time"
    )


@pytest.mark.parametrize("upstream", [None, "", "api.stripe.com", "ftp://api.stripe.com"])
def test_a_call_with_no_upstream_does_not_use_it(
    service_identity, resource_gateway_key, database, signed_by, upstream
):
    assert run_check(service_identity, seal(resource_gateway_key), upstream=upstream) == not_usable(
        "the resource gateway did not say which app the call goes to (upstream)"
    )
    assert database == {}  # nothing recorded: there was no app to record


def test_without_the_resource_gateways_registration_it_is_not_used(
    service_identity, resource_gateway_key, database, signed_by
):
    reason = (
        "the service can't check a sealed credential without the resource gateway's registration"
    )
    assert run_check(service_identity, seal(resource_gateway_key), res_info=None) == not_usable(
        reason
    )
    assert run_check(service_identity, seal(resource_gateway_key), database_url=None) == not_usable(
        reason
    )


# aud: a sealed credential that names its app


def test_a_sealed_credential_that_names_its_app_is_only_used_there(
    service_identity, resource_gateway_key, database, signed_by
):
    for_stripe = seal(resource_gateway_key, aud=STRIPE)

    assert run_check(service_identity, for_stripe, upstream=JIRA) == not_usable(
        f"the sealed credential is for {STRIPE}, not {JIRA}"
    )
    assert database == {}  # not used, so its first use isn't recorded
    assert run_check(service_identity, for_stripe, upstream=STRIPE) == USE


# First use: from any hop, and then only that app


def test_after_its_first_use_a_sealed_credential_is_only_used_for_the_same_app(
    service_identity, resource_gateway_key, database, signed_by
):
    sealed_credential = seal(resource_gateway_key)

    # 1. First use, from any hop: Stripe is recorded
    assert run_check(service_identity, sealed_credential, upstream=STRIPE) == USE

    # 2. Stripe again, however the resource gateway spells it: used
    assert (
        run_check(
            service_identity, sealed_credential, upstream="HTTPS://API.Stripe.com:443/v1/refunds"
        )
        == USE
    )

    # 3. Carried onto a call to Jira, as the SDK does: not used, the call goes on
    assert run_check(service_identity, sealed_credential, upstream=JIRA) == not_usable(
        f"the sealed credential is for {STRIPE}, where it was first used, not {JIRA}"
    )
    assert database == {hash_sealed_credential(sealed_credential): STRIPE}


def test_each_sealed_credential_records_its_own_first_use(
    service_identity, resource_gateway_key, database, signed_by
):
    for_stripe = seal(resource_gateway_key)
    for_jira = seal(resource_gateway_key)

    assert run_check(service_identity, for_stripe, upstream=STRIPE) == USE
    assert run_check(service_identity, for_jira, upstream=JIRA) == USE


# Finding it, and comparing apps


def test_the_sealed_credential_header_is_found_in_any_case():
    assert find_sealed_credential({"X-AgentDNA-Sealed": "the-sealed-credential"}) == (
        "the-sealed-credential"
    )
    assert find_sealed_credential({"Authorization": "Bearer a-plain-token"}) is None
    assert find_sealed_credential({"x-agentdna-sealed": ""}) is None
    assert find_sealed_credential(None) is None


@pytest.mark.parametrize(
    "url, origin",
    [
        ("https://api.stripe.com", "https://api.stripe.com"),
        ("HTTPS://API.Stripe.com/v1/refunds?x=1", "https://api.stripe.com"),
        ("https://api.stripe.com:443", "https://api.stripe.com"),
        ("http://mcp.internal:80/mcp", "http://mcp.internal"),
        ("http://127.0.0.1:8813/mcp", "http://127.0.0.1:8813"),
        ("api.stripe.com", None),
        ("ftp://api.stripe.com", None),
        ("https://", None),
        ("https://api.stripe.com:not-a-port", None),
        ("", None),
        (None, None),
    ],
)
def test_an_app_is_compared_by_its_origin(url, origin):
    assert origin_of(url) == origin


# In the validator: on the credential row, and what the resource gateway is told


def test_the_sealed_credential_check_is_on_the_row_only_when_there_is_one():
    assert list(validator._skipped_checks()) == [CHECK_GRADE, CHECK_SAFELIST, CHECK_CBAC]
    assert list(validator._skipped_checks(has_sealed_credential=True)) == [
        CHECK_GRADE,
        CHECK_SEALED_CREDENTIAL,
        CHECK_SAFELIST,
        CHECK_CBAC,
    ]


def run_sealed_credential_check(
    service_identity, sealed_credential, checks, res_info=RESOURCE_GATEWAY
):
    return asyncio.run(
        validator._run_sealed_credential_check(
            service_identity,
            sealed_credential,
            priyas_workflow(),
            res_info,
            STRIPE,
            DATABASE_URL,
            checks,
        )
    )


def test_a_used_sealed_credential_passes_on_the_row(
    service_identity, resource_gateway_key, database, signed_by
):
    checks = validator._skipped_checks(has_sealed_credential=True)

    verdict = run_sealed_credential_check(service_identity, seal(resource_gateway_key), checks)

    assert verdict == USE
    assert checks[CHECK_SEALED_CREDENTIAL] == Check(CHECK_SEALED_CREDENTIAL, CHECK_PASSED)


def test_a_sealed_credential_not_for_this_call_fails_on_the_row_but_the_checks_go_on(
    service_identity, resource_gateway_key, database, signed_by
):
    checks = validator._skipped_checks(has_sealed_credential=True)

    verdict = run_sealed_credential_check(
        service_identity, seal(resource_gateway_key), checks, res_info=ANOTHER_RESOURCE_GATEWAY
    )

    reason = "the sealed credential was sealed for another resource gateway"
    assert verdict == not_usable(reason)
    assert checks[CHECK_SEALED_CREDENTIAL] == Check(CHECK_SEALED_CREDENTIAL, CHECK_FAILED, reason)


def test_a_sealed_credential_that_cant_be_checked_is_not_used_never_used(
    service_identity, resource_gateway_key, monkeypatch, signed_by
):
    # The database is down
    async def get_resource_gateway_kids(database_url, name):
        raise ConnectionError("database unreachable")

    monkeypatch.setattr(services, "get_resource_gateway_kids", get_resource_gateway_kids)
    checks = validator._skipped_checks(has_sealed_credential=True)

    verdict = run_sealed_credential_check(service_identity, seal(resource_gateway_key), checks)

    reason = "could not check the sealed credential: database unreachable"
    assert verdict == not_usable(reason)
    assert checks[CHECK_SEALED_CREDENTIAL] == Check(CHECK_SEALED_CREDENTIAL, CHECK_FAILED, reason)


@pytest.mark.parametrize(
    "verdict, answer",
    [
        (None, {"use_sealed_credential": False}),
        (SealedCredentialVerdict.passed(), {"use_sealed_credential": True}),
        (
            SealedCredentialVerdict.not_usable("the sealed credential has expired"),
            {
                "use_sealed_credential": False,
                "sealed_credential_reason": "the sealed credential has expired",
            },
        ),
    ],
    ids=["no sealed credential", "used", "not for this call"],
)
def test_the_resource_gateway_is_told_whether_to_open_it(verdict, answer):
    assert validator._sealed_credential_answer(verdict) == answer
