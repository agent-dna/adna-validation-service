"""
The sealed credential check: run right after GRADE, on a call that carries a
sealed credential (the x-agentdna-sealed header).

A sealed credential is the person's own credential, locked to one gateway's
public key, with the person's signature on its header. Agents carry it from hop
to hop but can't open it: only the gateway can, once the service says yes. The
service never opens it either. It checks the header only:

    1. kid       it was sealed to the gateway that is asking (one of its registered keys)
    2. exp       it hasn't expired
    3. root      it belongs to this call's intent
    4. sig       the person who started the intent signed it
    5. upstream  the gateway said which app the call goes to
    6. aud       if the header names an app, the call goes to that app
    7. first use it only ever goes to one app: the first app it was used with,
                 from any hop, is recorded, and every later use must go there too

Any no is a refusal, code 2201 (SEALED_CREDENTIAL_REFUSED), with the reason.

An upstream is compared as its origin: scheme, host and port, lowercased, the
default port left off. "https://API.stripe.com:443/v1" is "https://api.stripe.com".
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from urllib.parse import urlsplit

from agentdna.auth.evidence import ResInfo
from agentdna.auth.outgoing_sealing import intent_root_for
from agentdna.auth.sealing import (
    SEALED_CREDENTIAL_HEADER,
    is_signed_by_person,
    read_protected_header,
)
from agentdna.core import AgentDNA
from agentdna.types import IntentWorkflow

from adna_validation.db import sealed_credentials, services

# The port each scheme uses when none is given: left off, so both spellings match
DEFAULT_PORT_BY_SCHEME = {"http": 80, "https": 443}


def find_sealed_credential(headers: dict | None) -> str | None:
    """The sealed credential the caller sent, or None. Header names in any case."""
    if not headers:
        return None
    for header_name, header_value in headers.items():
        if str(header_name).lower() == SEALED_CREDENTIAL_HEADER and header_value:
            return str(header_value)
    return None


async def check_sealed_credential(
    adna_validation_service_identity: AgentDNA,
    sealed_credential: str,
    workflow: IntentWorkflow,
    res_info: ResInfo | None,
    upstream: str | None,
    database_url: str | None,
) -> str | None:
    """
    Check a sealed credential against the call it came with. The reason it is
    refused, or None if it passes. workflow: the call's signed workflow, already
    through GRADE. res_info: the registered gateway that asked. upstream: the
    app the gateway will forward the call to.
    """
    # 0. Where to look: the gateway asking, and the service's database
    if res_info is None or database_url is None:
        return "the service can't check a sealed credential without the gateway's registration"

    # 1. Its header, read without any key
    try:
        protected_header = read_protected_header(sealed_credential)
    except ValueError:
        return "not a sealed credential"

    # 2. kid: sealed to the gateway that is asking
    gateway_kids = await services.get_gateway_kids(database_url, res_info.name)
    if protected_header.get("kid") not in gateway_kids:
        return "the sealed credential was sealed for another gateway"

    # 3. exp: not expired
    current_time = int(time.time())
    expires_at = protected_header.get("exp")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        return "the sealed credential has no expiry time"
    if expires_at <= current_time:
        return "the sealed credential has expired"

    # 4. root: this call's intent
    root_step = workflow.get_root_envelope()
    if protected_header.get("root") != intent_root_for(root_step.signature):
        return "the sealed credential belongs to another intent"

    # 5. sig: signed by the person who started the intent
    is_signed = await asyncio.to_thread(
        is_signed_by_person,
        protected_header,
        root_step.from_,
        adna_validation_service_identity.provenance,
    )
    if not is_signed:
        return "the sealed credential is not signed by the intent's person"

    # 6. upstream: the gateway said which app the call goes to
    upstream_origin = origin_of(upstream)
    if upstream_origin is None:
        return "the gateway did not say which app the call goes to (upstream)"

    # 7. aud: if the header names an app, the call goes to that app
    if "aud" in protected_header:
        audience_origin = origin_of(protected_header.get("aud"))
        if audience_origin != upstream_origin:
            return (
                f"the sealed credential is for {protected_header.get('aud')}, not {upstream_origin}"
            )

    # 8. First use: the app it was first used with, from any hop, is the only app it goes to
    recorded_upstream_origin = await sealed_credentials.get_or_record_upstream(
        database_url,
        hash_sealed_credential(sealed_credential),
        upstream_origin,
        expires_at,
        current_time,
    )
    if recorded_upstream_origin != upstream_origin:
        return (
            f"the sealed credential is for {recorded_upstream_origin}, "
            f"where it was first used, not {upstream_origin}"
        )

    return None


def hash_sealed_credential(sealed_credential: str) -> str:
    """How a sealed credential is stored and looked up: SHA-256, hex. Never the credential itself."""
    return hashlib.sha256(sealed_credential.encode("utf-8")).hexdigest()


def origin_of(url: object) -> str | None:
    """
    A URL's origin: scheme, host and port, lowercased, with the default port
    left off. None if it isn't an http or https URL with a host.
    """
    # 1. An http or https URL, with a host
    if not isinstance(url, str) or not url:
        return None
    try:
        url_parts = urlsplit(url.strip())
        port = url_parts.port
    except ValueError:
        return None
    scheme = url_parts.scheme.lower()
    host = (url_parts.hostname or "").lower()
    if scheme not in DEFAULT_PORT_BY_SCHEME or not host:
        return None

    # 2. The port only when it isn't the scheme's default
    if port is None or port == DEFAULT_PORT_BY_SCHEME[scheme]:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"
