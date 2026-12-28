"""
The sealed credential check: run right after GRADE, on a call that carries a
sealed credential (the x-agentdna-sealed header).

A sealed credential is the person's own credential, locked to one resource gateway's
public key, with the person's signature on its header. Agents carry it from hop
to hop but can't open it: only the resource gateway can. The service never opens it
either. It reads the header only, and says one of three things:

    tampered     someone forged or moved it: refuse the whole call, code 2201
                 (SEALED_CREDENTIAL_REFUSED). The SDK never makes one of these.
                     1. it can't be read
                     2. root: it belongs to another intent
                     3. sig: the person who started the intent didn't sign it
    not usable   genuine, just not for this call: the call goes on, the resource gateway
                 uses its own key for the app (IBS, a vault, ...), as it would
                 without AgentDNA. Normal: the SDK carries a sealed credential
                 onto every call of its intent, whichever app it goes to.
                     4. kid: it was sealed to another resource gateway
                     5. exp: it has expired
                     6. upstream: the resource gateway didn't say which app the call goes to
                     7. aud: the header names another app
                     8. first use: it was first used with another app. The first
                        app it is used with, from any hop, is recorded, and it
                        only ever goes there.
                     (or the check couldn't run: the database is down, say)
    use          it passes: the resource gateway opens it and puts it on the call

An upstream is compared as its origin: scheme, host and port, lowercased, the
default port left off. "https://API.stripe.com:443/v1" is "https://api.stripe.com".
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from dataclasses import dataclass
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

from adna_gateway.db import sealed_credentials, services

# The port each scheme uses when none is given: left off, so both spellings match
DEFAULT_PORT_BY_SCHEME = {"http": 80, "https": 443}


@dataclass(frozen=True)
class SealedCredentialVerdict:
    """What the check found: use it, don't use it (the call goes on), or refuse the call."""

    use: bool  # the resource gateway opens it and puts it on the call
    refuse_call: bool  # it was tampered with: the whole call is refused
    reason: str = ""  # why it isn't used, or why the call is refused

    @classmethod
    def passed(cls) -> SealedCredentialVerdict:
        return cls(use=True, refuse_call=False)

    @classmethod
    def not_usable(cls, reason: str) -> SealedCredentialVerdict:
        return cls(use=False, refuse_call=False, reason=reason)

    @classmethod
    def tampered(cls, reason: str) -> SealedCredentialVerdict:
        return cls(use=False, refuse_call=True, reason=reason)


def find_sealed_credential(headers: dict | None) -> str | None:
    """The sealed credential the caller sent, or None. Header names in any case."""
    if not headers:
        return None
    for header_name, header_value in headers.items():
        if str(header_name).lower() == SEALED_CREDENTIAL_HEADER and header_value:
            return str(header_value)
    return None


async def check_sealed_credential(
    adna_gateway_identity: AgentDNA,
    sealed_credential: str,
    workflow: IntentWorkflow,
    res_info: ResInfo | None,
    upstream: str | None,
    database_url: str | None,
) -> SealedCredentialVerdict:
    """
    Check a sealed credential against the call it came with. workflow: the
    call's signed workflow, already through GRADE. res_info: the registered
    resource gateway that asked. upstream: the app the resource gateway will forward the call to.

    Tampering is checked first, so a forged credential is always called forged,
    whatever else is wrong with it.
    """
    # 1. Its header, read without any key
    try:
        protected_header = read_protected_header(sealed_credential)
    except ValueError:
        return SealedCredentialVerdict.tampered("not a sealed credential")

    # 2. root: this call's intent
    root_step = workflow.get_root_envelope()
    if protected_header.get("root") != intent_root_for(root_step.signature):
        return SealedCredentialVerdict.tampered("the sealed credential belongs to another intent")

    # 3. sig: signed by the person who started the intent
    is_signed = await asyncio.to_thread(
        is_signed_by_person,
        protected_header,
        root_step.from_,
        adna_gateway_identity.provenance,
    )
    if not is_signed:
        return SealedCredentialVerdict.tampered(
            "the sealed credential is not signed by the intent's person"
        )

    # Genuine from here on: anything else only means it isn't for this call

    # 4. kid: sealed to the resource gateway that is asking
    if res_info is None or database_url is None:
        return SealedCredentialVerdict.not_usable(
            "the service can't check a sealed credential without the resource gateway's registration"
        )
    resource_gateway_kids = await services.get_resource_gateway_kids(database_url, res_info.name)
    if protected_header.get("kid") not in resource_gateway_kids:
        return SealedCredentialVerdict.not_usable(
            "the sealed credential was sealed for another resource gateway"
        )

    # 5. exp: not expired
    current_time = int(time.time())
    expires_at = protected_header.get("exp")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        return SealedCredentialVerdict.not_usable("the sealed credential has no expiry time")
    if expires_at <= current_time:
        return SealedCredentialVerdict.not_usable("the sealed credential has expired")

    # 6. upstream: the resource gateway said which app the call goes to
    upstream_origin = origin_of(upstream)
    if upstream_origin is None:
        return SealedCredentialVerdict.not_usable(
            "the resource gateway did not say which app the call goes to (upstream)"
        )

    # 7. aud: if the header names an app, the call goes to that app
    if "aud" in protected_header:
        audience_origin = origin_of(protected_header.get("aud"))
        if audience_origin != upstream_origin:
            return SealedCredentialVerdict.not_usable(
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
        return SealedCredentialVerdict.not_usable(
            f"the sealed credential is for {recorded_upstream_origin}, "
            f"where it was first used, not {upstream_origin}"
        )

    return SealedCredentialVerdict.passed()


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
