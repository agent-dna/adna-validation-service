"""
The resource gateways (API and MCP gateways or servers) registered with the ADNA gateway.

Each has a name and a key. The service keeps only the key's SHA3-256 (hex), in
Postgres (db/services.py).

A resource gateway sends its key on /check and /mcp/check, in the X-ADNA-Gateway-Key header.
The service hashes it and looks the resource gateway up by the hash: its name and the hash
go on the credential row, as res_info. A missing or unregistered key is refused.

A resource gateway that is sent sealed credentials also has a public key registered, the
key those credentials are sealed to, by its kid (db/services.py). Never its
private key.

scripts/register_resource_gateway.py adds a resource gateway.
"""

from __future__ import annotations

import hashlib

from agentdna.auth.evidence import ResInfo

from adna_gateway.db import services

SERVICE_KEY_HEADER = "X-ADNA-Gateway-Key"


def hash_service_key(key: str) -> str:
    """How a resource gateway's key is stored and looked up: SHA3-256, hex."""
    return hashlib.sha3_256(key.encode("utf-8")).hexdigest()


async def find_service(database_url: str, key: str | None) -> ResInfo | None:
    """The registered resource gateway this key belongs to, or None if there's no key or it's unknown."""
    if not key:
        return None
    hashed = hash_service_key(key)
    name = await services.get_service_name(database_url, hashed)
    return ResInfo(name=name, key_hash=hashed) if name else None
