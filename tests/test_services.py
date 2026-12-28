"""Registered resource gateways: how a key is hashed, and found."""

import asyncio

from agentdna.auth.evidence import ResInfo

from adna_gateway.db import services
from adna_gateway.services import find_service, hash_service_key


def test_a_key_is_stored_and_looked_up_as_its_sha3_256():
    # SHA3-256 of "", not SHA-256's e3b0c442...
    assert (
        hash_service_key("") == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    )
    assert hash_service_key("a key") != hash_service_key("another key")


def test_only_a_registered_key_names_a_resource_gateway(monkeypatch):
    looked_up = []

    async def get_service_name(database_url, hashed):
        looked_up.append((database_url, hashed))
        return "Support Kong" if hashed == hash_service_key("the-adna-gateway-key") else None

    monkeypatch.setattr(services, "get_service_name", get_service_name)
    db = "postgresql://test/adna_gateway"

    assert asyncio.run(find_service(db, "the-adna-gateway-key")) == ResInfo(
        name="Support Kong", key_hash=hash_service_key("the-adna-gateway-key")
    )
    assert asyncio.run(find_service(db, "not-registered")) is None
    assert asyncio.run(find_service(db, None)) is None  # no key: nothing looked up
    assert asyncio.run(find_service(db, "")) is None
    assert looked_up == [
        (db, hash_service_key("the-adna-gateway-key")),
        (db, hash_service_key("not-registered")),
    ]
