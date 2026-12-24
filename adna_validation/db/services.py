"""
The services table: the registered gateways (API and MCP gateways or servers), by
the SHA3-256 (hex) of their key. The key itself is never stored.

    services (key_hash TEXT PRIMARY KEY, name TEXT NOT NULL)

The gateway_public_keys table: the public keys a person's credential can be
sealed to, by kid, and which gateway each belongs to. Only public keys: a
gateway's private key is never stored.

    gateway_public_keys (kid TEXT PRIMARY KEY, name TEXT NOT NULL,
                         thumbprint TEXT NOT NULL UNIQUE, public_key_jwk TEXT NOT NULL)

A kid, and a key, belong to one gateway only. A gateway may have several, so
it can move to a new key while credentials sealed to the old one still arrive.
"""

from __future__ import annotations

from dataclasses import dataclass

import psycopg

CREATE_SERVICES_TABLE = (
    "CREATE TABLE IF NOT EXISTS services (key_hash TEXT PRIMARY KEY, name TEXT NOT NULL)"
)

CREATE_GATEWAY_PUBLIC_KEYS_TABLE = (
    "CREATE TABLE IF NOT EXISTS gateway_public_keys ("
    "kid TEXT PRIMARY KEY, "
    "name TEXT NOT NULL, "
    "thumbprint TEXT NOT NULL UNIQUE, "
    "public_key_jwk TEXT NOT NULL)"
)


@dataclass(frozen=True)
class GatewayPublicKey:
    """
    A gateway's public key, as the gateway_public_keys table keeps it. Read and
    checked when the gateway is registered (scripts/register_service.py): the
    service itself never parses a key.
    """

    kid: str  # the name a sealed credential's header carries
    thumbprint: str  # RFC 7638: the same key always has the same thumbprint
    public_key_jwk: str  # the public key, a JWK as JSON, with its kid in it


class GatewayPublicKeyAlreadyRegistered(Exception):
    """This kid, or this very key, is already registered. Nothing was stored."""


async def get_service_name(database_url: str, key_hash: str) -> str | None:
    """The name of the gateway registered with this key hash, or None."""
    async with await psycopg.AsyncConnection.connect(database_url) as connection:
        cursor = await connection.execute(
            "SELECT name FROM services WHERE key_hash = %s", (key_hash,)
        )
        row = await cursor.fetchone()
    return row[0] if row else None


async def get_gateway_kids(database_url: str, name: str) -> set[str]:
    """
    The kids of every public key registered to this gateway: the keys a
    credential sealed for it can name. Empty if it has none, or if no gateway
    has registered a public key yet (the table isn't there).
    """
    try:
        async with await psycopg.AsyncConnection.connect(database_url) as connection:
            cursor = await connection.execute(
                "SELECT kid FROM gateway_public_keys WHERE name = %s", (name,)
            )
            rows = await cursor.fetchall()
    except psycopg.errors.UndefinedTable:
        return set()
    return {row[0] for row in rows}


def insert_service(
    database_url: str,
    name: str,
    key_hash: str,
    gateway_public_key: GatewayPublicKey | None = None,
) -> None:
    """
    Register a gateway's key, and its public key if it has one, creating the
    tables if they're missing. A name may have several keys, and several public keys.

    Both are stored together or not at all. Raises GatewayPublicKeyAlreadyRegistered
    if the kid or the public key is already registered, to this gateway or another.
    """
    # One transaction: leaving the block commits, an exception rolls back
    with psycopg.connect(database_url) as connection:
        # 1. The tables, if this is the first gateway
        connection.execute(CREATE_SERVICES_TABLE)
        connection.execute(CREATE_GATEWAY_PUBLIC_KEYS_TABLE)

        # 2. The gateway's key, by its hash
        connection.execute(
            "INSERT INTO services (key_hash, name) VALUES (%s, %s)", (key_hash, name)
        )

        # 3. No public key: this gateway can't be sent sealed credentials
        if gateway_public_key is None:
            return

        # 4. Its public key, by kid. A kid or a key already taken stores nothing.
        try:
            connection.execute(
                "INSERT INTO gateway_public_keys (kid, name, thumbprint, public_key_jwk) "
                "VALUES (%s, %s, %s, %s)",
                (
                    gateway_public_key.kid,
                    name,
                    gateway_public_key.thumbprint,
                    gateway_public_key.public_key_jwk,
                ),
            )
        except psycopg.errors.UniqueViolation as error:
            raise GatewayPublicKeyAlreadyRegistered(
                f"the public key {gateway_public_key.kid!r} is already registered: "
                "its kid, or the key itself, belongs to a registered gateway"
            ) from error
