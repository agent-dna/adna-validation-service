"""
The services table: the registered gateways (API and MCP gateways or servers), by
the SHA3-256 (hex) of their key. The key itself is never stored.

    services (key_hash TEXT PRIMARY KEY, name TEXT NOT NULL)
"""

from __future__ import annotations

import psycopg

CREATE_SERVICES_TABLE = (
    "CREATE TABLE IF NOT EXISTS services (key_hash TEXT PRIMARY KEY, name TEXT NOT NULL)"
)


async def get_service_name(database_url: str, key_hash: str) -> str | None:
    """The name of the gateway registered with this key hash, or None."""
    async with await psycopg.AsyncConnection.connect(database_url) as connection:
        cursor = await connection.execute(
            "SELECT name FROM services WHERE key_hash = %s", (key_hash,)
        )
        row = await cursor.fetchone()
    return row[0] if row else None


def insert_service(database_url: str, name: str, key_hash: str) -> None:
    """Register a gateway's key, creating the table if it's missing. A name may have several keys."""
    with psycopg.connect(database_url) as connection:
        connection.execute(CREATE_SERVICES_TABLE)
        connection.execute(
            "INSERT INTO services (key_hash, name) VALUES (%s, %s)", (key_hash, name)
        )
