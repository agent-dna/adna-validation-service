"""
The sealed_credential_upstreams table: which upstream (app) each sealed
credential is for, recorded the first time it reaches a resource gateway, so it can only
ever go to that app.

    sealed_credential_upstreams (sealed_credential_hash TEXT PRIMARY KEY,
                                 upstream TEXT NOT NULL, expires_at BIGINT NOT NULL)

By the SHA-256 (hex) of the sealed credential: the credential itself is never
stored. A row is good until the sealed credential expires, then it is deleted.
Created by the service itself, the first time a sealed credential arrives.
"""

from __future__ import annotations

import psycopg

CREATE_SEALED_CREDENTIAL_UPSTREAMS_TABLE = (
    "CREATE TABLE IF NOT EXISTS sealed_credential_upstreams ("
    "sealed_credential_hash TEXT PRIMARY KEY, "
    "upstream TEXT NOT NULL, "
    "expires_at BIGINT NOT NULL)"
)


async def get_or_record_upstream(
    database_url: str,
    sealed_credential_hash: str,
    upstream: str,
    expires_at: int,
    current_time: int,
) -> str:
    """
    The upstream this sealed credential is for. On its first use, that is the
    upstream given, and it is recorded. After that, it is whatever its first use
    recorded, whatever upstream is given now.

    Safe when two first uses arrive at once: only one is recorded, and both get
    the recorded one back.
    """
    # One transaction: leaving the block commits, an exception rolls back
    async with await psycopg.AsyncConnection.connect(database_url) as connection:
        # 1. The table, if this is the first sealed credential
        await connection.execute(CREATE_SEALED_CREDENTIAL_UPSTREAMS_TABLE)

        # 2. Forget the sealed credentials that have expired
        await connection.execute(
            "DELETE FROM sealed_credential_upstreams WHERE expires_at <= %s", (current_time,)
        )

        # 3. Record this upstream, unless this sealed credential already has one
        await connection.execute(
            "INSERT INTO sealed_credential_upstreams (sealed_credential_hash, upstream, expires_at) "
            "VALUES (%s, %s, %s) ON CONFLICT (sealed_credential_hash) DO NOTHING",
            (sealed_credential_hash, upstream, expires_at),
        )

        # 4. The upstream it is for: this one, or the one its first use recorded
        cursor = await connection.execute(
            "SELECT upstream FROM sealed_credential_upstreams WHERE sealed_credential_hash = %s",
            (sealed_credential_hash,),
        )
        row = await cursor.fetchone()

    # 5. Gone already: it expired between the insert and now. Never a yes: the caller refuses.
    if row is None:
        raise RuntimeError("the sealed credential expired while it was being checked")
    return row[0]
