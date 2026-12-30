"""The ADNA Gateway's Postgres: everything that reads or writes it."""

from __future__ import annotations

import psycopg

from adna_gateway.db.sealed_credentials import CREATE_SEALED_CREDENTIAL_UPSTREAMS_TABLE
from adna_gateway.db.services import CREATE_SERVICE_PUBLIC_KEYS_TABLE, CREATE_SERVICES_TABLE


def create_tables(database_url: str) -> None:
    """
    Create every table the ADNA Gateway uses, if it's missing. Run at startup,
    before the first request. Tables already there, and their rows, are left alone.
    """
    # One transaction: leaving the block commits, an exception rolls back
    with psycopg.connect(database_url) as connection:
        connection.execute(CREATE_SERVICES_TABLE)
        connection.execute(CREATE_SERVICE_PUBLIC_KEYS_TABLE)
        connection.execute(CREATE_SEALED_CREDENTIAL_UPSTREAMS_TABLE)
