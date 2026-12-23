"""
Register a gateway (an API or MCP gateway or server) with the validation service.
From the repository root, with the service installed (uv sync):

    uv run python scripts/register_service.py "Support Kong"

It makes a new key, stores only its SHA3-256 in the services table (created if
missing), and prints the key once. Give it to the gateway, to send on every
/check and /mcp/check as X-ADNA-Gateway-Key. It can't be shown again.

DATABASE_URL comes from the .env file in the current directory, as for the server.
"""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path

from dotenv import dotenv_values

from adna_validation.db import services
from adna_validation.services import SERVICE_KEY_HEADER, hash_service_key

ENV_FILE = ".env"


def register_service(database_url: str, name: str) -> str:
    """Add a new key for the gateway, and return it. Registering a name again adds another key."""
    key = secrets.token_urlsafe(32)
    services.insert_service(database_url, name, hash_service_key(key))
    return key


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="register_service.py",
        description="Register a gateway with the ADNA validation service, and print its key.",
    )
    parser.add_argument("name", help="the gateway's name, as it will appear in res_info")
    name = parser.parse_args(argv).name.strip()
    if not name:
        parser.error("name must not be empty")

    env_file = Path(ENV_FILE)
    database_url = (dotenv_values(env_file).get("DATABASE_URL") or "").strip()
    if not database_url:
        raise SystemExit(f"register_service.py: set DATABASE_URL in {env_file}")

    key = register_service(database_url, name)

    print(f"Registered {name!r}. Its key, shown only this once (send it as {SERVICE_KEY_HEADER}):")
    print(key)


if __name__ == "__main__":
    main()
