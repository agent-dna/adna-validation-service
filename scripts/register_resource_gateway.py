"""
Register a resource gateway (an API or MCP gateway or server) with the ADNA gateway.
From the repository root, with the service installed (uv sync):

    uv run python scripts/register_resource_gateway.py "Support Kong"
    uv run python scripts/register_resource_gateway.py "Support Kong" --public-key resource-gateway-public.jwk
    uv run python scripts/register_resource_gateway.py "Support Kong" --generate-key

It makes a new key, stores only its SHA3-256 in the services table (created if
missing), and prints the key once. Give it to the resource gateway, to send on every
/check and /mcp/check as X-ADNA-Gateway-Key. It can't be shown again.

A resource gateway that is sent sealed credentials also needs its public key registered,
the key those credentials are sealed to:

    --public-key FILE  The resource gateway already has a key pair. FILE is its public
                       key, a JWK. Only the public key.
    --generate-key     The resource gateway has no key pair yet. One is made, its public
                       key is registered, and its private key is printed once,
                       for the resource gateway only. It is never stored, and can't be
                       shown again.

Both go in the resource_gateway_public_keys table (created if missing), with the key's kid.

Why a resource gateway has a public key, how its kid is chosen, and why a kid or a key
belongs to one resource gateway only: README.md, "Registering resource gateways". Keys are read
and made only here, at registration: the service itself never reads or makes one.

DATABASE_URL comes from the .env file in the current directory, as for the server.
"""

from __future__ import annotations

import argparse
import json
import secrets
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values
from joserfc.jwk import ECKey

from adna_gateway.db import services
from adna_gateway.db.services import (
    ResourceGatewayPublicKey,
    ResourceGatewayPublicKeyAlreadyRegistered,
)
from adna_gateway.services import SERVICE_KEY_HEADER, hash_service_key

ENV_FILE = ".env"

# The only curve a sealed credential is made with
RESOURCE_GATEWAY_KEY_CURVE = "P-256"


def read_resource_gateway_public_key(public_key_jwk_text: str) -> ResourceGatewayPublicKey:
    """
    Read a resource gateway's public key from its JWK (JSON text). Raises ValueError if
    it isn't a JWK, isn't an EC P-256 key, or is a private key.
    """
    # 1. A JWK, as JSON
    try:
        public_key_jwk = json.loads(public_key_jwk_text)
    except json.JSONDecodeError as error:
        raise ValueError(f"the resource gateway's public key isn't JSON: {error}") from error
    if not isinstance(public_key_jwk, dict):
        raise ValueError("the resource gateway's public key must be a JWK: a JSON object")

    # 2. An EC P-256 key
    try:
        resource_gateway_key = ECKey.import_key(public_key_jwk)
    except Exception as error:
        raise ValueError(f"the resource gateway's public key must be an EC key: {error}") from error
    if resource_gateway_key.curve_name != RESOURCE_GATEWAY_KEY_CURVE:
        raise ValueError(
            f"the resource gateway's public key must be on {RESOURCE_GATEWAY_KEY_CURVE}, not {resource_gateway_key.curve_name}"
        )

    # 3. Only the public half. A private key here would be stored, and could open every sealed credential.
    if resource_gateway_key.is_private:
        raise ValueError(
            "that is the resource gateway's PRIVATE key: register only its public key. "
            "The private key must stay with the resource gateway"
        )

    return resource_gateway_public_key_of(resource_gateway_key)


def resource_gateway_public_key_of(resource_gateway_key: ECKey) -> ResourceGatewayPublicKey:
    """
    The public half of a resource gateway's key, with its kid: its own, or else its
    thumbprint. Only the public half: a private key passed in stays out of it.
    """
    # 1. The thumbprint: from the key itself, whatever it is named
    thumbprint = resource_gateway_key.thumbprint()

    # 2. The kid: the name the key already has, else its thumbprint
    kid = resource_gateway_key.kid or thumbprint

    # 3. The public half only, with the kid in it, as the SDK and IBS read it
    public_key_dict = resource_gateway_key.as_dict(private=False)
    public_key_dict["kid"] = kid

    return ResourceGatewayPublicKey(
        kid=kid,
        thumbprint=thumbprint,
        public_key_jwk=json.dumps(public_key_dict),
    )


@dataclass(frozen=True)
class ResourceGatewayKeyPair:
    """A key pair made for a resource gateway: the public half is registered, the private half handed over once."""

    public_key: ResourceGatewayPublicKey
    private_key_jwk: str  # the private key, a JWK as JSON. Never stored, never logged.


def make_resource_gateway_key_pair() -> ResourceGatewayKeyPair:
    """
    A new EC P-256 key pair for a resource gateway, named by its thumbprint. Made here,
    in the admin's script, and never by the service.
    """
    # 1. The key pair, with its thumbprint as its kid
    resource_gateway_key = ECKey.generate_key(RESOURCE_GATEWAY_KEY_CURVE, auto_kid=True)

    # 2. The private half, for the resource gateway only
    private_key_jwk = json.dumps(resource_gateway_key.as_dict(private=True))

    # 3. The public half, as it is registered
    return ResourceGatewayKeyPair(
        public_key=resource_gateway_public_key_of(resource_gateway_key),
        private_key_jwk=private_key_jwk,
    )


def register_resource_gateway(
    database_url: str,
    name: str,
    resource_gateway_public_key: ResourceGatewayPublicKey | None = None,
) -> str:
    """
    Add a new key for the resource gateway, and its public key if given, and return the
    key. Registering a name again adds another key, and another public key.
    """
    key = secrets.token_urlsafe(32)
    services.insert_service(database_url, name, hash_service_key(key), resource_gateway_public_key)
    return key


def main(argv: list[str] | None = None) -> None:
    # 1. What to register
    parser = argparse.ArgumentParser(
        prog="register_resource_gateway.py",
        description="Register a resource gateway with the ADNA gateway, and print its key.",
    )
    parser.add_argument("name", help="the resource gateway's name, as it will appear in res_info")
    public_key_options = parser.add_mutually_exclusive_group()
    public_key_options.add_argument(
        "--public-key",
        metavar="FILE",
        type=Path,
        help="the resource gateway's public key, a JWK file, for credentials sealed to it",
    )
    public_key_options.add_argument(
        "--generate-key",
        action="store_true",
        help="make the resource gateway a key pair: register its public key, print its private key once",
    )
    arguments = parser.parse_args(argv)
    name = arguments.name.strip()
    if not name:
        parser.error("name must not be empty")

    # 2. Where to register it
    env_file = Path(ENV_FILE)
    database_url = (dotenv_values(env_file).get("DATABASE_URL") or "").strip()
    if not database_url:
        raise SystemExit(f"register_resource_gateway.py: set DATABASE_URL in {env_file}")

    # 3. The resource gateway's public key: read from its file, made here, or none
    resource_gateway_public_key = None
    resource_gateway_key_pair = None
    if arguments.public_key is not None:
        try:
            resource_gateway_public_key = read_resource_gateway_public_key(
                arguments.public_key.read_text()
            )
        except (OSError, ValueError) as error:
            raise SystemExit(
                f"register_resource_gateway.py: {arguments.public_key}: {error}"
            ) from error
    elif arguments.generate_key:
        resource_gateway_key_pair = make_resource_gateway_key_pair()
        resource_gateway_public_key = resource_gateway_key_pair.public_key

    # 4. Register: the key and the public key together, or nothing
    try:
        key = register_resource_gateway(database_url, name, resource_gateway_public_key)
    except ResourceGatewayPublicKeyAlreadyRegistered as error:
        raise SystemExit(
            f"register_resource_gateway.py: {error}. Nothing was registered."
        ) from error

    # 5. Hand over what the resource gateway needs. Printed only, never stored or logged.
    print(f"Registered {name!r}. Its key, shown only this once (send it as {SERVICE_KEY_HEADER}):")
    print(key)
    if resource_gateway_public_key is not None:
        print()
        print(f"Its public key is registered, as kid {resource_gateway_public_key.kid!r}.")
    if resource_gateway_key_pair is not None:
        print()
        print(
            "Its PRIVATE key, shown only this once. Put it in the resource gateway's settings, and nowhere else:"
        )
        print(resource_gateway_key_pair.private_key_jwk)
        print()
        print("Its public key, for IBS (GATEWAY_ENCRYPTION_KEY) and the SDK:")
        print(resource_gateway_key_pair.public_key.public_key_jwk)


if __name__ == "__main__":
    main()
