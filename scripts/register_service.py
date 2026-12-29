"""
Register a Service with the ADNA Gateway.
From the repository root, with the ADNA Gateway installed (uv sync):

    uv run python scripts/register_service.py "Support Kong"
    uv run python scripts/register_service.py "Support Kong" --public-key service-public.jwk
    uv run python scripts/register_service.py "Support Kong" --generate-key

It makes a new key, stores only its SHA3-256 in the services table (created if
missing), and prints the key once. Give it to the Service, to send on every
/check and /mcp/check as X-ADNA-Gateway-Key. It can't be shown again.

A Service that is sent sealed credentials also needs its public key registered,
the key those credentials are sealed to:

    --public-key FILE  The Service already has a key pair. FILE is its public
                       key, a JWK. Only the public key.
    --generate-key     The Service has no key pair yet. One is made, its public
                       key is registered, and its private key is printed once,
                       for the Service only. It is never stored, and can't be
                       shown again.

Both go in the service_public_keys table (created if missing), with the key's kid.

Why a Service has a public key, how its kid is chosen, and why a kid or a key
belongs to one Service only: README.md, "Registering Services". Keys are read
and made only here, at registration: the ADNA Gateway itself never reads or makes one.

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
    ServicePublicKey,
    ServicePublicKeyAlreadyRegistered,
)
from adna_gateway.services import SERVICE_KEY_HEADER, hash_service_key

ENV_FILE = ".env"

# The only curve a sealed credential is made with
SERVICE_KEY_CURVE = "P-256"


def read_service_public_key(public_key_jwk_text: str) -> ServicePublicKey:
    """
    Read a Service's public key from its JWK (JSON text). Raises ValueError if
    it isn't a JWK, isn't an EC P-256 key, or is a private key.
    """
    # 1. A JWK, as JSON
    try:
        public_key_jwk = json.loads(public_key_jwk_text)
    except json.JSONDecodeError as error:
        raise ValueError(f"the Service's public key isn't JSON: {error}") from error
    if not isinstance(public_key_jwk, dict):
        raise ValueError("the Service's public key must be a JWK: a JSON object")

    # 2. An EC P-256 key
    try:
        service_ec_key = ECKey.import_key(public_key_jwk)
    except Exception as error:
        raise ValueError(f"the Service's public key must be an EC key: {error}") from error
    if service_ec_key.curve_name != SERVICE_KEY_CURVE:
        raise ValueError(
            f"the Service's public key must be on {SERVICE_KEY_CURVE}, not {service_ec_key.curve_name}"
        )

    # 3. Only the public half. A private key here would be stored, and could open every sealed credential.
    if service_ec_key.is_private:
        raise ValueError(
            "that is the Service's PRIVATE key: register only its public key. "
            "The private key must stay with the Service"
        )

    return service_public_key_of(service_ec_key)


def service_public_key_of(service_ec_key: ECKey) -> ServicePublicKey:
    """
    The public half of a Service's key, with its kid: its own, or else its
    thumbprint. Only the public half: a private key passed in stays out of it.
    """
    # 1. The thumbprint: from the key itself, whatever it is named
    thumbprint = service_ec_key.thumbprint()

    # 2. The kid: the name the key already has, else its thumbprint
    kid = service_ec_key.kid or thumbprint

    # 3. The public half only, with the kid in it, as the SDK and IBS read it
    public_key_dict = service_ec_key.as_dict(private=False)
    public_key_dict["kid"] = kid

    return ServicePublicKey(
        kid=kid,
        thumbprint=thumbprint,
        public_key_jwk=json.dumps(public_key_dict),
    )


@dataclass(frozen=True)
class ServiceKeyPair:
    """A key pair made for a Service: the public half is registered, the private half handed over once."""

    public_key: ServicePublicKey
    private_key_jwk: str  # the private key, a JWK as JSON. Never stored, never logged.


def make_service_key_pair() -> ServiceKeyPair:
    """
    A new EC P-256 key pair for a Service, named by its thumbprint. Made here,
    in the admin's script, and never by the ADNA Gateway.
    """
    # 1. The key pair, with its thumbprint as its kid
    service_ec_key = ECKey.generate_key(SERVICE_KEY_CURVE, auto_kid=True)

    # 2. The private half, for the Service only
    private_key_jwk = json.dumps(service_ec_key.as_dict(private=True))

    # 3. The public half, as it is registered
    return ServiceKeyPair(
        public_key=service_public_key_of(service_ec_key),
        private_key_jwk=private_key_jwk,
    )


def register_service(
    database_url: str,
    name: str,
    service_public_key: ServicePublicKey | None = None,
) -> str:
    """
    Add a new key for the Service, and its public key if given, and return the
    key. Registering a name again adds another key, and another public key.
    """
    key = secrets.token_urlsafe(32)
    services.insert_service(database_url, name, hash_service_key(key), service_public_key)
    return key


def main(argv: list[str] | None = None) -> None:
    # 1. What to register
    parser = argparse.ArgumentParser(
        prog="register_service.py",
        description="Register a Service with the ADNA Gateway, and print its key.",
    )
    parser.add_argument("name", help="the Service's name, as it will appear in res_info")
    public_key_options = parser.add_mutually_exclusive_group()
    public_key_options.add_argument(
        "--public-key",
        metavar="FILE",
        type=Path,
        help="the Service's public key, a JWK file, for credentials sealed to it",
    )
    public_key_options.add_argument(
        "--generate-key",
        action="store_true",
        help="make the Service a key pair: register its public key, print its private key once",
    )
    arguments = parser.parse_args(argv)
    name = arguments.name.strip()
    if not name:
        parser.error("name must not be empty")

    # 2. Where to register it
    env_file = Path(ENV_FILE)
    database_url = (dotenv_values(env_file).get("DATABASE_URL") or "").strip()
    if not database_url:
        raise SystemExit(f"register_service.py: set DATABASE_URL in {env_file}")

    # 3. The Service's public key: read from its file, made here, or none
    service_public_key = None
    service_key_pair = None
    if arguments.public_key is not None:
        try:
            service_public_key = read_service_public_key(arguments.public_key.read_text())
        except (OSError, ValueError) as error:
            raise SystemExit(f"register_service.py: {arguments.public_key}: {error}") from error
    elif arguments.generate_key:
        service_key_pair = make_service_key_pair()
        service_public_key = service_key_pair.public_key

    # 4. Register: the key and the public key together, or nothing
    try:
        key = register_service(database_url, name, service_public_key)
    except ServicePublicKeyAlreadyRegistered as error:
        raise SystemExit(f"register_service.py: {error}. Nothing was registered.") from error

    # 5. Hand over what the Service needs. Printed only, never stored or logged.
    print(f"Registered {name!r}. Its key, shown only this once (send it as {SERVICE_KEY_HEADER}):")
    print(key)
    if service_public_key is not None:
        print()
        print(f"Its public key is registered, as kid {service_public_key.kid!r}.")
    if service_key_pair is not None:
        print()
        print(
            "Its PRIVATE key, shown only this once. Put it in the Service's settings, and nowhere else:"
        )
        print(service_key_pair.private_key_jwk)
        print()
        print("Its public key, for IBS (GATEWAY_ENCRYPTION_KEY) and the SDK:")
        print(service_key_pair.public_key.public_key_jwk)


if __name__ == "__main__":
    main()
