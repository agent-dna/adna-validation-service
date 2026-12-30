"""
The ADNA Gateway as a standalone server:

    cp .env.sample .env        # then fill it in
    adna-gateway

Every setting comes from the .env file in the current directory, and only from it.
Without the file the server does not start. .env.sample lists the settings.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values

ENV_FILE = ".env"
REQUIRED = (
    "ADMIN_SERVICE_KEY",
    "PROVENANCE_LAYER_URL",
    "ADNA_GATEWAY_IDENTITY",
    "DATABASE_URL",
)


class SettingsError(Exception):
    """The .env file is missing, or a setting in it is missing or wrong."""


@dataclass(frozen=True)
class Settings:
    admin_service_key: str  # registers the ADNA Gateway (admin:gateway), checks the safelist
    provenance_layer_url: str
    adna_gateway_identity: str  # the name of the ADNA Gateway's AgentDNA identity
    database_url: str  # Postgres: the registered services (services.py)
    host: str = "127.0.0.1"
    port: int = 8810
    cbac_url: str = "https://cbac-service.agentdna.io"
    cbac_key: str = ""  # X-CBAC-Key: required while CBAC is on
    cbac_enabled: bool = True


def load_settings(env_file: Path) -> Settings:
    """The settings, from the .env file alone."""
    if not env_file.is_file():
        raise SettingsError(f"{env_file} not found. Copy .env.sample to .env and fill it in.")
    values = {key: (value or "").strip() for key, value in dotenv_values(env_file).items()}

    missing = [key for key in REQUIRED if not values.get(key)]
    if missing:
        raise SettingsError(f"{env_file}: set {', '.join(missing)}")

    defaults = Settings(
        admin_service_key="",
        provenance_layer_url="",
        adna_gateway_identity="",
        database_url="",
    )

    port = values.get("PORT") or str(defaults.port)
    if not port.isdigit():
        raise SettingsError(f"{env_file}: PORT must be a number, not {port!r}")

    cbac_enabled = (values.get("CBAC_ENABLED") or "true").lower()
    if cbac_enabled not in ("true", "false"):
        raise SettingsError(f"{env_file}: CBAC_ENABLED must be true or false, not {cbac_enabled!r}")
    if cbac_enabled == "true" and not values.get("CBAC_KEY"):
        raise SettingsError(f"{env_file}: set CBAC_KEY, or CBAC_ENABLED=false")

    return Settings(
        admin_service_key=values["ADMIN_SERVICE_KEY"],
        provenance_layer_url=values["PROVENANCE_LAYER_URL"],
        adna_gateway_identity=values["ADNA_GATEWAY_IDENTITY"],
        database_url=values["DATABASE_URL"],
        host=values.get("HOST") or defaults.host,
        port=int(port),
        cbac_url=values.get("CBAC_URL") or defaults.cbac_url,
        cbac_key=values.get("CBAC_KEY") or defaults.cbac_key,
        cbac_enabled=cbac_enabled == "true",
    )


def main() -> None:
    import psycopg
    import uvicorn
    from agentdna.core import AgentDNA
    from agentdna.types import ACTOR_TYPE_ADMIN_GATEWAY
    from dotenv import load_dotenv

    from adna_gateway.db import create_tables
    from adna_gateway.validator import create_app

    env_file = Path(ENV_FILE)
    try:
        settings = load_settings(env_file)
    except SettingsError as error:
        raise SystemExit(f"adna-gateway: {error}") from None
    load_dotenv(env_file, override=True)  # the SDK reads its own settings (AGENTDNA_AUTH_EVIDENCE)

    # The tables, before the first request: a wrong DATABASE_URL stops it here
    try:
        create_tables(settings.database_url)
    except psycopg.Error as error:
        raise SystemExit(
            f"adna-gateway: could not set up the database (DATABASE_URL): {error}"
        ) from None

    adna_gateway_identity = AgentDNA(
        name=settings.adna_gateway_identity,
        type=ACTOR_TYPE_ADMIN_GATEWAY,
        admin_service_key=settings.admin_service_key,
        provenance_layer_url=settings.provenance_layer_url,
    )
    app = create_app(
        adna_gateway_identity,
        admin_service_key=settings.admin_service_key,
        database_url=settings.database_url,
        cbac_url=settings.cbac_url if settings.cbac_enabled else None,
        cbac_key=settings.cbac_key,
    )

    print(
        f"ADNA Gateway  {settings.host}:{settings.port}  {adna_gateway_identity.get_actor_id()}",
        flush=True,
    )
    uvicorn.run(app, host=settings.host, port=settings.port)
