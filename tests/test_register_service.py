"""
scripts/register_service.py: a Service's key, and its public key when it has
one, are registered together. The public key is read and checked here, or a key
pair made here. A private key is printed once and never stored.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest
from joserfc import jwe
from joserfc.jwk import ECKey, RSAKey

from adna_gateway.db import services
from adna_gateway.db.services import ServicePublicKeyAlreadyRegistered
from adna_gateway.services import hash_service_key

SCRIPT = Path(__file__).parents[1] / "scripts/register_service.py"
DATABASE_URL = "postgresql://test/adna_gateway"

# The algorithms a sealed credential is made with (the SDK's sealing.py, IBS's gateway_seal.py)
SEALING_ALGORITHM = "ECDH-ES+A256KW"
SEALED_CONTENT_ENCRYPTION = "A256GCM"


def _load_register_service_script():
    """
    The script isn't a package: load it from its file. It is put in sys.modules
    first, as an import would, so its dataclasses can find their module.
    """
    script_spec = importlib.util.spec_from_file_location("register_service", SCRIPT)
    script = importlib.util.module_from_spec(script_spec)
    sys.modules["register_service"] = script
    script_spec.loader.exec_module(script)
    return script


register_service_script = _load_register_service_script()
SERVICE_KEY_CURVE = register_service_script.SERVICE_KEY_CURVE


@pytest.fixture
def registered(monkeypatch, tmp_path):
    """
    What would go in Postgres, kept here instead: one entry per insert_service call.
    Runs the script from a folder with a .env naming the database.
    """
    inserts = []

    def insert_service(database_url, name, key_hash, service_public_key=None):
        inserts.append(
            {
                "database_url": database_url,
                "name": name,
                "key_hash": key_hash,
                "service_public_key": service_public_key,
            }
        )

    monkeypatch.setattr(services, "insert_service", insert_service)
    (tmp_path / ".env").write_text(f"DATABASE_URL={DATABASE_URL}\n")
    monkeypatch.chdir(tmp_path)
    return inserts


def _printed_lines(capsys) -> list[str]:
    return capsys.readouterr().out.splitlines()


def _write_public_key_file(folder: Path, service_ec_key: ECKey, private: bool = False) -> Path:
    public_key_file = folder / "service-public.jwk"
    public_key_file.write_text(json.dumps(service_ec_key.as_dict(private=private)))
    return public_key_file


def _public_key_jwk_text(service_ec_key: ECKey) -> str:
    return json.dumps(service_ec_key.as_dict(private=False))


# Reading a public key


def test_a_public_key_that_has_a_kid_keeps_it():
    # A key already in use, named as the IBS README makes it: the SDK and IBS seal with "gw-1"
    service_ec_key = ECKey.generate_key(SERVICE_KEY_CURVE, parameters={"kid": "gw-1"})

    service_public_key = register_service_script.read_service_public_key(
        _public_key_jwk_text(service_ec_key)
    )

    assert service_public_key.kid == "gw-1"
    assert service_public_key.thumbprint == service_ec_key.thumbprint()
    assert json.loads(service_public_key.public_key_jwk)["kid"] == "gw-1"


def test_a_public_key_with_no_kid_is_named_by_its_thumbprint():
    service_ec_key = ECKey.generate_key(SERVICE_KEY_CURVE)
    public_key_dict = service_ec_key.as_dict(private=False)
    public_key_dict.pop("kid", None)

    service_public_key = register_service_script.read_service_public_key(
        json.dumps(public_key_dict)
    )

    assert service_public_key.kid == service_ec_key.thumbprint()
    assert json.loads(service_public_key.public_key_jwk)["kid"] == service_ec_key.thumbprint()


def test_only_the_public_half_is_kept():
    service_ec_key = ECKey.generate_key(SERVICE_KEY_CURVE, parameters={"kid": "gw-1"})

    service_public_key = register_service_script.read_service_public_key(
        _public_key_jwk_text(service_ec_key)
    )

    assert "d" not in json.loads(service_public_key.public_key_jwk)


def test_a_private_key_is_refused():
    # A private key would be stored, and could open every credential sealed to the Service
    service_ec_key = ECKey.generate_key(SERVICE_KEY_CURVE, parameters={"kid": "gw-1"})
    private_key_jwk_text = json.dumps(service_ec_key.as_dict(private=True))

    with pytest.raises(ValueError, match="PRIVATE key"):
        register_service_script.read_service_public_key(private_key_jwk_text)


@pytest.mark.parametrize(
    "public_key_jwk_text, refusal",
    [
        ("not json", "isn't JSON"),
        ('["a", "list"]', "must be a JWK"),
        ('{"kty": "EC", "crv": "P-256"}', "must be an EC key"),  # no x, y
        (json.dumps(RSAKey.generate_key(2048).as_dict(private=False)), "must be an EC key"),
        (json.dumps(ECKey.generate_key("P-384").as_dict(private=False)), "must be on P-256"),
    ],
    ids=["not json", "not an object", "incomplete", "rsa", "another curve"],
)
def test_anything_but_an_ec_p256_public_key_is_refused(public_key_jwk_text, refusal):
    with pytest.raises(ValueError, match=refusal):
        register_service_script.read_service_public_key(public_key_jwk_text)


# The public half of a key pair


def test_the_public_half_of_a_key_pair_leaves_its_private_key_out():
    # The script hands its new key pair in whole: only the public half may come out
    service_ec_key = ECKey.generate_key(SERVICE_KEY_CURVE, auto_kid=True)

    service_public_key = register_service_script.service_public_key_of(service_ec_key)

    assert "d" not in json.loads(service_public_key.public_key_jwk)
    assert service_public_key.kid == service_ec_key.thumbprint()


# Making a key pair: only here, in the admin's script, never in the ADNA Gateway


def test_a_key_pair_made_here_is_named_by_its_thumbprint():
    service_key_pair = register_service_script.make_service_key_pair()

    service_public_key = service_key_pair.public_key
    assert service_public_key.kid == service_public_key.thumbprint
    assert "d" not in json.loads(service_public_key.public_key_jwk)
    assert "d" in json.loads(service_key_pair.private_key_jwk)


def test_each_key_pair_made_is_new():
    first_key_pair = register_service_script.make_service_key_pair()
    second_key_pair = register_service_script.make_service_key_pair()

    assert first_key_pair.public_key.kid != second_key_pair.public_key.kid


def test_the_private_key_handed_over_opens_what_is_sealed_to_the_registered_public_key():
    # 1. A key pair made at registration
    service_key_pair = register_service_script.make_service_key_pair()
    registered_public_key = ECKey.import_key(json.loads(service_key_pair.public_key.public_key_jwk))
    services_private_key = ECKey.import_key(json.loads(service_key_pair.private_key_jwk))

    # 2. A credential sealed to the registered public key, as the SDK and IBS seal it
    sealed_credential = jwe.encrypt_compact(
        {
            "alg": SEALING_ALGORITHM,
            "enc": SEALED_CONTENT_ENCRYPTION,
            "kid": service_key_pair.public_key.kid,
        },
        b"Bearer the-persons-credential",
        registered_public_key,
    )

    # 3. The Service opens it with the private key it was handed, and the header names that key
    opened = jwe.decrypt_compact(sealed_credential, services_private_key)
    assert opened.plaintext == b"Bearer the-persons-credential"
    assert opened.protected["kid"] == service_key_pair.public_key.kid


# Without a public key: as before


def test_a_service_with_no_public_key_gets_only_its_key(registered, capsys):
    register_service_script.main(["Support Kong"])

    printed_lines = _printed_lines(capsys)
    service_ec_key = printed_lines[1]
    assert registered == [
        {
            "database_url": DATABASE_URL,
            "name": "Support Kong",
            "key_hash": hash_service_key(service_ec_key),
            "service_public_key": None,
        }
    ]
    assert not any("PRIVATE" in line for line in printed_lines)


# --public-key


def test_a_services_own_public_key_is_registered_with_its_kid(registered, capsys, tmp_path):
    service_ec_key = ECKey.generate_key(SERVICE_KEY_CURVE, parameters={"kid": "gw-1"})
    public_key_file = _write_public_key_file(tmp_path, service_ec_key)

    register_service_script.main(["Support Kong", "--public-key", str(public_key_file)])

    [registration] = registered
    assert registration["service_public_key"].kid == "gw-1"
    assert registration["service_public_key"].thumbprint == service_ec_key.thumbprint()
    printed_lines = _printed_lines(capsys)
    assert "Its public key is registered, as kid 'gw-1'." in printed_lines
    assert not any("PRIVATE" in line for line in printed_lines)


def test_a_private_key_given_as_the_public_key_registers_nothing(registered, tmp_path):
    service_ec_key = ECKey.generate_key(SERVICE_KEY_CURVE, parameters={"kid": "gw-1"})
    private_key_file = _write_public_key_file(tmp_path, service_ec_key, private=True)

    with pytest.raises(SystemExit, match="PRIVATE key"):
        register_service_script.main(["Support Kong", "--public-key", str(private_key_file)])

    assert registered == []


def test_a_missing_public_key_file_registers_nothing(registered, tmp_path):
    with pytest.raises(SystemExit, match="service-public.jwk"):
        register_service_script.main(
            ["Support Kong", "--public-key", str(tmp_path / "service-public.jwk")]
        )

    assert registered == []


# --generate-key


def test_a_key_pair_made_here_registers_only_its_public_key(registered, capsys):
    register_service_script.main(["Support Kong", "--generate-key"])

    # 1. Only the public key was registered
    [registration] = registered
    registered_public_key = registration["service_public_key"]
    assert "d" not in json.loads(registered_public_key.public_key_jwk)

    # 2. The private key was printed once, and it is the private half of the registered key
    printed_lines = _printed_lines(capsys)
    private_key_line_index = printed_lines.index(
        "Its PRIVATE key, shown only this once. Put it in the Service's settings, and nowhere else:"
    )
    private_key_jwk_text = printed_lines[private_key_line_index + 1]
    services_private_key = ECKey.import_key(json.loads(private_key_jwk_text))
    assert services_private_key.is_private
    assert services_private_key.thumbprint() == registered_public_key.thumbprint
    assert sum(line == private_key_jwk_text for line in printed_lines) == 1

    # 3. The public key was printed too, for IBS and the SDK
    assert registered_public_key.public_key_jwk in printed_lines


def test_public_key_and_generate_key_cannot_both_be_given(registered, tmp_path):
    service_ec_key = ECKey.generate_key(SERVICE_KEY_CURVE, parameters={"kid": "gw-1"})
    public_key_file = _write_public_key_file(tmp_path, service_ec_key)

    with pytest.raises(SystemExit):
        register_service_script.main(
            ["Support Kong", "--public-key", str(public_key_file), "--generate-key"]
        )

    assert registered == []


# A kid or key already registered


def test_a_public_key_already_registered_prints_no_key(monkeypatch, tmp_path, capsys):
    def insert_service(database_url, name, key_hash, service_public_key=None):
        raise ServicePublicKeyAlreadyRegistered("the public key 'gw-1' is already registered")

    monkeypatch.setattr(services, "insert_service", insert_service)
    (tmp_path / ".env").write_text(f"DATABASE_URL={DATABASE_URL}\n")
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit, match="Nothing was registered"):
        register_service_script.main(["Support Kong", "--generate-key"])

    # Nothing was registered, so no key, and above all no private key, was handed over
    assert capsys.readouterr().out == ""
