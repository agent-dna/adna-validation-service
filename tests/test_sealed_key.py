"""
sealed-key, the Kong plugin: only Kong's private key opens a credential the
person's agent sealed, and what comes out is the credential's header value,
exactly as hop 1 sent it.

The plugin is Lua, so these tests run its sealed_credential.lua inside the real
Kong image (Docker), on credentials sealed by the AgentDNA SDK itself. Without
Docker they are skipped.
"""

import base64
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from agentdna.auth.sealing import seal_credential
from joserfc.jwk import ECKey

KONG_IMAGE = "kong:3.9.1"
ROOT = Path(__file__).parents[1]
PLUGIN = ROOT / "examples/support_refund_agent/kong/sealed-key"
# agentdna/jwe.lua, shared with ibs-key
JWE_OPENER = ROOT / "examples/support_refund_agent/kong/agentdna"
CASES_RUNNER = Path(__file__).parent / "lua/sealed_credential_cases.lua"
PERSONS_KEY = "Bearer sk_live_the-persons-stripe-key"


def _docker_ready() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not _docker_ready(), reason="needs Docker, to run Kong")


def seal(kong_key, header_value=PERSONS_KEY, lifetime_seconds=300):
    """A credential sealed to Kong's public key, as hop 1's SDK seals it."""
    return seal_credential(
        header_value=header_value,
        intent_root="the-intent-root",
        resource_gateway_public_key=kong_key.as_dict(private=False),
        lifetime_seconds=lifetime_seconds,
        sign_as_person=lambda message: "the-persons-signature",
    )


def with_header_fields(sealed_credential, **changed_header):
    """The sealed credential with fields of its readable header changed (anyone can)."""
    jwe_parts = sealed_credential.split(".")
    protected_header = json.loads(base64.urlsafe_b64decode(jwe_parts[0] + "=="))
    protected_header.update(changed_header)
    jwe_parts[0] = (
        base64.urlsafe_b64encode(json.dumps(protected_header).encode()).rstrip(b"=").decode()
    )
    return ".".join(jwe_parts)


def change_one_byte(sealed_credential, part):
    """The sealed credential with one character in the middle of one of its five parts changed."""
    jwe_parts = sealed_credential.split(".")
    text = jwe_parts[part]
    middle = len(text) // 2
    swapped = "A" if text[middle] != "A" else "B"
    jwe_parts[part] = text[:middle] + swapped + text[middle + 1 :]
    return ".".join(jwe_parts)


@pytest.fixture(scope="module")
def opened(tmp_path_factory):
    """Every case, opened by sealed_credential.lua inside Kong, in one container run."""
    kong_key = ECKey.generate_key("P-256", parameters={"kid": "gw-1"})
    someone_else = ECKey.generate_key("P-256", parameters={"kid": "gw-2"})
    kong_private = json.dumps(kong_key.as_dict(private=True))
    good = seal(kong_key)

    def case(sealed_credential, private_jwk=kong_private):
        return {"sealed_credential": sealed_credential, "private_jwk": private_jwk}

    cases = {
        "sealed_to_kong": case(good),
        "basic_credential": case(seal(kong_key, header_value="Basic dXNlcjpwYXNz")),
        "another_private_key": case(good, json.dumps(someone_else.as_dict(private=True))),
        "public_key_only": case(good, json.dumps(kong_key.as_dict(private=False))),
        "expired": case(seal(kong_key, lifetime_seconds=1)),  # opened after it expires, below
        "changed_header": case(with_header_fields(good, exp=int(time.time()) + 9999)),
        "changed_ciphertext": case(change_one_byte(good, 3)),
        "changed_tag": case(change_one_byte(good, 4)),
        "a_second_header_inside": case(seal(kong_key, header_value="Bearer x\r\nX-Admin: yes")),
        "missing": case(None),
        "garbage": case("not.a.sealed.credential.at-all"),
    }
    cases_dir = tmp_path_factory.mktemp("cases")
    (cases_dir / "cases.json").write_text(json.dumps(cases))
    time.sleep(2)  # the 1-second one has expired

    run = subprocess.run(
        [
            "docker", "run", "--rm", "--entrypoint", "resty",
            "-v", f"{PLUGIN}:/kong/kong/plugins/sealed-key:ro",
            "-v", f"{JWE_OPENER}:/kong/agentdna:ro",
            "-v", f"{CASES_RUNNER}:/tests/sealed_credential_cases.lua:ro",
            "-v", f"{cases_dir}:/cases:ro",
            KONG_IMAGE, "/tests/sealed_credential_cases.lua",
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )  # fmt: skip
    for line in run.stdout.splitlines():
        if line.startswith("RESULTS "):
            return json.loads(line.removeprefix("RESULTS "))
    raise AssertionError(f"the Lua cases did not run:\n{run.stdout}\n{run.stderr}")


def test_opens_the_persons_credential_exactly_as_hop_1_sent_it(opened):
    assert opened["sealed_to_kong"] == {"header_value": PERSONS_KEY, "why": None}
    assert opened["basic_credential"] == {"header_value": "Basic dXNlcjpwYXNz", "why": None}


@pytest.mark.parametrize(
    "case, why",
    [
        ("another_private_key", "could not open"),
        ("public_key_only", "Kong's private key is missing or not a private key"),
        ("expired", "expired"),
        ("changed_header", "could not open"),  # the header is AES-GCM's extra data
        ("changed_ciphertext", "could not open"),
        ("changed_tag", "could not open"),
        ("a_second_header_inside", "not a header value"),
        ("missing", "no sealed token"),
        ("garbage", "not a sealed token"),
    ],
)
def test_refuses(opened, case, why):
    assert opened[case] == {"header_value": None, "why": why}
