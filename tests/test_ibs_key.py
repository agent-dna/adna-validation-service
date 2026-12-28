"""
ibs-key, the Kong plugin: only Kong's private key opens IBS's sealed key, and only
for this run and app.

The plugin is Lua, so these tests run its sealed_token.lua inside the real Kong
image (Docker), on tokens sealed by joserfc, the library IBS seals with. Without
Docker they are skipped.
"""

import base64
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from joserfc import jwe
from joserfc.jwe import JWERegistry
from joserfc.jwk import ECKey

KONG_IMAGE = "kong:3.9.1"
ROOT = Path(__file__).parents[1]
PLUGIN = ROOT / "examples/support_refund_agent/kong/ibs-key"
# agentdna/jwe.lua, shared with sealed-key
JWE_OPENER = ROOT / "examples/support_refund_agent/kong/agentdna"
CASES_RUNNER = Path(__file__).parent / "lua/sealed_token_cases.lua"
RUN, APP = "R1", "github"


def _docker_ready() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not _docker_ready(), reason="needs Docker, to run Kong")


def seal(kong_key, run_id=RUN, app=APP, expires_in=60, alg="ECDH-ES+A256KW", header_extra=None):
    """Seal a token the way IBS does (app/gateway_seal.py), with Kong's public key only."""
    now = int(time.time())
    claims = {
        "access_token": "GH-TOKEN",
        "run_id": run_id,
        "app": app,
        "iat": now,
        "exp": now + expires_in,
    }
    return jwe.encrypt_compact(
        {"alg": alg, "enc": "A256GCM", **(header_extra or {})},
        json.dumps(claims),
        ECKey.import_key(kong_key.as_dict(private=False)),
        registry=JWERegistry(algorithms=[alg, "A256GCM"]),
    )


def change_one_byte(token, part):
    """The token with one character in the middle of one of its five parts changed."""
    parts = token.split(".")
    text = parts[part]
    middle = len(text) // 2
    swapped = "A" if text[middle] != "A" else "B"
    parts[part] = text[:middle] + swapped + text[middle + 1 :]
    return ".".join(parts)


def swap_header(token):
    """The token with an extra field added to its header, everything else untouched."""
    parts = token.split(".")
    header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
    header["x"] = 1
    parts[0] = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    return ".".join(parts)


@pytest.fixture(scope="module")
def opened(tmp_path_factory):
    """Every case, opened by sealed_token.lua inside Kong, in one container run."""
    kong_key = ECKey.generate_key("P-256")
    someone_else = ECKey.generate_key("P-256")
    kong_private = json.dumps(kong_key.as_dict(private=True))
    good = seal(kong_key)

    def case(token, private_jwk=kong_private):
        return {"token": token, "private_jwk": private_jwk, "run_id": RUN, "app": APP}

    cases = {
        "sealed_to_kong": case(good),
        "another_private_key": case(good, json.dumps(someone_else.as_dict(private=True))),
        "public_key_only": case(good, json.dumps(kong_key.as_dict(private=False))),
        "expired": case(seal(kong_key, expires_in=-1)),
        "another_run": case(seal(kong_key, run_id="R2")),
        "another_app": case(seal(kong_key, app="atlassian")),
        "another_algorithm": case(seal(kong_key, alg="ECDH-ES")),
        "changed_header": case(swap_header(good)),
        "changed_ciphertext": case(change_one_byte(good, 3)),
        "changed_tag": case(change_one_byte(good, 4)),
        "garbage": case("not.a.sealed.token.at-all"),
    }
    cases_dir = tmp_path_factory.mktemp("cases")
    (cases_dir / "cases.json").write_text(json.dumps(cases))

    run = subprocess.run(
        [
            "docker", "run", "--rm", "--entrypoint", "resty",
            "-v", f"{PLUGIN}:/kong/kong/plugins/ibs-key:ro",
            "-v", f"{JWE_OPENER}:/kong/agentdna:ro",
            "-v", f"{CASES_RUNNER}:/tests/sealed_token_cases.lua:ro",
            "-v", f"{cases_dir}:/cases:ro",
            KONG_IMAGE, "/tests/sealed_token_cases.lua",
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )  # fmt: skip
    for line in run.stdout.splitlines():
        if line.startswith("RESULTS "):
            return json.loads(line.removeprefix("RESULTS "))
    raise AssertionError(f"the Lua cases did not run:\n{run.stdout}\n{run.stderr}")


def test_opens_a_key_sealed_to_kong(opened):
    assert opened["sealed_to_kong"] == {"access_token": "GH-TOKEN", "why": None}


@pytest.mark.parametrize(
    "case, why",
    [
        ("another_private_key", "could not open"),
        ("public_key_only", "Kong's private key is missing or not a private key"),
        ("expired", "expired"),
        ("another_run", "for another run or app"),
        ("another_app", "for another run or app"),
        ("another_algorithm", "not a sealed token"),  # ECDH-ES alone has no wrapped key
        ("changed_header", "could not open"),
        ("changed_ciphertext", "could not open"),
        ("changed_tag", "could not open"),
        ("garbage", "not a sealed token"),
    ],
)
def test_refuses(opened, case, why):
    assert opened[case] == {"access_token": None, "why": why}
