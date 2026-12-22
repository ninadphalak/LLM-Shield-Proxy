"""The identity settings are read exactly, over HTTP with signed tokens and a local JWKS.

An issuer is accepted when it equals a configured issuer; a setting written as one string is
read as a list of one. An enforcer mode that is not one of the documented modes gets the
checks of the strictest one, and as the global setting it stops the start. No network is
used: PyJWKClient.fetch_data is replaced by a table of key sets, one per issuer.
"""

from __future__ import annotations

import itertools
import json
import logging
import os
import subprocess
import sys
import time

import jwt
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.security import identity

ISSUER = "https://idp.example.com/tenant"
AUDIENCE = "https://shield.example.com"
PATH = "/v1/guard/redact"
URL = f"http://testserver{PATH}"

client = TestClient(app)
_jti = itertools.count()


def _key_and_jwk():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key, json.loads(RSAAlgorithm.to_jwk(key.public_key()))


_ISSUER_KEY, _ISSUER_JWK = _key_and_jwk()
_OTHER_KEY, _OTHER_JWK = _key_and_jwk()
_DPOP_KEY, _DPOP_JWK = _key_and_jwk()


@pytest.fixture
def jwks_fetches(monkeypatch):
    """The JWKS URLs the proxy asked for. The configured issuer has its key, any other issuer another."""
    fetched: list[str] = []

    def _fetch_data(self):
        fetched.append(self.uri)
        jwk = _ISSUER_JWK if self.uri == f"{ISSUER}/.well-known/jwks.json" else _OTHER_JWK
        return {"keys": [{**jwk, "kid": "k1", "use": "sig"}]}

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", _fetch_data)
    identity._jwks_clients.clear()
    yield fetched
    identity._jwks_clients.clear()


@pytest.fixture
def role(tmp_path, monkeypatch, jwks_fetches):
    """Load a policies.yaml whose default role is the given one; put the old state back after."""
    names = ("_flattened_policies", "_policies_loaded", "_policies_mtime", "_policies_path", "_policies_digest")
    saved = {name: getattr(settings, name) for name in names}
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(tmp_path / "policies.yaml"))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "")
    identity._dpop_replay_cache.clear()

    def load(past_the_file_check=False, **values) -> None:
        policy = {
            "agent_identity_enforcer": "strict",
            "allowed_issuers": [ISSUER],
            "allowed_audiences": [AUDIENCE],
            **values,
        }
        if past_the_file_check:  # a value the check of the policies file refuses
            settings._flattened_policies, settings._policies_loaded = {"default_role": policy}, True
            return
        doc = {"roles": {"agent": policy}, "virtual_keys": {}, "default_role": "agent"}
        (tmp_path / "policies.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
        settings.reload_policies(force=True)

    yield load
    for name, value in saved.items():
        setattr(settings, name, value)
    request_policy_ctx.set({})


def _call(key=_ISSUER_KEY, htm="POST", htu=URL, **overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "agent-1",
        "exp": now + 300,
        "cnf": {"jkt": identity._get_jwk_thumbprint(_DPOP_JWK)},
        **overrides,
    }
    token = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})
    proof = jwt.encode(
        {"htm": htm, "htu": htu, "iat": now, "jti": f"jti-{next(_jti)}"},
        _DPOP_KEY,
        algorithm="RS256",
        headers={"jwk": _DPOP_JWK},
    )
    return client.post(
        PATH, headers={"Authorization": f"Bearer {token}", "DPoP": proof}, json={"texts": ["hello"]}
    )


# --- issuers and audiences -------------------------------------------------------------


@pytest.mark.parametrize("configured", [ISSUER, [ISSUER], ["https://first.example.com", ISSUER]])
def test_a_configured_issuer_is_accepted(role, jwks_fetches, configured):
    role(allowed_issuers=configured)
    response = _call()
    assert response.status_code == 200, response.text
    assert jwks_fetches == [f"{ISSUER}/.well-known/jwks.json"]


@pytest.mark.parametrize("name", ["ALLOWED_ISSUERS", "Allowed_Issuers"])
def test_a_roles_issuers_are_read_in_any_case(role, tmp_path, name):
    role()
    path = tmp_path / "policies.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace("allowed_issuers", name), encoding="utf-8")
    settings.reload_policies(force=True)
    assert _call().status_code == 200
    assert _call(key=_OTHER_KEY, iss="https://idp.example.com").status_code == 401


@pytest.mark.parametrize("as_list", [False, True])
@pytest.mark.parametrize("issuer", ["https://idp.example.com", ISSUER + "/", ISSUER + "/b", "https", ISSUER.upper()])
def test_only_an_equal_issuer_is_accepted(role, jwks_fetches, issuer, as_list):
    role(allowed_issuers=[ISSUER] if as_list else ISSUER)
    response = _call(key=_OTHER_KEY, iss=issuer)
    assert response.status_code == 401, response.text
    assert jwks_fetches == []  # refused before any key set is fetched


@pytest.mark.parametrize("configured", [None, "", [], [None, 7], {ISSUER: True}, 7])
def test_an_issuer_setting_without_a_usable_issuer_refuses_every_token(role, jwks_fetches, configured):
    role(allowed_issuers=configured)
    assert _call().status_code == 401
    assert jwks_fetches == []


@pytest.mark.parametrize("configured", [AUDIENCE, [AUDIENCE]])
def test_only_an_equal_audience_is_accepted(role, configured):
    role(allowed_audiences=configured)
    assert _call().status_code == 200
    assert _call(aud=["https://other.example.com", AUDIENCE]).status_code == 200
    assert _call(aud="https://shield.example").status_code == 401
    assert _call(aud=AUDIENCE + "/b").status_code == 401


# --- the enforcer mode -----------------------------------------------------------------

_MODE_LINE = "agent_identity_enforcer is not one of off, lenient, strict"
_REFUSED_MODES = ["STRICT", "Lenient", "", None, ["lenient"], {"mode": "off"}]
# The global setting reads these as a boolean. In a role they stay strict.
_BOOLEAN_WORDS = ["OFF", "true", 1, 0]


@pytest.mark.parametrize("mode", _REFUSED_MODES)
def test_an_unknown_mode_in_a_role_is_not_loaded(role, mode):
    role()
    before = settings._flattened_policies
    role(agent_identity_enforcer=mode)
    assert settings._flattened_policies is before


@pytest.mark.parametrize("mode", ["strict", True, *_BOOLEAN_WORDS, *_REFUSED_MODES])
def test_strict_and_unknown_modes_check_the_method_and_the_url(role, mode):
    role(agent_identity_enforcer=mode, past_the_file_check=mode in _REFUSED_MODES)
    assert _call().status_code == 200
    assert _call(htm="GET").status_code == 401
    assert _call(htu="http://testserver/v1/guard/rehydrate").status_code == 401
    assert client.post(PATH, json={"texts": ["hello"]}).status_code == 401


def test_lenient_mode_still_accepts_another_method_or_url(role, caplog):
    role(agent_identity_enforcer="lenient")
    assert _call(htm="GET").status_code == 200
    assert _call(htu="http://testserver/v1/guard/rehydrate").status_code == 200
    assert _call(key=_OTHER_KEY).status_code == 401
    assert _MODE_LINE not in caplog.text


@pytest.mark.parametrize("mode", ["off", False])
def test_off_still_needs_no_token(role, mode):
    role(agent_identity_enforcer=mode)
    assert client.post(PATH, json={"texts": ["hello"]}).status_code == 200


def test_an_unknown_mode_is_logged_once_as_an_error_without_its_value(role, caplog):
    identity._reported_modes.clear()
    role(agent_identity_enforcer="Strict-c4n4ry", past_the_file_check=True)
    with caplog.at_level(logging.ERROR, logger=identity.__name__):
        for _ in range(3):
            assert _call().status_code == 200
    lines = [r.getMessage() for r in caplog.records if _MODE_LINE in r.getMessage()]
    assert len(lines) == 1
    assert "policy=default_role" in lines[0]
    assert "c4n4ry" not in caplog.text


def _start(tmp_path, *command, **env):
    names = ("AGENT_IDENTITY_ENFORCER", "STARTUP_SETTINGS_FILE_CHECK")
    clean = {k: v for k, v in os.environ.items() if k not in names}
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return subprocess.run(
        [sys.executable, *command],
        cwd=tmp_path,
        env={**clean, "PYTHONPATH": root, "TELEMETRY_ENABLED": "false", **env},
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_an_unknown_global_mode_stops_the_start(tmp_path):
    result = _start(tmp_path, "-m", "llm_shield_proxy.cli", "--port", "0", AGENT_IDENTITY_ENFORCER="STRICT")
    assert result.returncode == 2, result.stderr
    assert "Setting AGENT_IDENTITY_ENFORCER is not valid: Input should be 'off', 'lenient' or 'strict'" in result.stderr


def test_an_unknown_global_mode_in_config_yaml_stops_the_start(tmp_path):
    (tmp_path / "config.yaml").write_text("AGENT_IDENTITY_ENFORCER: STRICT\n", encoding="utf-8")
    result = _start(tmp_path, "-m", "uvicorn", "llm_shield_proxy.api.main:app", "--port", "0")
    assert result.returncode != 0
    assert "setting AGENT_IDENTITY_ENFORCER is not valid" in result.stderr
