"""The identity enforcer logs the error type and a fixed reason, never a value.

A PyJWT or PyJWKClient exception message can carry the JWKS URL, a token fragment or a
claim value. The enforcer used to write str(e) to the warning log. These tests drive
every failure path with a JWKS URL that holds a path secret and tokens whose claims hold
an email address, then check the log has the reason and the type but none of the values.
No network is used: PyJWKClient.fetch_data is replaced.
"""

from __future__ import annotations

import json
import logging
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from jwt.algorithms import RSAAlgorithm

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security import identity
from llm_shield_proxy.security.identity import _get_jwk_thumbprint, verify_agent_identity

PATH_SECRET = "tenant-secret-9f3a1c"
ISSUER = f"https://idp.example/{PATH_SECRET}"
JWKS_URL = f"{ISSUER}/.well-known/jwks.json"
EMAIL = "jane.doe@example.com"
AUDIENCE = "https://my-api"
URL = "https://my-api/v1/chat"

_ISSUER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_DPOP_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_DPOP_JWK = json.loads(RSAAlgorithm.to_jwk(_DPOP_KEY.public_key()))
_JWKS = {"keys": [{**json.loads(RSAAlgorithm.to_jwk(_ISSUER_KEY.public_key())), "kid": "k1", "use": "sig"}]}


class _Request:
    def __init__(self, headers, method="POST", url=URL):
        self.headers = headers
        self.method = method

        class _Url(str):
            path = "/v1/chat"

            def replace(self, *args, **kwargs):
                return self

        self.url = _Url(url)

        class _State:
            agent_identity_claim = None

        self.state = _State()


def _access_token(key=_ISSUER_KEY, **overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": EMAIL,
        "exp": now + 300,
        "cnf": {"jkt": _get_jwk_thumbprint(_DPOP_JWK)},
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})


def _dpop(htm="POST", htu=URL, iat=None, jti="jti-1", extra=None):
    claims = {"htm": htm, "htu": htu, "iat": int(time.time()) if iat is None else iat, "jti": jti}
    claims.update(extra or {})
    return jwt.encode(claims, _DPOP_KEY, algorithm="RS256", headers={"jwk": _DPOP_JWK})


@pytest.fixture(autouse=True)
def _setup(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_IDENTITY_ENFORCER", "strict")
    monkeypatch.setattr(settings, "ALLOWED_ISSUERS", [ISSUER])
    monkeypatch.setattr(settings, "ALLOWED_AUDIENCES", [AUDIENCE])
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "")
    identity._jwks_clients.clear()
    identity._dpop_replay_cache.clear()

    # PyJWT's HTTP entry point differs between versions (urlopen in 2.13, an opener in
    # 2.15), so the fake sits on PyJWKClient.fetch_data, which every version calls.
    def _fetch_data(self):
        return _JWKS

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", _fetch_data)


async def _blocked(caplog, token, dpop, method="POST"):
    caplog.set_level(logging.DEBUG)
    req = _Request({"Authorization": f"Bearer {token}", "DPoP": dpop}, method=method)
    with pytest.raises(HTTPException) as exc:
        await verify_agent_identity(req)
    assert exc.value.status_code == 401
    return caplog.text


def _assert_clean(text, token, dpop):
    for secret in (PATH_SECRET, JWKS_URL, "idp.example", EMAIL, token, token.split(".")[1], dpop):
        assert secret not in text


@pytest.mark.asyncio
async def test_jwks_fetch_failure_logs_reason_not_url(monkeypatch, caplog):
    def _boom(self):
        # What PyJWKClient raises when the fetch fails; its message quotes the URL.
        raise jwt.PyJWKClientConnectionError(f'Fail to fetch data from the url, err: "{JWKS_URL}"')

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", _boom)
    token, dpop = _access_token(), _dpop()
    text = await _blocked(caplog, token, dpop)
    assert "JWKS fetch failed" in text
    assert "PyJWKClientConnectionError" in text
    _assert_clean(text, token, dpop)


@pytest.mark.asyncio
async def test_expired_access_token_logs_reason(caplog):
    token, dpop = _access_token(exp=int(time.time()) - 600), _dpop()
    text = await _blocked(caplog, token, dpop)
    assert "access token expired" in text
    assert "ExpiredSignatureError" in text
    _assert_clean(text, token, dpop)


@pytest.mark.asyncio
async def test_bad_signature_logs_reason(caplog):
    token, dpop = _access_token(key=_OTHER_KEY), _dpop()
    text = await _blocked(caplog, token, dpop)
    assert "access token signature invalid" in text
    assert "InvalidSignatureError" in text
    _assert_clean(text, token, dpop)


@pytest.mark.asyncio
async def test_missing_required_claim_logs_reason(caplog):
    token, dpop = _access_token(exp=None), _dpop()
    text = await _blocked(caplog, token, dpop)
    assert "required claim missing" in text
    assert "MissingRequiredClaimError" in text
    _assert_clean(text, token, dpop)


@pytest.mark.asyncio
async def test_malformed_token_logs_reason(caplog):
    import base64

    payload = base64.urlsafe_b64encode(f"not json {EMAIL}".encode()).rstrip(b"=").decode()
    token = f"eyJhbGciOiJSUzI1NiJ9.{payload}.c2ln"
    dpop = _dpop()
    text = await _blocked(caplog, token, dpop)
    assert "token malformed" in text
    assert "DecodeError" in text
    _assert_clean(text, token, dpop)


@pytest.mark.asyncio
async def test_unauthorized_issuer_and_audience_log_fixed_reasons(monkeypatch, caplog):
    token, dpop = _access_token(iss=f"https://evil.example/{PATH_SECRET}"), _dpop()
    text = await _blocked(caplog, token, dpop)
    assert "issuer not allowed" in text
    _assert_clean(text, token, dpop)
    caplog.clear()
    token = _access_token(aud=f"https://other.example/{EMAIL}")
    text = await _blocked(caplog, token, dpop)
    assert "audience not allowed" in text
    _assert_clean(text, token, dpop)


@pytest.mark.asyncio
async def test_expired_dpop_proof_is_told_apart_from_expired_token(caplog):
    token, dpop = _access_token(), _dpop(iat=int(time.time()) - 3600, extra={"exp": int(time.time()) - 1800})
    text = await _blocked(caplog, token, dpop)
    assert "DPoP proof expired" in text
    _assert_clean(text, token, dpop)


@pytest.mark.asyncio
async def test_dpop_replay_logs_reason(caplog):
    token, dpop = _access_token(), _dpop(jti=f"jti-{EMAIL}")
    await verify_agent_identity(_Request({"Authorization": f"Bearer {token}", "DPoP": dpop}))
    text = await _blocked(caplog, token, dpop)
    assert "DPoP proof replayed" in text
    _assert_clean(text, token, dpop)
    assert "jti-" not in text


@pytest.mark.asyncio
async def test_dpop_htm_and_htu_mismatch_strict_log_reason(caplog):
    token = _access_token()
    dpop = _dpop(htm="GET", jti="a")
    text = await _blocked(caplog, token, dpop)
    assert "DPoP htm mismatch" in text
    _assert_clean(text, token, dpop)
    caplog.clear()
    dpop = _dpop(htu=f"https://my-api/{EMAIL}", jti="b")
    text = await _blocked(caplog, token, dpop)
    assert "DPoP htu mismatch" in text
    _assert_clean(text, token, dpop)


@pytest.mark.asyncio
async def test_lenient_dpop_warning_logs_reason_only(monkeypatch, caplog):
    monkeypatch.setattr(settings, "AGENT_IDENTITY_ENFORCER", "lenient")
    caplog.set_level(logging.DEBUG)
    token, dpop = _access_token(), _dpop(htu=f"https://my-api/{EMAIL}")
    req = _Request({"Authorization": f"Bearer {token}", "DPoP": dpop})
    await verify_agent_identity(req)
    assert "DPoP htu mismatch" in caplog.text
    assert "lenient" in caplog.text
    _assert_clean(caplog.text, token, dpop)
    assert req.state.dpop_warning == "DPoP htu mismatch"


@pytest.mark.asyncio
async def test_valid_request_unchanged_and_quiet(caplog):
    caplog.set_level(logging.DEBUG)
    token, dpop = _access_token(), _dpop()
    req = _Request({"Authorization": f"Bearer {token}", "DPoP": dpop})
    await verify_agent_identity(req)
    assert req.state.agent_identity_claim == EMAIL
    assert "blocked request" not in caplog.text


@pytest.mark.asyncio
async def test_client_chosen_kid_never_logged(caplog):
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": "a", "exp": now + 300}
    kid = f"kid-{EMAIL}"
    token = jwt.encode(claims, _ISSUER_KEY, algorithm="RS256", headers={"kid": kid})
    dpop = _dpop()
    text = await _blocked(caplog, token, dpop)
    assert "signing key lookup failed" in text
    assert "PyJWKClientError" in text
    assert kid not in text and EMAIL not in text
    _assert_clean(text, token, dpop)


@pytest.mark.asyncio
async def test_dpop_jwk_without_kty_never_logged(caplog):
    token = _access_token()
    bad_jwk = {"note": EMAIL, "n": "abc"}
    dpop = jwt.encode(
        {"htm": "POST", "htu": URL, "iat": int(time.time()), "jti": "z"},
        _DPOP_KEY,
        algorithm="RS256",
        headers={"jwk": bad_jwk},
    )
    text = await _blocked(caplog, token, dpop)
    assert "DPoP key invalid" in text
    assert "InvalidKeyError" in text
    assert EMAIL not in text and "kty" not in text
    _assert_clean(text, token, dpop)


@pytest.mark.parametrize(
    ("exc", "stage", "reason"),
    [
        (jwt.PyJWKSetError(f"x {EMAIL}"), "access_token", "JWKS invalid"),
        (jwt.InvalidKeyError(f"x {EMAIL}"), "access_token", "signing key invalid"),
        (jwt.InvalidKeyError(f"x {EMAIL}"), "dpop", "DPoP key invalid"),
        (jwt.InvalidIssuedAtError(f"x {EMAIL}"), "access_token", "issued-at invalid"),
        (jwt.InvalidIssuedAtError(f"x {EMAIL}"), "dpop", "issued-at invalid"),
        (jwt.PyJWKClientError(f"x {EMAIL}"), "access_token", "signing key lookup failed"),
        (ValueError(EMAIL), "dpop", "unexpected error"),
    ],
)
def test_failure_reason_mapping_is_fixed(exc, stage, reason):
    assert identity._failure_reason(exc, stage) == reason
