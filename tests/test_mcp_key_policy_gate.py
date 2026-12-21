"""/v1/mcp runs the per-key policy layer of the provider and guard routes.

Role lookup, the refusal of a key without a role, the role's own settings, the agent
identity check, the request rate limit and the entity-weighted limit, each over HTTP with
a stub MCP server.
"""

from __future__ import annotations

import json
import logging
import time
import types

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security import identity
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id
from llm_shield_proxy.security.rate_limit import blast_radius_limiter, rate_limiter
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

client = TestClient(app)

UPSTREAM_URL = "http://93.184.216.34/mcp"
KEY = "vk-mcp-gate-one"
OTHER_KEY = "vk-mcp-gate-two"


class _Resolver(BasePolicyResolver):
    def __init__(self):
        self.seen: list = []

    async def resolve_policy(self, virtual_key: str) -> dict:
        self.seen.append(virtual_key)
        return {"allowed_tools": ["fetch"]}


@pytest.fixture(autouse=True)
def resolver(monkeypatch):
    stub = _Resolver()
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: stub
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY, OTHER_KEY}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    # The limits a test does not set itself: the shipped values, whatever ran before.
    for name in ("RATE_LIMIT_RPM", "RATE_LIMIT_BURST", "BLAST_RADIUS_BURST_CAPACITY", "BLAST_RADIUS_REPLENISH_RATE_PER_MIN"):
        monkeypatch.setattr(settings, name, type(settings._base).model_fields[name].default)
    monkeypatch.delenv("UPSTREAM_MCP_BASE_URL", raising=False)
    rate_limiter._in_memory_buckets.clear()
    blast_radius_limiter._in_memory_buckets.clear()
    yield stub
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)
    rate_limiter._in_memory_buckets.clear()
    blast_radius_limiter._in_memory_buckets.clear()


def _policies(monkeypatch, mapping):
    monkeypatch.setattr(settings, "_flattened_policies", types.MappingProxyType(mapping))
    monkeypatch.setattr(settings, "_policies_loaded", True)


def _call(arguments=None, req_id=1):
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": "fetch", "arguments": arguments or {"q": "weather"}},
    }


def _post(body=None, key=KEY, **headers):
    sent = {"X-Shield-Upstream-URL": UPSTREAM_URL, **headers}
    if key is not None:
        sent["X-Shield-Virtual-Key"] = key
    return client.post("/v1/mcp", headers=sent, json=_call() if body is None else body)


@pytest.fixture
def upstream(httpx_mock):
    httpx_mock.add_response(
        url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}, is_reusable=True, is_optional=True
    )
    return httpx_mock


# --- role lookup ------------------------------------------------------------------------


def test_without_a_policy_file_a_configured_key_is_served_as_before(upstream):
    r = _post(_call({"q": "weather in Oslo"}))
    assert r.status_code == 200
    assert r.json() == {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
    (sent,) = upstream.get_requests()
    assert json.loads(sent.content) == _call({"q": "weather in Oslo"})


def test_a_key_without_a_role_is_refused_when_policies_are_loaded(upstream, resolver, monkeypatch):
    _policies(monkeypatch, {OTHER_KEY: {"RATE_LIMIT_RPM": 60}})
    r = _post()
    served = _post(key=OTHER_KEY)
    assert r.status_code == 403
    assert r.json() == {"jsonrpc": "2.0", "id": None, "error": {"code": -32003, "message": "Unauthorized virtual key"}}
    assert served.status_code == 200 and "result" in served.json()
    # The refused key reached neither the tool policy lookup nor the MCP server.
    assert resolver.seen == [OTHER_KEY]
    assert len(upstream.get_requests()) == 1


@pytest.mark.parametrize("mapping", [{"default_role": {}}, {get_virtual_key_id(KEY): {}}, {KEY: {}}])
def test_a_default_role_or_a_role_for_the_key_serves_it(upstream, monkeypatch, mapping):
    _policies(monkeypatch, mapping)
    assert "result" in _post().json()


def test_a_key_without_a_role_is_served_under_fail_open(upstream, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    _policies(monkeypatch, {OTHER_KEY: {}})
    assert "result" in _post().json()


def test_an_override_caller_uses_the_default_role(upstream, monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", UPSTREAM_URL)
    _policies(monkeypatch, {KEY: {}})
    assert _post(key=None).status_code == 403
    _policies(monkeypatch, {KEY: {}, "default_role": {}})
    assert "result" in _post(key=None).json()


def test_the_role_settings_apply_and_do_not_reach_the_next_caller(upstream, monkeypatch):
    _policies(monkeypatch, {KEY: {"MAX_PAYLOAD_SIZE_BYTES": 64}, OTHER_KEY: {}})
    assert _post().status_code == 413
    assert _post(key=OTHER_KEY).status_code == 200


# --- agent identity ---------------------------------------------------------------------


@pytest.fixture
def agent(monkeypatch):
    """Headers of an agent whose issuer the proxy trusts, built with real signatures."""
    signer, proof_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())

    async def signing_key(issuer, token):
        return types.SimpleNamespace(key=signer.public_key())

    monkeypatch.setattr(identity, "_get_signing_key", signing_key)
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(proof_key.public_key()))

    def headers(jti, issuer="https://idp.example.com"):
        now = int(time.time())
        claims = {
            "iss": issuer,
            "aud": "https://shield.example.com",
            "sub": "agent-1",
            "exp": now + 60,
            "cnf": {"jkt": identity._get_jwk_thumbprint(jwk)},
        }
        proof = {"htm": "POST", "htu": "http://testserver/v1/mcp", "iat": now, "jti": jti}
        return {
            "Authorization": "Bearer " + jwt.encode(claims, signer, algorithm="ES256"),
            "DPoP": jwt.encode(proof, proof_key, algorithm="ES256", headers={"jwk": jwk, "typ": "dpop+jwt"}),
        }

    return headers


STRICT_ROLE = {
    "agent_identity_enforcer": "strict",
    "allowed_issuers": ["https://idp.example.com"],
    "allowed_audiences": ["https://shield.example.com"],
}


def test_a_role_with_the_identity_check_needs_a_valid_token(upstream, resolver, monkeypatch, agent, caplog):
    _policies(monkeypatch, {KEY: STRICT_ROLE, OTHER_KEY: {}})
    with caplog.at_level(logging.DEBUG):
        missing = _post()
        untrusted = agent("jti-1", issuer="https://other.example.com")
        wrong = _post(**untrusted)
    for refused in (missing, wrong):
        assert refused.status_code == 401
        assert refused.json()["error"]["code"] == -32001
        assert refused.json()["id"] is None
    assert resolver.seen == [] and upstream.get_requests() == []
    assert KEY not in caplog.text and untrusted["DPoP"] not in caplog.text

    assert "result" in _post(**agent("jti-2")).json()
    # Another key's role does not ask for a token.
    assert "result" in _post(key=OTHER_KEY).json()


def test_the_global_identity_check_applies_without_a_policy_file(upstream, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_IDENTITY_ENFORCER", "strict")
    assert _post().status_code == 401
    assert upstream.get_requests() == []


# --- limits -----------------------------------------------------------------------------


def test_the_request_rate_limit_counts_each_request_of_a_key(upstream, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 1)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 2)
    # A batch is one request.
    assert _post([_call(), _call(req_id=2)]).status_code == 200
    assert _post().status_code == 200
    limited = _post()
    assert limited.status_code == 429
    assert limited.headers["Retry-After"] == "1"
    assert limited.json() == {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Rate limit exceeded"}}
    assert len(upstream.get_requests()) == 3
    assert _post(key=OTHER_KEY).status_code == 200


def test_mcp_and_guard_requests_of_a_key_use_one_bucket(upstream, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 1)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 1)
    guard = client.post("/v1/guard/redact", headers={"Authorization": f"Bearer {KEY}"}, json={"texts": ["hello"]})
    assert guard.status_code == 200
    assert _post().status_code == 429


def test_the_entity_weighted_limit_counts_values_in_tool_calls(upstream, monkeypatch):
    monkeypatch.setattr(settings, "BLAST_RADIUS_BURST_CAPACITY", 2)
    monkeypatch.setattr(settings, "BLAST_RADIUS_REPLENISH_RATE_PER_MIN", 1)
    _policies(monkeypatch, {KEY: {"ENABLE_BLAST_RADIUS_LIMITS": True}, OTHER_KEY: {}})
    values = _call({"to": ["ann@corp-one.com", "bob@corp-two.com", "cat@corp-three.com"]})

    records = []
    monkeypatch.setattr(AuditLogger, "log_security_event", lambda **kw: records.append(kw))
    over = _post(values)
    assert over.status_code == 200
    assert over.json() == {
        "jsonrpc": "2.0",
        "id": 1,
        "error": {"code": -32000, "message": "Data exfiltration threshold exceeded."},
    }
    assert upstream.get_requests() == []
    (record,) = records
    assert record["virtual_key_id"] == get_virtual_key_id(KEY)
    assert record["event_type"] == "BLAST_RADIUS_EXCEEDED"
    assert record["details"]["total_entities_detected"] == 3
    assert "corp-one" not in str(record)

    # A call without personal data passes, and a key whose role leaves the limit off too.
    assert "result" in _post().json()
    assert "result" in _post(values, key=OTHER_KEY).json()


def test_an_override_caller_has_one_name_for_both_limits(upstream, monkeypatch):
    """The id the provider and guard routes use for a caller without a key."""
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", True)
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", UPSTREAM_URL)
    call = _call({"to": "ann@corp-one.com"})
    assert "result" in _post(call, key=None).json()
    assert "result" in _post([call], key=None).json()[0]
    assert list(rate_limiter._in_memory_buckets) == ["anonymous"]
    assert list(blast_radius_limiter._in_memory_buckets) == ["anonymous"]


def test_an_override_caller_is_anonymous_in_records_and_profile_lookup(httpx_mock, monkeypatch):
    chat_url = "https://api.openai.com/v1/chat/completions"
    httpx_mock.add_response(url=chat_url, json={"choices": []})
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", True)
    monkeypatch.setattr(settings, "BLAST_RADIUS_BURST_CAPACITY", 1)
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", UPSTREAM_URL)
    records, profiles = [], []
    get_profile = pii_engine.get_profile
    monkeypatch.setattr(AuditLogger, "log_security_event", lambda **kw: records.append(kw))
    monkeypatch.setattr(pii_engine, "get_profile", lambda key_id: profiles.append(key_id) or get_profile(key_id))

    chat = client.post("/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "hi"}]})
    assert chat.status_code == 200
    chat_profiles = set(profiles)
    profiles.clear()

    forbidden = _call()
    forbidden["params"]["name"] = "not_granted"
    assert _post(forbidden, key=None).json()["error"]["code"] == -32003
    assert "error" in _post(_call({"to": ["ann@corp-one.com", "bob@corp-two.com"]}), key=None).json()
    assert [(r["event_type"], r["virtual_key_id"]) for r in records] == [
        ("mcp_tool_forbidden", "anonymous"),
        ("BLAST_RADIUS_EXCEEDED", "anonymous"),
    ]
    assert set(profiles) == chat_profiles == {"anonymous"}


def test_a_configured_key_keeps_its_fingerprint_in_records(monkeypatch):
    records = []
    monkeypatch.setattr(AuditLogger, "log_security_event", lambda **kw: records.append(kw))
    forbidden = _call()
    forbidden["params"]["name"] = "not_granted"
    _post(forbidden)
    assert [r["virtual_key_id"] for r in records] == [get_virtual_key_id(KEY)]
