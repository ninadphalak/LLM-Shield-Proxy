"""An audit record describes the request it was written for.

`entity_breakdown` and `total_entities_redacted` hold the values replaced in that request, not
the running total of its session, and `applied_role_name` holds the name of the role from the
policies file. HTTP in, stub provider out; the records are read from the durable audit file.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from typing import Any, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.observability.audit import AuditLogger, get_audit_public_key_info
from tests.fake_redis import FakeRedisServer

ANA = "ana.lopez@example.com"
BO = "bo.berg@example.org"
SSN = "536-22-8147"
MAPPED, OTHER_MAPPED, UNMAPPED = "vk-mapped-key", "vk-other-key", "vk-unmapped-key"
client = TestClient(app)


@pytest.fixture(autouse=True)
def audit_file(tmp_path, monkeypatch):
    """The durable audit file, and the keys and provider key a test calls with."""
    names = ("_durability", "_durable_sink", "_last_hash", "_sequence", "_chain_id", "_recovered")
    AuditLogger.wait_for_pending_output(5)  # records of earlier tests go to their own chain
    saved = {name: getattr(AuditLogger, name) for name in names}
    AuditLogger._sequence, AuditLogger._chain_id = 0, str(uuid.uuid4())
    AuditLogger.configure_durability("required", str(tmp_path / "audit.jsonl"), fsync=False)
    AuditLogger.log_startup_event()
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({MAPPED, OTHER_MAPPED, UNMAPPED}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-key")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    try:
        yield tmp_path / "audit.jsonl"
    finally:
        deadline = time.monotonic() + 3
        while AuditLogger._log_queue.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.01)
        for name, value in saved.items():
            setattr(AuditLogger, name, value)
        request_policy_ctx.set({})


def _records(audit_file, event: str = "PII_REDACTION_EVENT") -> List[Dict[str, Any]]:
    rows = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    return [row for row in rows if row["event"] == event]


def _counted(entity_type: str = "EMAIL") -> float:
    return REGISTRY.get_sample_value("llm_shield_pii_redacted_total", {"entity_type": entity_type}) or 0.0


def _echo(httpx_mock) -> None:
    """A provider that repeats the last user message, as JSON or as a stream."""

    def answer(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert ANA not in request.content.decode() and BO not in request.content.decode()
        if "messages" not in body:
            return httpx.Response(200, json=body)
        text = body["messages"][-1]["content"]
        if request.url.path.endswith("/messages"):
            if body.get("stream"):
                event = {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}
                raw = f"event: content_block_delta\ndata: {json.dumps(event)}\n\n"
                return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=raw)
            return httpx.Response(200, json={"type": "message", "role": "assistant", "content": [{"type": "text", "text": text}]})
        if body.get("stream"):
            raw = f"data: {json.dumps({'choices': [{'index': 0, 'delta': {'content': text}}]})}\n\ndata: [DONE]\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=raw)
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": text}}]})

    httpx_mock.add_callback(answer, method="POST", is_reusable=True)


def _ask(text: Any, path: str = "/v1/chat/completions", key: str = MAPPED, session: Any = None, stream: bool = False, **headers):
    messages = text if isinstance(text, list) else [{"role": "user", "content": text}]
    body: Dict[str, Any] = {"model": "m", "max_tokens": 9, "messages": messages}
    if stream:
        body["stream"] = True
    sent = {"Authorization": f"Bearer {key}", **{name.replace("_", "-"): value for name, value in headers.items()}}
    if session:
        sent["X-Session-ID"] = session
    response = client.post(path, headers=sent, json=body)
    assert response.status_code == 200, response.text
    return response


def _said(reply: httpx.Response, stream: bool) -> str:
    """The reply's text. A stream may hold back the start of a stand-in, so its pieces are joined."""
    if not stream:
        body = reply.json()
        return body["content"][0]["text"] if "content" in body else body["choices"][0]["message"]["content"]
    events = [json.loads(line[6:]) for line in reply.text.splitlines() if line.startswith("data: {")]
    deltas = [event["delta"] if "delta" in event else event["choices"][0]["delta"] for event in events]
    return "".join(delta.get("text") or delta.get("content") or "" for delta in deltas)


@pytest.fixture(params=["memory", "redis"])
def store(request, monkeypatch):
    from llm_shield_proxy.api import main
    from llm_shield_proxy.engines.vault import RedisVaultStore

    if request.param == "redis":
        server = FakeRedisServer()
        redis_store = RedisVaultStore("redis://fake")
        redis_store._sync_client = server.sync_client()  # type: ignore[assignment]
        redis_store._async_client = server.async_client()  # type: ignore[assignment]
        monkeypatch.setattr(main, "vault_store", redis_store)


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "stream"])
@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/messages"])
@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG", "SCRUB"])
def test_a_later_request_without_personal_data_counts_zero(httpx_mock, audit_file, store, path, stream, mode):
    _echo(httpx_mock)
    session, before = uuid.uuid4().hex, _counted()
    for text in (f"mail {ANA}", "just text", "more text", "the last text"):
        reply = _ask(text, path, session=session, stream=stream, X_Shield_Masking_Mode=mode)
        assert mode == "SCRUB" or _said(reply, stream) == text
    records = _records(audit_file)
    assert [r["total_entities_redacted"] for r in records] == [1, 0, 0, 0]
    assert [r["entity_breakdown"] for r in records] == [{"EMAIL": 1}, {}, {}, {}]
    assert _counted() - before == 1


def test_a_value_an_earlier_request_stored_counts_where_it_is_replaced_again(httpx_mock, audit_file, store):
    _echo(httpx_mock)
    session, before = uuid.uuid4().hex, _counted()
    first = [{"role": "user", "content": f"mail {ANA}, I mean {ANA}"}]
    history = [*first, {"role": "assistant", "content": "done"}, {"role": "user", "content": f"now {BO}, id {SSN}"}]
    _ask(first, session=session)
    _ask(history, session=session)
    _ask(f"again {ANA}", session=session)
    # Once per request, however often the request repeats it.
    assert [r["entity_breakdown"] for r in _records(audit_file)] == [{"EMAIL": 1}, {"EMAIL": 2, "SSN": 1}, {"EMAIL": 1}]
    assert _counted() - before == 4


@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG", "SCRUB", "HMAC", "STATELESS_CRYPTO"])
def test_a_request_counts_the_same_with_a_session_and_without_one(httpx_mock, audit_file, monkeypatch, mode):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-" + "test-secret")
    _echo(httpx_mock)
    session = uuid.uuid4().hex
    turns = [f"mail {ANA}", f"mail {ANA} and {BO}", "nothing here", f"{BO}, {SSN}"]
    for text in turns:
        _ask(text, X_Shield_Masking_Mode=mode)
    for text in turns:
        _ask(text, session=session, X_Shield_Masking_Mode=mode)
    counts = [r["entity_breakdown"] for r in _records(audit_file)]
    assert counts[:4] == [{"EMAIL": 1}, {"EMAIL": 2}, {}, {"EMAIL": 1, "SSN": 1}]
    assert counts[4:] == counts[:4]


def test_values_answered_from_the_scan_cache_are_counted(httpx_mock, audit_file, monkeypatch):
    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", True)
    _echo(httpx_mock)
    session = uuid.uuid4().hex
    history = [{"role": "user", "content": f"a longer message that names {ANA} once"}]
    for question in ("one?", "two?", "three?"):
        history = [*history, {"role": "user", "content": question}]
        _ask(history, session=session)
    assert [r["entity_breakdown"] for r in _records(audit_file)] == [{"EMAIL": 1}] * 3


def test_values_the_reply_scan_replaces_are_not_counted_for_a_request(httpx_mock, audit_file, monkeypatch):
    """The model writes an address of its own. Neither that record nor the next one counts it."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    reply = {"choices": [{"message": {"role": "assistant", "content": "ask invented.person@example.net"}}]}
    httpx_mock.add_response(method="POST", json=reply, is_reusable=True)
    session = uuid.uuid4().hex
    for _ in range(2):
        assert "invented.person" not in _ask("who can help?", session=session).text
    assert [r["entity_breakdown"] for r in _records(audit_file)] == [{}, {}]


def test_a_json_rpc_body_counts_the_values_it_had_replaced(httpx_mock, audit_file):
    _echo(httpx_mock)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"to": [ANA, BO], "cc": ANA, "note": "plain"}}
    response = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {MAPPED}"}, json=body)
    assert response.status_code == 200, response.text
    assert [r["entity_breakdown"] for r in _records(audit_file)] == [{"EMAIL": 2}]


def test_a_provider_error_records_the_counts_of_its_own_request(httpx_mock, audit_file):
    httpx_mock.add_response(method="POST", status_code=400, json={"error": {"message": "no"}}, is_reusable=True)
    session = uuid.uuid4().hex
    for stream in (False, True):
        for text in (f"mail {ANA}", "just text"):
            response = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {MAPPED}", "X-Session-ID": session},
                json={"model": "m", "stream": stream, "messages": [{"role": "user", "content": text}]},
            )
            assert response.status_code == 400
    records = _records(audit_file)
    assert [(r["status_code"], r["total_entities_redacted"]) for r in records] == [(400, 1), (400, 0)] * 2


# --- the role's name ----------------------------------------------------------------------


def _policies(tmp_path, monkeypatch, text: str) -> None:
    path = tmp_path / "policies.yaml"
    path.write_text(text, encoding="utf-8")
    for name in ("_flattened_policies", "_policy_role_names", "_policies_loaded", "_policies_mtime", "_policies_path",
                 "_policies_digest", "_policies_problem"):
        monkeypatch.setattr(settings, name, getattr(settings, name))
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(path))
    settings.reload_policies(force=True)
    assert settings._policies_loaded


def _fingerprint(key: str) -> str:
    from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id

    return get_virtual_key_id(key)


ROLES = """
roles:
  role_data_scientist: {ENABLE_FINOPS_METERING: false}
  Team 7 (read only): {ENABLE_FINOPS_METERING: false}
  spare: {ENABLE_FINOPS_METERING: false}
virtual_keys:
  %s: role_data_scientist
  %s: Team 7 (read only)
"""


def test_the_record_names_the_role_and_keeps_the_fingerprint(httpx_mock, audit_file, tmp_path, monkeypatch):
    """A key listed as it is, a key listed by its fingerprint, and an unlisted key with a default role."""
    _policies(tmp_path, monkeypatch, ROLES % (MAPPED, _fingerprint(OTHER_MAPPED)) + "default_role: spare\n")
    _echo(httpx_mock)
    for key in (MAPPED, OTHER_MAPPED, UNMAPPED):
        _ask("hello", key=key)
    assert [(r["applied_role_name"], r["virtual_key_id"]) for r in _records(audit_file)] == [
        ("role_data_scientist", _fingerprint(MAPPED)),
        ("Team 7 (read only)", _fingerprint(OTHER_MAPPED)),
        ("default_role", _fingerprint(UNMAPPED)),
    ]


def test_an_unlisted_key_without_a_default_role_has_the_global_settings(httpx_mock, audit_file, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    _policies(tmp_path, monkeypatch, ROLES % (MAPPED, OTHER_MAPPED))
    _echo(httpx_mock)
    _ask("hello", key=UNMAPPED)
    assert [r["applied_role_name"] for r in _records(audit_file)] == ["global_env"]


def test_other_routes_name_the_same_role(httpx_mock, audit_file, tmp_path, monkeypatch):
    _policies(tmp_path, monkeypatch, ROLES % (MAPPED, OTHER_MAPPED))
    httpx_mock.add_response(method="GET", json={"data": []})
    headers = {"Authorization": f"Bearer {MAPPED}"}
    assert client.get("/v1/models", headers=headers).status_code == 200
    redact = client.post("/v1/guard/redact", headers={**headers, "X-Session-ID": "roles-1"}, json={"texts": [ANA]})
    assert redact.status_code == 200
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    client.post("/v1/mcp", headers={**headers, "X-Shield-Upstream-URL": "http://127.0.0.1:1/mcp"}, json=call)
    assert [r["applied_role_name"] for r in _records(audit_file, "PROXY_TRAFFIC_EVENT")] == ["role_data_scientist"]
    assert [r["applied_role_name"] for r in _records(audit_file)] == ["role_data_scientist"]
    refused = _records(audit_file, "mcp_egress_policy_violation")
    assert [r["details"]["applied_role_name"] for r in refused] == ["role_data_scientist"]


@pytest.mark.parametrize("name", [MAPPED, OTHER_MAPPED, f"role-for-{OTHER_MAPPED}", "ana.lopez@example.com", "sk-proj-" + "Zq8" * 14, "x" * 129])
def test_a_name_that_is_a_key_or_personal_data_is_not_written(httpx_mock, audit_file, tmp_path, monkeypatch, name):
    """An operator can give a role any name, a key's own text too. The fingerprint is written then."""
    _policies(tmp_path, monkeypatch, f"roles:\n  {name}: {{}}\nvirtual_keys:\n  {MAPPED}: {name}\n")
    _echo(httpx_mock)
    _ask("hello")
    assert [r["applied_role_name"] for r in _records(audit_file)] == [_fingerprint(MAPPED)]
    assert name not in audit_file.read_text(encoding="utf-8")


def test_a_reload_changes_the_name_and_a_role_can_set_its_own(httpx_mock, audit_file, tmp_path, monkeypatch):
    _policies(tmp_path, monkeypatch, f"roles:\n  first: {{}}\nvirtual_keys:\n  {MAPPED}: first\n")
    _echo(httpx_mock)
    _ask("hello")
    (tmp_path / "policies.yaml").write_text(
        f"roles:\n  second: {{role_name: analysts}}\nvirtual_keys:\n  {MAPPED}: second\n", encoding="utf-8"
    )
    settings.reload_policies()
    _ask("hello")
    assert [r["applied_role_name"] for r in _records(audit_file)] == ["first", "analysts"]


def test_a_name_from_another_load_of_the_file_is_not_used(httpx_mock, audit_file, tmp_path, monkeypatch):
    """The key's role and the names are read from two maps. When they are not of one load, no name is certain."""
    _policies(tmp_path, monkeypatch, ROLES % (MAPPED, OTHER_MAPPED))
    monkeypatch.setattr(settings, "_flattened_policies", {MAPPED: {"ENABLE_BLAST_RADIUS_LIMITS": False}})
    _echo(httpx_mock)
    _ask("hello")
    assert [r["applied_role_name"] for r in _records(audit_file)] == [_fingerprint(MAPPED)]


@pytest.mark.parametrize("own_name, written", [
    ("tool-readers", "tool-readers"), ("ana.lopez@example.com", None), (f"team {OTHER_MAPPED}", None),
    (["x"], None), (None, "role_data_scientist"), ("", "role_data_scientist")])
def test_a_name_from_the_tool_policy_follows_the_same_rule(audit_file, tmp_path, monkeypatch, own_name, written):
    from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver

    class Resolver:
        async def resolve_policy(self, _key: str) -> Dict[str, Any]:
            return {"allowed_tools": ["search"], "role_name": own_name}

    _policies(tmp_path, monkeypatch, ROLES % (MAPPED, OTHER_MAPPED))
    monkeypatch.setitem(app.dependency_overrides, get_mcp_policy_resolver, Resolver)
    headers = {"Authorization": f"Bearer {MAPPED}", "X-Shield-Upstream-URL": "http://127.0.0.1:1/mcp"}
    client.post("/v1/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    (record,) = _records(audit_file, "mcp_egress_policy_violation")
    assert record["details"]["applied_role_name"] == (written or _fingerprint(MAPPED))


# --- the chain ----------------------------------------------------------------------------


def test_the_records_verify_and_hold_no_value(httpx_mock, audit_file, tmp_path, monkeypatch, capsys):
    from llm_shield_proxy.cli import audit_verify_main

    _policies(tmp_path, monkeypatch, ROLES % (MAPPED, OTHER_MAPPED))
    _echo(httpx_mock)
    session = uuid.uuid4().hex
    for text in (f"mail {ANA}", "just text", f"mail {BO}, id {SSN}"):
        _ask(text, session=session)
    public_key = tmp_path / "key.pem"
    public_key.write_text(get_audit_public_key_info()["public_key_pem"], encoding="utf-8")
    assert audit_verify_main(["--audit-log", str(audit_file), "--pubkey-file", str(public_key)]) == 0
    assert "Invalid signatures: 0" in capsys.readouterr().out
    text = audit_file.read_text(encoding="utf-8")
    for value in (ANA, BO, SSN, MAPPED, OTHER_MAPPED, hashlib.sha256(ANA.encode()).hexdigest()):
        assert value not in text
