"""/v1/mcp: an argument that is encoded binary follows UNMAPPED_BLOB_POLICY, text is scanned.

A base64 image, a PDF or a data: URI of one used to be scanned as text, and the entropy tier
replaced it with a key-shaped stand-in: the tool received garbage. A blob by the provider
routes' rule (a data: URI of binary, encoded binary past PAYLOAD_MAX_REDACT_STRING_LENGTH),
or bare base64 of a known file, now gets the provider routes' unmapped-blob treatment.
"""

from __future__ import annotations

import base64
import json
import random

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

client = TestClient(app)
UPSTREAM = "http://93.184.216.34/mcp"
HEADERS = {"X-Shield-Virtual-Key": "vk-bin", "X-Shield-Upstream-URL": UPSTREAM}
EMAIL = "jane.doe" + "@example.com"
_RNG = random.Random(20261213)

PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + _RNG.randbytes(2400)
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + _RNG.randbytes(2400)
PDF = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + _RNG.randbytes(2400)
FILES = {"png": (PNG, "image/png"), "jpeg": (JPEG, "image/jpeg"), "pdf": (PDF, "application/pdf")}
BLOBS = [base64.b64encode(data).decode() for data, _ in FILES.values()]
BLOBS += ["data:" + mime + ";base64," + base64.b64encode(data).decode() for data, mime in FILES.values()]
# A PDF that ends in a cross-reference table, as a data: URI (the form the MCP guide advises).
_XREF = "".join(f"{offset:010d} 00000 n \n" for offset in (0, 15, 60, 111, 200)) + "trailer<</Size 5>>\n%%EOF\n"
BLOBS.append("data:application/pdf;base64," + base64.b64encode(PDF + b"\nxref\n0 5\n" + _XREF.encode()).decode())
# 20 data: URIs of random bytes, 200 to 5,000 base64 characters.
BLOBS += [
    "data:application/octet-stream;base64," + base64.b64encode(_RNG.randbytes(_RNG.randint(150, 3750))).decode()
    for _ in range(20)
]
# 10 random binary strings past the 8,192-character ceiling.
BLOBS += [base64.b64encode(_RNG.randbytes(_RNG.randint(6200, 15000))).decode() for _ in range(10)]


class _Resolver(BasePolicyResolver):
    async def resolve_policy(self, virtual_key: str) -> dict:
        return {"allowed_tools": ["upload"], "allowed_resources": ["*"]}


@pytest.fixture
def mcp(monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-bin"}))
    records: list = []
    real = AuditLogger.log_unmapped_blob

    def _record(*args, **kwargs):
        records.append(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(AuditLogger, "log_unmapped_blob", staticmethod(_record))
    sent: list = []

    def _upstream(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content)["params"])
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}]}})

    httpx_mock.add_callback(_upstream, url=UPSTREAM, is_optional=True, is_reusable=True)
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: _Resolver()
    yield sent, records
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _call(arguments: dict) -> dict:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "upload", "arguments": arguments}}
    response = client.post("/v1/mcp", headers=HEADERS, json=body)
    assert response.status_code == 200
    return response.json()


@pytest.mark.parametrize("policy", ["warn", "skip"])
def test_binary_arguments_reach_the_tool_unchanged(mcp, monkeypatch, policy):
    sent, records = mcp
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    for blob in BLOBS:
        records.clear()
        assert "result" in _call({"file": blob, "note": "see attached"})
        assert sent[-1]["arguments"]["file"] == blob
        if policy == "warn":
            assert [r["edge_scan"] for r in records] == ["clean"]
            assert records[0]["json_path"] == "params.arguments.file"
        else:
            assert records == []
    assert len(sent) == len(BLOBS) == 37


def test_binary_argument_is_refused_under_block(mcp, monkeypatch):
    sent, _ = mcp
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    for blob in BLOBS[:6] + BLOBS[-3:]:
        reply = _call({"items": [{"file": blob}]})
        assert reply["error"]["code"] == -32602
        assert "params.arguments.items[0].file" in reply["error"]["message"]
        assert "UNMAPPED_BLOB_POLICY" in reply["error"]["message"]
        assert blob[:40] not in json.dumps(reply)
    assert sent == []
    # Text is not a blob: still scanned and forwarded under block.
    assert "result" in _call({"q": "mail " + EMAIL})
    assert EMAIL not in json.dumps(sent[-1])


@pytest.mark.parametrize("policy", ["warn", "skip"])
def test_text_and_keys_are_still_replaced(mcp, monkeypatch, policy):
    sent, records = mcp
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    # A low ceiling: the 164-character key below is then encoded binary past it, a blob by the
    # provider routes' rule. The MCP route follows that rule: the key goes through
    # UNMAPPED_BLOB_POLICY like an unknown field of a chat request, and under warn and skip
    # it is forwarded as sent. Everything shorter is still text.
    monkeypatch.setattr(settings, "PAYLOAD_MAX_REDACT_STRING_LENGTH", 128)
    record = "Customer record: " + EMAIL + " end"
    b64_text = base64.b64encode(record.encode()).decode()
    short_key = base64.b64encode(_RNG.randbytes(72)).decode()  # 96 characters, key-shaped
    aws_key = "AKIA" + "Z7Q4" + "XW2M" + "PL9K" + "R3TB"
    # Base64-shaped and 164 characters long.
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789-_"
    project_key = "sk-" + "proj-" + "".join(random.Random(policy).choices(alphabet, k=156))
    arguments = {
        "plain": "write to " + EMAIL,
        "b64": b64_text,
        "uri": "data:text/plain;base64," + b64_text,
        "png_named_text": "data:image/png;base64," + b64_text,
        "short": short_key,
        "aws": aws_key,
        "project_key": project_key,
    }
    reply = _call(arguments)
    forwarded = sent[-1]["arguments"]
    assert EMAIL not in json.dumps(forwarded)
    assert forwarded["project_key"] == project_key
    for name in arguments:
        if name != "project_key":
            assert forwarded[name] != arguments[name], name
    assert [r["edge_scan"] for r in records] == (["clean"] if policy == "warn" else [])
    assert reply["result"] == {"content": [{"type": "text", "text": "ok"}]}


def _der(key) -> str:
    der = serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    return base64.b64encode(key.private_bytes(*der)).decode()


@pytest.mark.parametrize("policy", ["warn", "skip"])
def test_base64_shaped_secrets_under_the_ceiling_are_replaced(mcp, monkeypatch, policy):
    """Bare base64 with no file signature, under the ceiling, is text, as on the provider routes."""
    sent, records = mcp
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    key_id = "AKIA" + "Z7Q4" + "XW2M" + "PL9K" + "R3TB"
    arguments = {
        "aws_then_base64": key_id + base64.b64encode(_RNG.randbytes(150)).decode(),
        "rsa_der": _der(rsa.generate_private_key(public_exponent=65537, key_size=2048)),
        "ec_der": _der(ec.generate_private_key(ec.SECP256R1())),
        "random_2000": base64.b64encode(_RNG.randbytes(1500)).decode(),
    }
    _call(arguments)
    forwarded = sent[-1]["arguments"]
    assert key_id not in json.dumps(forwarded)
    for name, value in arguments.items():
        assert forwarded[name] != value, name
    assert records == []


def test_the_roles_blob_settings_apply(mcp, monkeypatch):
    sent, records = mcp
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")
    blob = base64.b64encode(_RNG.randbytes(1500)).decode()
    _call({"file": blob})
    assert sent[-1]["arguments"]["file"] != blob
    monkeypatch.setattr(settings, "_flattened_policies", {"vk-bin": {"PAYLOAD_MAX_REDACT_STRING_LENGTH": 1000}})
    _call({"file": blob})
    assert sent[-1]["arguments"]["file"] == blob
    assert [r["edge_scan"] for r in records] == ["clean"]
    monkeypatch.setattr(settings, "_flattened_policies", {"vk-bin": {"UNMAPPED_BLOB_POLICY": "block"}})
    assert _call({"file": BLOBS[0]})["error"]["code"] == -32602
    assert len(sent) == 2


def _project_key(seed: str) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789-_"
    return "sk-" + "proj-" + "".join(random.Random(seed).choices(alphabet, k=156))


@pytest.mark.parametrize("policy", ["warn", "skip", "block"])
def test_a_key_under_the_default_ceiling_is_replaced_as_text(mcp, monkeypatch, policy):
    sent, records = mcp
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    key = _project_key("default-ceiling")
    assert "result" in _call({"key": key})
    assert key[8:] not in json.dumps(sent[-1])
    assert records == []


@pytest.mark.parametrize("policy", ["warn", "skip"])
def test_a_random_file_with_digits_next_to_a_plus_is_not_scanned_as_text(mcp, monkeypatch, policy):
    """A run of digits before '+' matches a structured pattern, but the string is a blob."""
    sent, records = mcp
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    value = "1" * 20 + "++++" + base64.b64encode(_RNG.randbytes(8001)).decode()
    assert "result" in _call({"file": value})
    forwarded = sent[-1]["arguments"]["file"]
    assert forwarded in (value, "[UNMAPPED_BLOB_PII_REDACTED]")
    assert len(records) == (1 if policy == "warn" else 0)


def test_a_random_file_with_digits_next_to_a_plus_is_refused_under_block(mcp, monkeypatch):
    sent, _ = mcp
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    value = "1" * 20 + "++++" + base64.b64encode(_RNG.randbytes(8001)).decode()
    reply = _call({"file": value})
    assert reply["error"]["code"] == -32602
    assert "params.arguments.file" in reply["error"]["message"]
    assert sent == []
