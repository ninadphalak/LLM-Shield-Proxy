"""/v1/mcp: an argument that is encoded binary follows UNMAPPED_BLOB_POLICY, text is scanned.

A base64 image, a PDF or a data: URI of one used to be scanned as text, and the entropy tier
replaced it with a key-shaped stand-in: the tool received garbage. What is_binary() proves to
be encoded binary now gets the provider routes' unmapped-blob treatment.
"""

from __future__ import annotations

import base64
import json
import random

import httpx
import pytest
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
# 100 random binary strings, 200 to 5,000 base64 characters.
BLOBS += [base64.b64encode(_RNG.randbytes(_RNG.randint(150, 3750))).decode() for _ in range(100)]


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
    assert len(sent) == len(BLOBS) == 106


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
    record = "Customer record: " + EMAIL + " end"
    b64_text = base64.b64encode(record.encode()).decode()
    short_key = base64.b64encode(_RNG.randbytes(72)).decode()  # 96 characters, key-shaped
    aws_key = "AKIA" + "Z7Q4" + "XW2M" + "PL9K" + "R3TB"
    # Base64-shaped and 164 characters long: is_binary() alone takes it for binary.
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
    assert project_key[8:] not in json.dumps(forwarded)
    for name in arguments:
        assert forwarded[name] != arguments[name], name
    assert records == []
    assert reply["result"] == {"content": [{"type": "text", "text": "ok"}]}


def test_the_roles_blob_policy_applies(mcp, monkeypatch):
    sent, _ = mcp
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")
    monkeypatch.setattr(settings, "_flattened_policies", {"vk-bin": {"UNMAPPED_BLOB_POLICY": "block"}})
    assert _call({"file": BLOBS[0]})["error"]["code"] == -32602
    assert sent == []
