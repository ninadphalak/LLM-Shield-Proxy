"""Envoy ext_proc: a blob refused by UNMAPPED_BLOB_POLICY=block is answered to the client.

The HTTP route answers 413 and sends nothing to the provider. The body phase used to send the
provider an error body (`{"error": "Internal Shield Processing Error"}`) in its place.
"""

from __future__ import annotations

import asyncio
import base64
import json
import random

import betterproto
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.ext_proc_pb import HttpBody, ProcessingRequest
from llm_shield_proxy.api.grpc_service import ExtProcService
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

BLOB = "data:image/png;base64," + base64.b64encode(b"\x89PNG\r\n\x1a\n" + random.Random(7).randbytes(3000)).decode()
BODY = {"model": "m", "messages": [{"role": "user", "content": "describe it"}], "vendor_extra": BLOB}


class _Stream:
    def __init__(self, requests):
        self.requests = list(requests)
        self.responses = []

    async def recv_message(self):
        return self.requests.pop(0) if self.requests else None

    async def send_message(self, response):
        self.responses.append(response)


def _body_phase(payload: object) -> list:
    stream = _Stream([ProcessingRequest(request_body=HttpBody(body=json.dumps(payload).encode(), end_of_stream=True))])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]
    return [betterproto.which_one_of(response, "response") for response in stream.responses]


def test_block_answers_413_and_sends_nothing_upstream(monkeypatch):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    [(phase, immediate)] = _body_phase(BODY)
    assert phase == "immediate_response"
    assert immediate.status.code == 413
    error = json.loads(immediate.body)["error"]
    assert error["type"] == "unmapped_blob"
    assert "vendor_extra" in error["message"]
    assert BLOB[30:80] not in immediate.body.decode()


@pytest.mark.parametrize("payload", [BODY, [{"role": "user", "content": "describe it", "att": BLOB}]], ids=["object", "list"])
def test_the_413_body_is_the_http_routes(monkeypatch, httpx_mock, payload):
    """Same JSON as /v1/chat/completions: with the payload_skip_keys hint for an object root only."""
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-ext"}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", False)
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", True)
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "sk-" + "test" * 8, raising=False)
    [(_, immediate)] = _body_phase(payload)
    response = TestClient(app).post(
        "/v1/chat/completions",
        content=json.dumps(payload).encode(),
        headers={"content-type": "application/json", "authorization": "Bearer vk-ext"},
    )
    assert response.status_code == immediate.status.code == 413, response.text
    assert json.loads(immediate.body) == response.json()
    assert ("payload_skip_keys" in immediate.body.decode()) == isinstance(payload, dict)
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("policy", ["warn", "skip"])
def test_warn_and_skip_forward_the_blob(monkeypatch, policy):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    [(phase, body)] = _body_phase(BODY)
    assert phase == "request_body"
    assert json.loads(body.response.body_mutation.body)["vendor_extra"] == BLOB


def test_a_body_without_a_blob_is_scanned_as_before(monkeypatch):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    email = "jane.doe" + "@example.com"
    [(phase, body)] = _body_phase({"model": "m", "messages": [{"role": "user", "content": "mail " + email}]})
    assert phase == "request_body"
    assert email not in body.response.body_mutation.body.decode()
