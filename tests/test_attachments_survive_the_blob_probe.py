"""A real attachment in a field no policy claims is forwarded intact.

An encoded attachment in an unclaimed field is a blob: only its first and last 256
characters are inspected (the edge probe), and a blob whose edges carry personal data is
replaced by a fixed marker. The probe ran every detector, the entropy tier included, and
random base64 always looks like a secret to it. So with the defaults (Tier 2 on,
UNMAPPED_BLOB_POLICY=warn) every real image or PDF there was replaced by the marker, with a
CRITICAL audit record. The probe now runs Tier 1 and its decoders only, which do not fire on
random base64, and still finds a value encoded at either edge.
"""

from __future__ import annotations

import base64
import json
import random
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI = "https://api.openai.com"
MARKER = "[UNMAPPED_BLOB_PII_REDACTED]"
MB = 1024 * 1024

client = TestClient(app)


def _random(size: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(size)


def _png(size: int = 3 * MB // 4) -> str:
    """About 1 MB of base64: a PNG signature and random (compressed-looking) bytes."""
    return base64.b64encode(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + _random(size, 1)).decode()


def _pdf(size: int = 3 * MB // 4) -> str:
    return base64.b64encode(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n" + _random(size, 2)).decode()


def _wrapped(value: str, width: int = 76) -> str:
    return "\n".join(value[i : i + width] for i in range(0, len(value), width))


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-blob-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", True)
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", 10 * MB)
    return {"Authorization": f"Bearer {key}"}


def _forward(httpx_mock, vk, blob: str, *, stream: bool = False) -> tuple:
    """(what the provider received under attachment.data, the edge_scan audit values)."""
    body = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Summarise the attached file."}],
        "attachment": {"name": "scan", "data": blob},
        **({"stream": True} if stream else {}),
    }
    httpx_mock.add_response(
        method="POST",
        url=f"{OPENAI}/v1/chat/completions",
        **(
            {"content": b"data: [DONE]\n\n", "headers": {"content-type": "text/event-stream"}}
            if stream
            else {"json": {"choices": []}}
        ),
    )
    with patch("llm_shield_proxy.engines.pii_engine.AuditLogger.log_unmapped_blob") as logged:
        response = client.post("/v1/chat/completions", headers=vk, json=body)
    assert response.status_code == 200, response.text[:300]
    sent = json.loads(httpx_mock.get_requests()[0].content)
    return sent["attachment"]["data"], [call.kwargs["edge_scan"] for call in logged.call_args_list]


@pytest.mark.parametrize("make", [_png, _pdf, lambda: _wrapped(_png()), lambda: _wrapped(_pdf())])
@pytest.mark.parametrize("stream", [False, True])
def test_a_real_attachment_is_forwarded_byte_for_byte(httpx_mock, vk, make, stream):
    blob = make()
    assert len(blob) >= MB

    sent, scans = _forward(httpx_mock, vk, blob, stream=stream)

    assert sent == blob
    assert scans == ["clean"]


def _with_head(prefix: bytes) -> str:
    return base64.b64encode(prefix + _random(64 * 1024, 3)).decode()


def _with_tail(suffix: bytes) -> str:
    raw = _random(64 * 1024, 4) + suffix
    return base64.b64encode(raw).decode()


AWS_KEY = b"AKIA" + b"QZ7XW4R2T9KMB3VD"
CARD = b"4111 1111 1111 1111"


@pytest.mark.parametrize(
    "blob",
    [
        _with_head(b"card " + CARD + b" exp 12/29 "),
        _with_tail(b" card " + CARD),
        _with_head(b"aws_access_key_id=" + AWS_KEY + b"\n"),
        _with_tail(b"\nkey=" + AWS_KEY),
        _with_head(b"contact marta.kowalczyk@example.org "),
    ],
    ids=["card-head", "card-tail", "aws-key-head", "aws-key-tail", "email-head"],
)
@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_a_value_at_either_edge_is_still_caught(httpx_mock, vk, monkeypatch, blob, failure_mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)

    sent, scans = _forward(httpx_mock, vk, blob)

    assert sent == MARKER
    assert scans == ["pii_found"]


def test_the_probe_is_charged_to_the_scan_budget(httpx_mock, vk, monkeypatch):
    """A budget refusal inside the probe refuses the request; it is not taken as a probe failure."""
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 300)
    body = {"model": "gpt-4o", "attachment": {"data": _png(16 * 1024)}}

    response = client.post("/v1/chat/completions", headers=vk, json=body)

    assert response.status_code == 413
    assert response.json()["error"]["type"] == "scan_budget_exceeded"
    assert httpx_mock.get_requests() == []
