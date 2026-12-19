"""An encoded '/' in the request path (%2F) stays encoded on the way to the provider.

A Bedrock model ID can be an ARN (arn:aws:bedrock:...:inference-profile/us.anthropic...).
The AWS SDKs send its '/' as %2F. The ASGI server decodes the path, so without care the
ARN reached Bedrock as two path segments and the request failed. The safety checks still
run on the decoded path, so an encoded dot segment is refused as before.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import UnsafeUpstreamPath, app, build_target_url, upstream_wire_path
from llm_shield_proxy.core.config import settings

client = TestClient(app)

PROFILE_ARN = "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0"
ENCODED = PROFILE_ARN.replace("/", "%2F")
VIRTUAL_KEY = "vk-" + "encoded-slash-test-1"
PROVIDER_KEY = "ABSK" + "ZW5jb2RlZC1zbGFzaC10ZXN0LWtleS0x"


def test_only_an_encoded_slash_is_restored():
    raw = f"/model/{ENCODED}/converse".encode()
    decoded = f"model/{PROFILE_ARN}/converse"
    assert upstream_wire_path(raw, decoded) == f"model/{ENCODED}/converse"
    # Nothing to restore: the old behaviour, unchanged.
    assert upstream_wire_path(b"/v1/chat/completions", "v1/chat/completions") is None
    assert upstream_wire_path(b"/model/a-v2%3A0/converse", "model/a-v2:0/converse") is None
    # A raw path that does not decode to the routed path is not used.
    assert upstream_wire_path(b"/other%2Fpath", "model/x") is None
    assert upstream_wire_path(None, "model/x") is None


def test_the_target_keeps_the_arn_in_one_segment():
    decoded = f"model/{PROFILE_ARN}/converse"
    wire = upstream_wire_path(f"/model/{ENCODED}/converse".encode(), decoded)
    url = build_target_url("https://bedrock-runtime.us-east-1.amazonaws.com", decoded, wire)
    assert url == f"https://bedrock-runtime.us-east-1.amazonaws.com/model/{ENCODED}/converse"


@pytest.mark.parametrize("raw", ["/model/..%2F..%2Fadmin/converse", "/v1/..%2Fadmin"])
def test_an_encoded_dot_segment_is_still_refused(raw):
    from urllib.parse import unquote

    decoded = unquote(raw).lstrip("/")
    wire = upstream_wire_path(raw.encode(), decoded)
    with pytest.raises(UnsafeUpstreamPath):
        build_target_url("https://api.example.com/base", decoded, wire)


def test_bedrock_with_an_api_key_gets_the_arn_in_one_segment(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://bedrock-runtime.us-east-1.amazonaws.com")
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", PROVIDER_KEY)
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", VIRTUAL_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))
    httpx_mock.add_response(method="POST", json={
        "output": {"message": {"role": "assistant", "content": [{"text": "ok"}]}},
        "stopReason": "end_turn", "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2}})

    response = client.post(f"/model/{ENCODED}/converse", headers={"authorization": f"Bearer {VIRTUAL_KEY}"},
                           json={"messages": [{"role": "user", "content": [{"text": "hi"}]}]})

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert sent.url.raw_path.decode() == f"/model/{ENCODED}/converse"


def test_a_redacted_path_with_an_encoded_slash_goes_out_redacted(httpx_mock, monkeypatch):
    """The path scan's redaction wins: the raw path is not put back once the scan changed it."""
    email = "jane.doe@example.com"
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.example.com")
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", PROVIDER_KEY)
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", VIRTUAL_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))
    httpx_mock.add_response(method="GET", json={"ok": True})

    response = client.get(f"/v1/a%2Fb/{email}", headers={"authorization": f"Bearer {VIRTUAL_KEY}"})

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert email not in sent.url.raw_path.decode() and email not in str(sent.url)
