"""A provider's error body reaches the client with every member the provider sent.

Before, the proxy passed on the status, the message, the type, the code and the param, and
dropped the rest: OpenRouter's `error.metadata`, Google's `error.details`, Anthropic's
`request_id`. The added members are cleaned like the message: the credentials the proxy sent
are removed and personal data is redacted. A stand-in in an error is never restored.
"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import main as main_module
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine

client = TestClient(app)
CHAT = "/v1/chat/completions"
CLIENT_KEY = "sk-proj-mock-key-0123456789abcdef"
EMAIL = "jane.doe@acme-widgets.com"
OPENROUTER = {
    "error": {
        "code": 429,
        "message": "Provider returned error",
        "metadata": {
            "error_type": "rate_limit_exceeded",
            "provider_name": "Google AI Studio",
            "raw": '{"error": {"code": 429, "message": "Resource exhausted"}}',
            "headers": {"X-RateLimit-Limit": "20", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1741305600000"},
        },
    },
    "user_id": "user_2abcDEFghi",
}


@pytest.fixture(autouse=True)
def _one_attempt(monkeypatch):
    monkeypatch.setattr(settings, "MAX_RETRIES", 0, raising=False)


def _post(path=CHAT, stream=False, text="hello"):
    body = {"model": "gpt-test", "stream": stream}
    if path.endswith("/responses"):
        body["input"] = text
    elif "generateContent" in path.lower():
        body = {"contents": [{"role": "user", "parts": [{"text": text}]}]}
    else:
        body.update(max_tokens=16, messages=[{"role": "user", "content": text}])
    return client.post(path, headers={"Authorization": f"Bearer {CLIENT_KEY}"}, json=body)


both = pytest.mark.parametrize("stream", [False, True], ids=["non-stream", "stream"])


@both
@pytest.mark.parametrize("path", [CHAT, "/v1/responses", "/v1/messages"])
def test_openrouter_metadata_arrives(httpx_mock, path, stream):
    httpx_mock.add_response(status_code=429, json=OPENROUTER)
    response = _post(path, stream)
    body = response.json()
    assert response.status_code == 429
    assert body["error"]["metadata"] == OPENROUTER["error"]["metadata"]
    assert body["user_id"] == OPENROUTER["user_id"]
    # As before.
    assert body["error"]["message"] == "Upstream provider answered HTTP 429: Provider returned error"
    assert body["error"]["code"] == 429
    assert body["error"]["upstream"] == {"code": 429}


@both
def test_an_anthropic_error_keeps_its_type_and_request_id(httpx_mock, stream):
    sent = {
        "type": "error",
        "error": {"type": "invalid_request_error", "message": "max_tokens: Field required"},
        "request_id": "req_011CSHoEeqs5C35K2UUqR7Fy",
    }
    httpx_mock.add_response(status_code=400, json=sent)
    body = _post("/v1/messages", stream).json()
    assert body["type"] == "error"
    assert body["error"]["type"] == "invalid_request_error"
    assert body["request_id"] == sent["request_id"]


def test_an_openai_error_keeps_its_param_and_code(httpx_mock):
    error = {"message": "Unknown parameter", "type": "invalid_request_error", "param": "messages[0].x", "code": "unknown_parameter"}
    httpx_mock.add_response(status_code=400, json={"error": error})
    body = _post().json()
    assert {key: body["error"][key] for key in ("type", "param", "code")} == {key: error[key] for key in ("type", "param", "code")}
    httpx_mock.add_response(status_code=400, json={"error": {**error, "param": None}})
    assert _post().json()["error"]["param"] is None


@pytest.mark.parametrize("in_a_list", [False, True])
def test_a_gemini_error_keeps_its_status_and_details(httpx_mock, in_a_list):
    details = [
        {"@type": "type.googleapis.com/google.rpc.QuotaFailure", "violations": [{"quotaId": "PerMinute-FreeTier", "quotaValue": "5"}]},
        {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "34s"},
    ]
    sent = {"error": {"code": 429, "message": "Quota exceeded", "status": "RESOURCE_EXHAUSTED", "details": details}}
    httpx_mock.add_response(status_code=429, json=[sent] if in_a_list else sent)
    body = _post("/v1beta/models/gemini-2.5-pro:generateContent").json()
    assert body["error"]["details"] == details
    assert body["error"]["status"] == "RESOURCE_EXHAUSTED"


def test_members_of_an_error_with_no_error_object_arrive(httpx_mock):
    """FastAPI servers (`detail`) and Mistral (every member at the top) have no `error`."""
    detail = [{"loc": ["body", "messages"], "msg": "Field required", "type": "missing"}]
    httpx_mock.add_response(status_code=422, json={"detail": detail})
    assert _post().json()["detail"] == detail
    httpx_mock.add_response(status_code=400, json={"object": "error", "message": "Bad role", "type": "invalid_request_error", "code": 3000})
    body = _post().json()
    assert (body["object"], body["message"], body["type"], body["code"]) == ("error", "Bad role", "invalid_request_error", 3000)
    assert body["error"]["message"] == "Upstream provider answered HTTP 400: Bad role"


@both
@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
def test_a_stand_in_the_provider_quotes_is_not_restored(httpx_mock, stream, mode):
    seen = []

    def quote(request: httpx.Request) -> httpx.Response:
        content = json.loads(request.content)["messages"][0]["content"]
        seen.append(content)
        error = {"message": f"Refused: {content}", "metadata": {"flagged_input": content, "other": "bob@elsewhere-mail.com"}}
        return httpx.Response(403, json={"error": error})

    httpx_mock.add_callback(quote)
    response = client.post(
        CHAT,
        headers={"Authorization": f"Bearer {CLIENT_KEY}", "X-Shield-Masking-Mode": mode},
        json={"model": "gpt-test", "stream": stream, "messages": [{"role": "user", "content": f"write to {EMAIL} today"}]},
    )
    assert EMAIL not in seen[0]
    assert EMAIL not in response.text
    error = response.json()["error"]
    if mode == "STRUCTURAL_TAG":
        # The tag passes through in both places.
        assert error["message"] == f"Upstream provider answered HTTP 403: Refused: {seen[0]}"
        assert error["metadata"]["flagged_input"] == seen[0]
    else:
        # A synthetic address looks like a real one, so the scan redacts it.
        assert error["metadata"]["flagged_input"] == "write to [EMAIL_REDACTED] today"
    # Not a value of this request: redacted too.
    assert "bob@elsewhere-mail.com" not in response.text


def test_a_one_way_stand_in_is_not_restored(httpx_mock):
    def quote(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": {"message": "no", "metadata": {"raw": request.content.decode()}}})

    httpx_mock.add_callback(quote)
    response = client.post(
        CHAT,
        headers={"Authorization": f"Bearer {CLIENT_KEY}", "X-Shield-Masking-Mode": "SCRUB"},
        json={"model": "gpt-test", "messages": [{"role": "user", "content": f"write to {EMAIL} today"}]},
    )
    assert "write to [REDACTED] today" in response.json()["error"]["metadata"]["raw"]
    assert EMAIL not in response.text


@both
def test_the_credential_the_proxy_sent_is_removed_from_every_member(httpx_mock, monkeypatch, stream):
    monkeypatch.setattr(settings, "FALLBACK_API_KEY", "aws/session+token==", raising=False)
    metadata = {"raw": f"key {CLIENT_KEY}", f"k {CLIENT_KEY}": 1, "id": CLIENT_KEY, "list": ["aws/session+token=="]}
    httpx_mock.add_response(status_code=401, json={"error": {"message": "no", "metadata": metadata}, "id": CLIENT_KEY})
    response = _post(stream=stream)
    assert response.json()["error"]["metadata"]["raw"] == "key [REDACTED]"
    assert CLIENT_KEY not in response.text
    assert "aws/session" not in response.text


def test_members_that_hold_the_canary_are_left_out(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "CANARY_TOKEN", "canary-7f3a91", raising=False)
    httpx_mock.add_response(status_code=400, json={"error": {"message": "no", "metadata": {"raw": "x canary-7f3a91 x"}}})
    response = _post()
    assert response.status_code == 400
    assert "canary-7f3a91" not in response.text


def test_an_oversized_error_body_is_bounded_as_before(httpx_mock):
    httpx_mock.add_response(status_code=400, json={"error": {"message": "no", "metadata": {"raw": "x " * 100_000}}})
    response = _post()
    assert response.status_code == 400
    assert set(response.json()) == {"error"}
    assert set(response.json()["error"]) == {"message", "type", "code"}
    assert len(response.content) < 1000


@pytest.mark.parametrize("sent", ["<html>Bad gateway</html>", '"a string"', "[1, 2]", "[" * 500 + "]" * 500])
def test_a_body_that_is_no_json_object_is_answered_as_before(httpx_mock, sent):
    httpx_mock.add_response(status_code=502, text=sent)
    body = _post().json()
    assert set(body) == {"error"}
    assert set(body["error"]) == {"message", "type", "code"}
    assert body["error"]["message"].startswith(f"Upstream provider answered HTTP 502: {sent[:8]}")


def test_a_deeply_nested_member_does_not_fail_the_reply(httpx_mock):
    nested = '{"a":' * 900 + "1" + "}" * 900
    httpx_mock.add_response(status_code=400, text='{"error":{"message":"no","metadata":%s}}' % nested)
    response = _post()
    assert response.status_code == 400
    assert response.json()["error"]["message"] == "Upstream provider answered HTTP 400: no"


@pytest.mark.parametrize("name, value", [("UPSTREAM_ERROR_GENERIC_TYPE", True), ("RELAY_UPSTREAM_ERROR_MESSAGES", False)])
def test_the_settings_for_the_old_body_still_give_it(httpx_mock, monkeypatch, name, value):
    monkeypatch.setattr(settings, name, value, raising=False)
    httpx_mock.add_response(status_code=429, json=OPENROUTER)
    body = _post().json()
    assert set(body) == {"error"}
    assert "metadata" not in body["error"]
    assert (body["error"]["type"], body["error"]["code"]) == ("upstream_error", 429)


def test_the_proxys_own_error_keeps_its_shape(httpx_mock):
    httpx_mock.add_exception(httpx.ReadTimeout("slow"))
    body = _post().json()
    assert set(body) == {"error"}
    assert set(body["error"]) == {"message", "type", "code"}


def test_a_get_route_passes_the_members_too(httpx_mock):
    httpx_mock.add_response(method="GET", status_code=404, json={"error": {"message": "No model", "metadata": {"error_type": "not_found"}}})
    response = client.get("/v1/models/none", headers={"Authorization": f"Bearer {CLIENT_KEY}"})
    assert response.json()["error"]["metadata"] == {"error_type": "not_found"}


@both
@pytest.mark.parametrize("failing_text", ["raw", "normalized"])
def test_members_are_left_out_when_their_scan_fails(httpx_mock, monkeypatch, stream, failing_text):
    detect = pii_engine.detect_spans

    def fails_on_reply_text(text, *args, **kwargs):
        if not kwargs.get("metered", True) and (failing_text == "raw" or "\u200b" not in text):
            raise RuntimeError("scanner down")
        return detect(text, *args, **kwargs)

    monkeypatch.setattr(pii_engine, "detect_spans", fails_on_reply_text)
    text = "SSN 536-22\u200b-1234"
    httpx_mock.add_response(status_code=400, json={"message": text, "error": {"code": 7, "metadata": {"raw": text}}})
    response = _post(stream=stream)
    assert response.status_code == 400
    assert set(response.json()) == {"error"}
    assert set(response.json()["error"]) == {"message", "type", "code", "upstream"}
    assert "536-22" not in response.text


@pytest.mark.parametrize(
    "step", ["_sent_credentials", "check_reply_depth", "_reply_holds_canary", "redact_model_originated_tree"]
)
def test_members_are_left_out_when_a_step_on_them_fails(httpx_mock, monkeypatch, step):
    def fails(*args, **kwargs):
        raise RuntimeError("no")

    # No message: only the members reach these steps. The first call is for the reply's headers.
    if step == "_sent_credentials":
        monkeypatch.setattr(main_module, "_upstream_retry_headers", lambda *args: {})
    monkeypatch.setattr(main_module, step, fails)
    httpx_mock.add_response(status_code=400, json={"error": {"metadata": {"raw": EMAIL}}})
    response = _post()
    assert response.status_code == 400
    assert set(response.json()["error"]) == {"message", "type", "code"}
    assert EMAIL not in response.text


def test_a_message_beside_no_error_object_is_cut_too(httpx_mock):
    httpx_mock.add_response(status_code=400, json={"message": "word " * 3000, "code": 3000})
    body = _post().json()
    assert body["message"] == ("word " * 3000)[:512].rstrip() + " [truncated]"
    assert body["error"]["message"] == f"Upstream provider answered HTTP 400: {body['message']}"
    assert body["code"] == 3000
