"""BEDROCK_AUTH=sigv4: a Bedrock request is signed with the proxy's AWS credentials.

The proxy runs under an AWS role (the ECS task role, the EKS pod role) and signs each request
to the operator's Bedrock runtime host with AWS Signature Version 4, after redaction, so no
long-lived Bedrock API key is configured. Each signature is checked here by an independent
SigV4 implementation (hashlib and hmac, not botocore) against the request as Bedrock received
it: the body it covers is the redacted one, and the client's virtual key never goes up.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import types
from urllib.parse import quote

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import bedrock_sigv4
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core import startup_checks
from llm_shield_proxy.core.config import settings

pytest.importorskip("botocore")

client = TestClient(app)

BEDROCK = "https://bedrock-runtime.us-west-2.amazonaws.com"
CHAT_PATH = "/openai/v1/chat/completions"
CONVERSE_PATH = "/model/anthropic.claude-3-5-sonnet-20241022-v2:0/converse"
EMAIL = "jane.doe@example.com"
CHAT_BODY = {"model": "openai.gpt-oss-120b-1:0", "messages": [{"role": "user", "content": f"Write to {EMAIL} today"}]}
CHAT_REPLY = {"id": "c1", "object": "chat.completion", "created": 1, "model": "m",
              "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}
CONVERSE_BODY = {"messages": [{"role": "user", "content": [{"text": f"Mail {EMAIL}"}]}]}
CONVERSE_REPLY = {"output": {"message": {"role": "assistant", "content": [{"text": "ok"}]}},
                  "stopReason": "end_turn", "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2}}
# Built at run time: key-shaped literals are not written into the repository.
ACCESS_KEY = "AS" + "IA" + "EXAMPLETESTKEY01"
SECRET_KEY = "wJalr" + "XUtnFEMI/K7MDENG/bPxRfiCYEXAMPLETESTKEY"
SESSION_TOKEN = "IQoJb3JpZ2luX2Vj" + "EXAMPLESESSIONTOKEN" + "0123456789abcdef" * 4
VIRTUAL_KEY = "vk-" + "bedrock-test-key-123"
PROVIDER_KEY = "ABSK" + "QmVkcm9ja0FQSUtleS1leGFtcGxlLXRlc3Qta2V5"
SIGV4 = re.compile(
    r"^AWS4-HMAC-SHA256 Credential=(?P<akid>[^/]+)/(?P<date>\d{8})/(?P<region>[^/]+)/(?P<service>[^/]+)/aws4_request, "
    r"SignedHeaders=(?P<signed>[^,]+), Signature=(?P<signature>[0-9a-f]{64})$"
)


@pytest.fixture
def aws_role(monkeypatch, tmp_path):
    """The proxy's AWS credentials, as the SDK default chain finds a role's: in the environment."""
    for name in ("AWS_PROFILE", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                 "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", ACCESS_KEY)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SECRET_KEY)
    monkeypatch.setenv("AWS_SESSION_TOKEN", SESSION_TOKEN)
    bedrock_sigv4.reset()
    yield
    bedrock_sigv4.reset()


@pytest.fixture
def sigv4(monkeypatch, aws_role):
    monkeypatch.setattr(settings, "BEDROCK_AUTH", "sigv4")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", BEDROCK)
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", VIRTUAL_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", False)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()


def _verified(request: httpx.Request, secret: str = SECRET_KEY) -> dict:
    """The parts of the request's SigV4 Authorization, after checking the signature.

    Written from the SigV4 specification, not from botocore: canonical request, string to
    sign, derived key. The canonical URI encodes the path as it went on the wire once more,
    as every AWS service but S3 expects.
    """
    match = SIGV4.match(request.headers["authorization"])
    assert match, request.headers["authorization"]
    parts = match.groupdict()
    signed_names = parts["signed"].split(";")
    raw = request.url.raw_path.decode("ascii")
    path, _, query = raw.partition("?")
    pairs = sorted(
        (quote(k, safe="-_.~"), quote(v, safe="-_.~"))
        for k, _, v in (item.partition("=") for item in query.split("&") if item)
    )
    canonical = "\n".join([
        request.method,
        quote(path, safe="/~"),
        "&".join(f"{k}={v}" for k, v in pairs),
        "".join(f"{name}:{' '.join(request.headers[name].split())}\n" for name in signed_names),
        parts["signed"],
        hashlib.sha256(request.content).hexdigest(),
    ])
    amz_date = request.headers["x-amz-date"]
    scope = f"{parts['date']}/{parts['region']}/{parts['service']}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = _hmac(("AWS4" + secret).encode(), parts["date"])
    for piece in (parts["region"], parts["service"], "aws4_request"):
        key = _hmac(key, piece)
    assert hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest() == parts["signature"]
    assert amz_date.startswith(parts["date"])
    return parts


def _chat(httpx_mock, headers=None, path=CHAT_PATH, body=None, reply=None):
    httpx_mock.add_response(method="POST", json=reply or CHAT_REPLY)
    return client.post(path, headers={"authorization": f"Bearer {VIRTUAL_KEY}", **(headers or {})},
                       json=body or CHAT_BODY)


# --- Which hosts are Bedrock runtime hosts --------------------------------------------------


@pytest.mark.parametrize(
    "host, region",
    [
        ("bedrock-runtime.us-east-1.amazonaws.com", "us-east-1"),
        ("bedrock-runtime-fips.us-gov-west-1.amazonaws.com", "us-gov-west-1"),
        ("vpce-0abc123-def456.bedrock-runtime.eu-central-1.vpce.amazonaws.com", "eu-central-1"),
        ("bedrock-runtime.cn-north-1.amazonaws.com.cn", "cn-north-1"),
        ("Bedrock-Runtime.AP-Southeast-2.amazonaws.com.", "ap-southeast-2"),
        ("bedrock-runtime.us-east-1.amazonaws.com:443", "us-east-1"),
    ],
)
def test_a_bedrock_runtime_host_names_its_region(host, region):
    assert bedrock_sigv4.bedrock_region(host) == region


@pytest.mark.parametrize(
    "host",
    [
        "api.openai.com",
        "bedrock.us-east-1.amazonaws.com",  # the control plane, not the runtime
        "bedrock-runtime.us-east-1.amazonaws.com.attacker.net",
        "notbedrock-runtime.us-east-1.amazonaws.com",
        "evil.bedrock-runtime.us-east-1.amazonaws.com",
        "bedrock-runtime.us-east-1.amazonaws.co",
        "",
        None,
    ],
)
def test_any_other_host_is_not_one(host):
    assert bedrock_sigv4.bedrock_region(host) is None


def test_only_an_https_operator_host_is_signed_for(monkeypatch):
    monkeypatch.setattr(settings, "BEDROCK_AUTH", "sigv4")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", BEDROCK)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", "https://bedrock-runtime.us-east-1.amazonaws.com")
    host = "bedrock-runtime.us-west-2.amazonaws.com"

    assert bedrock_sigv4.signs_for(host, "https")
    assert bedrock_sigv4.signs_for("bedrock-runtime.us-east-1.amazonaws.com", "https")
    assert not bedrock_sigv4.signs_for(host, "http")
    # A Bedrock host the operator did not configure (a client's X-Upstream-Base-Url pick).
    assert not bedrock_sigv4.signs_for("bedrock-runtime.eu-west-1.amazonaws.com", "https")
    monkeypatch.setattr(settings, "BEDROCK_AUTH", "api_key")
    assert not bedrock_sigv4.signs_for(host, "https")


# --- The request Bedrock receives ------------------------------------------------------------


def test_a_chat_request_is_signed_after_redaction_and_carries_no_key(httpx_mock, sigv4):
    response = _chat(httpx_mock)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    parts = _verified(sent)
    assert parts["akid"] == ACCESS_KEY
    assert (parts["region"], parts["service"]) == ("us-west-2", "bedrock")
    assert {"host", "x-amz-date", "x-amz-security-token", "content-type"} <= set(parts["signed"].split(";"))
    assert sent.headers["x-amz-security-token"] == SESSION_TOKEN
    assert sent.headers["host"] == "bedrock-runtime.us-west-2.amazonaws.com"
    # The signature covers the body Bedrock got, and that body is the redacted one.
    assert EMAIL.encode() not in sent.content
    raw = str(sent.headers.raw)
    assert VIRTUAL_KEY not in raw and SECRET_KEY not in raw
    for name in ("x-api-key", "x-goog-api-key", "api-key"):
        assert name not in sent.headers


def test_a_converse_path_with_a_colon_in_the_model_id_is_signed_as_sent(httpx_mock, sigv4):
    response = _chat(httpx_mock, path=CONVERSE_PATH, body=CONVERSE_BODY, reply=CONVERSE_REPLY)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    _verified(sent)
    # The ':' goes out as '%3A', as the AWS SDKs send it; AWS signs that path encoded again.
    assert sent.url.raw_path.decode() == CONVERSE_PATH.replace(":", "%3A")


def _canonical_paths(monkeypatch):
    """Records the canonical URI line of every request botocore signs."""
    import botocore.auth

    seen = []
    original = botocore.auth.SigV4Auth.canonical_request

    def recording(self, request):
        text = original(self, request)
        seen.append(text.split("\n")[1])
        return text

    monkeypatch.setattr(botocore.auth.SigV4Auth, "canonical_request", recording)
    return seen


PROFILE_ARN = "arn:aws:bedrock:us-west-2:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0"


@pytest.mark.parametrize(
    "model_id, client_path",
    [
        ("anthropic.claude-3-5-sonnet-20241022-v2:0", CONVERSE_PATH),
        ("anthropic.claude-3-5-sonnet-20241022-v2:0", CONVERSE_PATH.replace(":", "%3A")),
        # An inference profile ARN, as an AWS SDK sends it: ':' and '/' both encoded.
        (PROFILE_ARN, "/model/" + PROFILE_ARN.replace(":", "%3A").replace("/", "%2F") + "/converse"),
        # The same with ':' bare: only the '/' has to arrive encoded.
        (PROFILE_ARN, "/model/" + PROFILE_ARN.replace("/", "%2F") + "/converse"),
    ],
)
def test_a_converse_request_goes_out_and_is_signed_as_the_aws_sdk_does_it(
        httpx_mock, sigv4, monkeypatch, model_id, client_path):
    """Compared with botocore's own bedrock-runtime client, not with a SigV4 written here."""
    import botocore.session

    canonical = _canonical_paths(monkeypatch)
    sdk_wire = []
    session = botocore.session.get_session()
    sdk = session.create_client("bedrock-runtime", region_name="us-west-2")

    def stop(request, **_):
        sdk_wire.append(httpx.URL(request.url).raw_path.decode())
        raise RuntimeError("not sent")

    sdk.meta.events.register("before-send", stop)
    with pytest.raises(RuntimeError, match="not sent"):
        sdk.converse(modelId=model_id, messages=[{"role": "user", "content": [{"text": "hi"}]}])
    sdk_canonical = canonical.pop()

    response = _chat(httpx_mock, path=client_path, body=CONVERSE_BODY, reply=CONVERSE_REPLY)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert sent.url.raw_path.decode() == sdk_wire[0]
    assert canonical[-1] == sdk_canonical
    _verified(sent)


def test_wire_path_encodes_each_segment_once():
    assert bedrock_sigv4.wire_path("/model/a-v2:0/converse") == "/model/a-v2%3A0/converse"
    assert bedrock_sigv4.wire_path("/model/a-v2%3A0/converse") == "/model/a-v2%3A0/converse"
    assert bedrock_sigv4.wire_path("/model/a%2Fb/invoke?x=1") == "/model/a%2Fb/invoke?x=1"
    assert bedrock_sigv4.wire_path("/openai/v1/chat/completions") == "/openai/v1/chat/completions"


def test_a_query_is_part_of_the_signature(httpx_mock, sigv4, monkeypatch):
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "api-version")
    response = _chat(httpx_mock, path=f"{CHAT_PATH}?api-version=2024-10-21")

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert sent.url.query == b"api-version=2024-10-21"
    _verified(sent)


def test_the_clients_own_aws_headers_are_replaced(httpx_mock, sigv4):
    stale = {"x-amz-date": "20200101T000000Z", "x-amz-security-token": "client-" + "token-value",
             "x-amz-content-sha256": "UNSIGNED-PAYLOAD"}
    response = _chat(httpx_mock, headers=stale)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    _verified(sent)
    assert sent.headers["x-amz-security-token"] == SESSION_TOKEN
    assert sent.headers["x-amz-date"] != stale["x-amz-date"]
    assert "x-amz-content-sha256" not in sent.headers


def test_a_bedrock_guardrail_header_is_signed(httpx_mock, sigv4):
    response = _chat(httpx_mock, headers={"x-amzn-bedrock-guardrailidentifier": "gr-abc123",
                                          "x-amzn-bedrock-guardrailversion": "1"})

    assert response.status_code == 200, response.text
    signed = _verified(httpx_mock.get_requests()[0])["signed"].split(";")
    assert "x-amzn-bedrock-guardrailidentifier" in signed and "x-amzn-bedrock-guardrailversion" in signed


def test_a_streamed_request_is_signed(httpx_mock, sigv4):
    sse = (b'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":'
           b'[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}\n\ndata: [DONE]\n\n')
    httpx_mock.add_response(method="POST", content=sse, headers={"content-type": "text/event-stream"})

    response = client.post(CHAT_PATH, headers={"authorization": f"Bearer {VIRTUAL_KEY}"},
                           json={**CHAT_BODY, "stream": True})

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    _verified(sent)
    assert EMAIL.encode() not in sent.content


def test_a_get_request_is_signed(httpx_mock, sigv4):
    httpx_mock.add_response(method="GET", json={"asyncInvokeSummaries": []})

    response = client.get("/async-invoke", headers={"authorization": f"Bearer {VIRTUAL_KEY}"})

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert sent.content == b""
    _verified(sent)


def test_every_retry_is_signed_again(httpx_mock, sigv4, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True)
    monkeypatch.setattr(settings, "MAX_RETRIES", 1)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None)
    import llm_shield_proxy.api.main as main

    monkeypatch.setattr(main.asyncio, "sleep", _no_sleep)
    httpx_mock.add_response(method="POST", status_code=503, json={"message": "busy"})
    httpx_mock.add_response(method="POST", json=CHAT_REPLY)

    response = client.post(CHAT_PATH, headers={"authorization": f"Bearer {VIRTUAL_KEY}"}, json=CHAT_BODY)

    assert response.status_code == 200, response.text
    first, second = httpx_mock.get_requests()
    _verified(first)
    _verified(second)
    assert first.headers["authorization"].count("AWS4-HMAC-SHA256") == 1
    assert second.headers["authorization"].count("AWS4-HMAC-SHA256") == 1


async def _no_sleep(_seconds):
    return None


def test_override_client_auth_signs_without_a_provider_key(httpx_mock, sigv4, monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    httpx_mock.add_response(method="POST", json=CHAT_REPLY)

    response = client.post(CHAT_PATH, headers={"authorization": "Bearer anything"}, json=CHAT_BODY)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    _verified(sent)
    assert "anything" not in str(sent.headers.raw)


# --- What is not signed ---------------------------------------------------------------------


def test_with_api_key_auth_bedrock_gets_the_provider_key_as_before(httpx_mock, sigv4, monkeypatch):
    monkeypatch.setattr(settings, "BEDROCK_AUTH", "api_key")
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", PROVIDER_KEY)

    response = _chat(httpx_mock)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert sent.headers["authorization"] == f"Bearer {PROVIDER_KEY}"
    assert "x-amz-security-token" not in sent.headers


def test_another_provider_is_not_signed(httpx_mock, sigv4, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-" + "proj-provider-held-test-key")

    response = _chat(httpx_mock)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert sent.headers["authorization"] == "Bearer sk-" + "proj-provider-held-test-key"
    assert "x-amz-date" not in sent.headers and "x-amz-security-token" not in sent.headers


def test_plain_http_to_a_bedrock_host_is_not_signed(httpx_mock, sigv4, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "http://bedrock-runtime.us-west-2.amazonaws.com")
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", PROVIDER_KEY)

    response = _chat(httpx_mock)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert not sent.headers["authorization"].startswith("AWS4-")
    assert "x-amz-security-token" not in sent.headers


def test_a_clients_own_provider_key_is_forwarded_unsigned(httpx_mock, sigv4, monkeypatch):
    """BYOK passthrough: the client brings its own credential, so the proxy's role is not used."""
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    monkeypatch.setattr(settings, "BYOK_KEY_PREFIXES", "ABSK")
    httpx_mock.add_response(method="POST", json=CHAT_REPLY)

    response = client.post(CHAT_PATH, headers={"authorization": f"Bearer {PROVIDER_KEY}"}, json=CHAT_BODY)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert sent.headers["authorization"] == f"Bearer {PROVIDER_KEY}"
    assert "x-amz-security-token" not in sent.headers


# --- When signing cannot happen, and what never leaves the proxy -----------------------------


def test_without_aws_credentials_nothing_is_sent_and_the_client_is_told_why(httpx_mock, sigv4, monkeypatch):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    bedrock_sigv4.reset()

    response = client.post(CHAT_PATH, headers={"authorization": f"Bearer {VIRTUAL_KEY}"}, json=CHAT_BODY)

    assert response.status_code == 503, response.text
    assert response.json()["error"]["message"] == bedrock_sigv4.NO_CREDENTIALS
    assert httpx_mock.get_requests() == []


def test_a_failed_credential_lookup_is_not_repeated_on_every_request(sigv4, monkeypatch):
    import asyncio

    import botocore.session

    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    bedrock_sigv4.reset()
    lookups = []
    original = botocore.session.Session.get_credentials

    def counting(self):
        lookups.append(1)
        return original(self)

    monkeypatch.setattr(botocore.session.Session, "get_credentials", counting)
    for _ in range(3):
        with pytest.raises(bedrock_sigv4.SigningUnavailable):
            asyncio.run(bedrock_sigv4.frozen_credentials())

    assert len(lookups) == 1


def test_without_botocore_the_client_is_told_to_install_it(httpx_mock, sigv4, monkeypatch):
    import builtins

    real_import = builtins.__import__

    def no_botocore(name, *args, **kwargs):
        if name.startswith("botocore"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_botocore)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    bedrock_sigv4.reset()

    response = client.post(CHAT_PATH, headers={"authorization": f"Bearer {VIRTUAL_KEY}"}, json=CHAT_BODY)

    assert response.status_code == 503, response.text
    assert "llm-shield-proxy[aws]" in response.json()["error"]["message"]
    assert httpx_mock.get_requests() == []


def test_an_error_that_echoes_the_session_token_reaches_the_client_without_it(httpx_mock, sigv4, monkeypatch):
    monkeypatch.setattr(settings, "RELAY_UPSTREAM_ERROR_MESSAGES", True)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    httpx_mock.add_response(method="POST", status_code=403,
                            json={"message": f"The security token {SESSION_TOKEN} included in the request is invalid."})

    response = client.post(CHAT_PATH, headers={"authorization": f"Bearer {VIRTUAL_KEY}"}, json=CHAT_BODY)

    assert response.status_code == 403
    assert SESSION_TOKEN not in response.text
    assert ACCESS_KEY not in response.text


def test_the_signer_never_logs_the_session_token(httpx_mock, sigv4, caplog):
    caplog.set_level(logging.DEBUG)
    logging.getLogger("botocore").setLevel(logging.DEBUG)
    try:
        response = _chat(httpx_mock)
    finally:
        logging.getLogger("botocore").setLevel(logging.NOTSET)

    assert response.status_code == 200, response.text
    assert SESSION_TOKEN not in caplog.text
    assert SECRET_KEY not in caplog.text


# --- Start-up -------------------------------------------------------------------------------


def _settings(**values):
    base = {"BEDROCK_AUTH": "sigv4", "UPSTREAM_BASE_URL": BEDROCK, "FALLBACK_BASE_URL": None}
    return types.SimpleNamespace(**{**base, **values})


def test_startup_is_quiet_for_a_bedrock_upstream(monkeypatch):
    monkeypatch.setattr(settings, "BEDROCK_AUTH", "sigv4")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", BEDROCK)
    assert startup_checks.bedrock_sigv4_check(settings) == ("", "")


def test_startup_warns_when_no_configured_host_would_be_signed(monkeypatch):
    monkeypatch.setattr(settings, "BEDROCK_AUTH", "sigv4")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None)
    refusal, warning = startup_checks.bedrock_sigv4_check(settings)
    assert refusal == "" and "no request is signed" in warning


def test_startup_refuses_sigv4_without_botocore(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def no_botocore(name, *args, **kwargs):
        if name.startswith("botocore"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_botocore)
    refusal, _ = startup_checks.bedrock_sigv4_check(_settings())
    assert "llm-shield-proxy[aws]" in refusal


def test_startup_summary_says_no_key_is_needed(monkeypatch):
    monkeypatch.setattr(settings, "BEDROCK_AUTH", "sigv4")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", BEDROCK)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    assert "BEDROCK_AUTH=sigv4" in startup_checks._provider_key_state(settings)


def test_the_default_is_api_key():
    from llm_shield_proxy.core.config import Settings

    assert Settings.model_fields["BEDROCK_AUTH"].default == "api_key"


def test_a_token_from_before_a_refresh_is_still_scrubbed(aws_role, monkeypatch):
    """Request A is signed with token T1, request B gets T2 after a refresh, then A's error
    comes back holding T1: T1 must still be in the scrub list."""
    import asyncio

    from botocore.credentials import ReadOnlyCredentials

    first = ReadOnlyCredentials(ACCESS_KEY, SECRET_KEY, SESSION_TOKEN)
    second = ReadOnlyCredentials(ACCESS_KEY, SECRET_KEY, SESSION_TOKEN[::-1])
    handed_out = iter([first, second])
    monkeypatch.setattr(bedrock_sigv4, "_resolve", lambda: next(handed_out))
    monkeypatch.setattr(bedrock_sigv4, "_credentials", None)

    asyncio.run(bedrock_sigv4.frozen_credentials())
    asyncio.run(bedrock_sigv4.frozen_credentials())

    in_use = bedrock_sigv4.secrets_in_use()
    assert SESSION_TOKEN in in_use and SESSION_TOKEN[::-1] in in_use and ACCESS_KEY in in_use
