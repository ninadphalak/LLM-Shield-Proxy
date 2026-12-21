"""AIR_GAPPED_MODE holds on every route a request can take to its upstream.

The default route goes to EGRESS_GATEWAY_URL. Failover follows the same rule: a
FALLBACK_BASE_URL on the gateway is called through the gateway, and any other failover target
is not called. A destination a client picks with a header is refused with 403.

HTTP in, two stub servers on 127.0.0.1 out: the gateway and a provider. Both record what
reaches them. With AIR_GAPPED_MODE off, each route works as before.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.core.startup_checks import startup_summary
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.observability.audit import AuditLogger

client = TestClient(app)

CLIENT_KEY = "sk-proj-mock-key"
REPLY = {"id": "chatcmpl-t", "choices": [{"message": {"role": "assistant", "content": "Hello"}}]}
SSE = b'data: {"choices":[{"delta":{"content":"Hello"}}]}\n\ndata: [DONE]\n\n'


class Stub:
    """Answers POSTs with the given statuses in turn (the last one repeats)."""

    def __init__(self) -> None:
        self.statuses = [200]
        self.seen: list = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                headers = {name.lower(): value for name, value in self.headers.items()}
                stub.seen.append(SimpleNamespace(path=self.path, headers=headers, body=body))
                status = stub.statuses.pop(0) if len(stub.statuses) > 1 else stub.statuses[0]
                streamed = status == 200 and body.get("stream")
                data = SSE if streamed else json.dumps(REPLY if status == 200 else {"error": "x"}).encode()
                self.send_response(status)
                self.send_header("content-type", "text/event-stream" if streamed else "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def stubs():
    gateway, provider = Stub(), Stub()
    yield SimpleNamespace(gateway=gateway, provider=provider)
    gateway.close()
    provider.close()


@pytest.fixture
def lookups(monkeypatch):
    """Host names a client picked that were looked up; each one resolves to the stub address."""
    seen: list = []

    async def resolve(hostname):
        seen.append(hostname)
        return True, "127.0.0.1"

    monkeypatch.setattr(main, "_resolve_and_validate_hostname", resolve)
    return seen


@pytest.fixture(autouse=True)
def base_settings(monkeypatch):
    for name, value in {
        "ENABLE_OPEN_BYOK_PASSTHROUGH": True,
        "ENABLE_RETRY_FAILOVER": True,
        "MAX_RETRIES": 0,
        "FALLBACK_BASE_URL": None,
        "FALLBACK_API_KEY": None,
        "FORWARD_CLIENT_AUTH": False,
        "ALLOW_CLIENT_UPSTREAM_OVERRIDE": False,
        "AIR_GAPPED_MODE": False,
        "EGRESS_GATEWAY_URL": None,
    }.items():
        monkeypatch.setattr(settings, name, value)
    real_sleep = asyncio.sleep

    async def no_wait(delay, *args, **kwargs):
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", no_wait)


@pytest.fixture
def air_gapped(monkeypatch, stubs):
    monkeypatch.setattr(settings, "AIR_GAPPED_MODE", True)
    monkeypatch.setattr(settings, "EGRESS_GATEWAY_URL", stubs.gateway.url)


def _chat(stream: bool = False, **headers):
    return client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {CLIENT_KEY}", **{k.replace("_", "-"): v for k, v in headers.items()}},
        json={"model": "gpt-4o-mini", "stream": stream, "messages": [{"role": "user", "content": "hi"}]},
    )


both_replies = pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])


# Failover to the configured FALLBACK_BASE_URL.


@both_replies
def test_a_fallback_outside_the_gateway_is_not_called(air_gapped, stubs, monkeypatch, caplog, stream):
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", f"{stubs.provider.url}/tenant-a/v1")
    monkeypatch.setattr(settings, "FALLBACK_API_KEY", "fallback-key")
    stubs.gateway.statuses = [503]

    with caplog.at_level(logging.WARNING):
        response = _chat(stream)

    assert response.status_code == 503
    assert stubs.provider.seen == []
    assert len(stubs.gateway.seen) == 1
    assert "FALLBACK_BASE_URL is not on the egress gateway" in caplog.text
    assert "tenant-a" not in caplog.text


@both_replies
def test_a_fallback_on_the_gateway_is_called_through_it(air_gapped, stubs, monkeypatch, stream):
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", f"{stubs.gateway.url}/second/v1")
    monkeypatch.setattr(settings, "FALLBACK_API_KEY", "fallback-key")
    pinned: list = []

    async def resolve(hostname):
        pinned.append(hostname)
        return "127.0.0.1"

    monkeypatch.setattr(main, "_resolve_internal_hostname", resolve)
    stubs.gateway.statuses = [503, 200]

    response = _chat(stream)

    assert response.status_code == 200
    assert [r.path for r in stubs.gateway.seen] == ["/v1/chat/completions", "/second/v1/chat/completions"]
    assert pinned == ["127.0.0.1", "127.0.0.1"]
    failover = stubs.gateway.seen[1].headers
    assert failover["host"] == f"127.0.0.1:{stubs.gateway.port}"
    # FORWARD_CLIENT_AUTH is off: the gateway adds the credential, on failover too.
    assert "authorization" not in failover


@both_replies
def test_a_fallback_on_the_gateway_gets_its_key_with_forward_client_auth(air_gapped, stubs, monkeypatch, stream):
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", f"{stubs.gateway.url}/second/v1")
    monkeypatch.setattr(settings, "FALLBACK_API_KEY", "fallback-key")
    monkeypatch.setattr(settings, "FORWARD_CLIENT_AUTH", True)
    stubs.gateway.statuses = [503, 200]

    assert _chat(stream).status_code == 200
    assert [r.headers.get("authorization") for r in stubs.gateway.seen] == [
        f"Bearer {CLIENT_KEY}",
        "Bearer fallback-key",
    ]


def test_retries_stay_on_the_gateway(air_gapped, stubs, monkeypatch):
    monkeypatch.setattr(settings, "MAX_RETRIES", 2)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", stubs.provider.url)
    stubs.gateway.statuses = [503, 503, 200]

    assert _chat().status_code == 200
    assert len(stubs.gateway.seen) == 3
    assert stubs.provider.seen == []


@pytest.mark.parametrize(
    ("url", "on_gateway"),
    [
        ("http://gateway.internal:8080/second/v1", True),
        ("HTTP://Gateway.Internal.:8080", True),
        ("http://user:pw@gateway.internal:8080/second", True),
        ("http://gateway.internal", False),
        ("https://gateway.internal:8080", False),
        ("http://gateway.internal.example:8080", False),
        ("http://gateway.internal:8080@provider.example", False),
        ("http://gateway.internal:port", False),
    ],
)
def test_startup_summary_says_when_failover_is_off(monkeypatch, url, on_gateway):
    monkeypatch.setattr(settings, "AIR_GAPPED_MODE", True)
    monkeypatch.setattr(settings, "EGRESS_GATEWAY_URL", "http://gateway.internal:8080")
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", url)
    assert ("Failover: off" in startup_summary(settings, pii_engine)) is not on_gateway


@pytest.mark.parametrize(
    ("gateway", "fallback"),
    [
        ("https://gateway.internal", "https://gateway.internal:443/second/v1"),
        ("https://gateway.internal:443", "https://gateway.internal/second/v1"),
        ("http://gateway.internal", "http://gateway.internal:80/second/v1"),
    ],
)
@both_replies
def test_a_failover_call_checks_the_gateways_name(air_gapped, monkeypatch, httpx_mock, gateway, fallback, stream):
    """The default port counts as the same gateway, and TLS is checked against its host name."""

    async def resolve(hostname):
        assert hostname == "gateway.internal"
        return "10.0.0.5"

    monkeypatch.setattr(main, "_resolve_internal_hostname", resolve)
    monkeypatch.setattr(settings, "EGRESS_GATEWAY_URL", gateway)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", fallback)
    httpx_mock.add_response(status_code=503)
    httpx_mock.add_response(content=SSE) if stream else httpx_mock.add_response(json=REPLY)

    assert _chat(stream).status_code == 200
    first, second = httpx_mock.get_requests()
    assert first.url.host == second.url.host == "10.0.0.5"
    assert second.url.path == "/second/v1/chat/completions"
    assert first.extensions["sni_hostname"] == second.extensions["sni_hostname"] == "gateway.internal"
    assert second.headers["host"] == fallback.split("/")[2]


@pytest.mark.parametrize("resolves", [True, False], ids=["resolved", "unresolved"])
@both_replies
def test_a_user_in_the_gateway_url_is_sent_as_basic_authorization(
    air_gapped, stubs, monkeypatch, caplog, stream, resolves
):
    """As for any provider URL: the Host header names the host and port only."""

    async def resolve(hostname):
        return "127.0.0.1" if resolves else None

    monkeypatch.setattr(main, "_resolve_internal_hostname", resolve)
    where = f"127.0.0.1:{stubs.gateway.port}"
    monkeypatch.setattr(settings, "EGRESS_GATEWAY_URL", f"http://proxyuser:proxypw@{where}")
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", f"http://seconduser:secondpw@{where}/second/v1")
    monkeypatch.setattr(settings, "MAX_RETRIES", 1)
    stubs.gateway.statuses = [503, 503, 200]

    with caplog.at_level(logging.DEBUG):
        assert _chat(stream).status_code == 200
        summary = startup_summary(settings, pii_engine)

    first, second = (f"Basic {base64.b64encode(u).decode()}" for u in (b"proxyuser:proxypw", b"seconduser:secondpw"))
    assert [r.headers["authorization"] for r in stubs.gateway.seen] == [first, first, second]
    assert {r.headers["host"] for r in stubs.gateway.seen} == {where}
    AuditLogger._log_queue.join()
    for secret in ("proxyuser", "proxypw", "seconduser", "secondpw", first[6:], second[6:]):
        assert secret not in caplog.text and secret not in summary


# A destination the client picks.


@pytest.mark.parametrize("header", ["X-Upstream-Base-Url", "X-Shield-Fallback-Url"])
@both_replies
def test_a_client_chosen_destination_is_refused(air_gapped, stubs, lookups, monkeypatch, header, stream):
    monkeypatch.setattr(settings, "ALLOW_CLIENT_UPSTREAM_OVERRIDE", True)
    stubs.gateway.statuses = [503]

    response = _chat(stream, **{header: f"http://provider.example:{stubs.provider.port}/v1"})

    assert response.status_code == 403
    assert response.json()["error"]["type"] == "security_error"
    assert header in response.json()["error"]["message"]
    assert "AIR_GAPPED_MODE" in response.json()["error"]["message"]
    assert stubs.provider.seen == [] and stubs.gateway.seen == []
    assert lookups == []


@pytest.mark.parametrize("header", ["X-Upstream-Base-Url", "X-Shield-Fallback-Url"])
def test_a_header_with_no_effect_is_still_ignored(air_gapped, stubs, header):
    """ALLOW_CLIENT_UPSTREAM_OVERRIDE is off (the default): the request takes the gateway."""
    assert _chat(**{header: f"{stubs.provider.url}/v1"}).status_code == 200
    assert len(stubs.gateway.seen) == 1
    assert stubs.provider.seen == []


# AIR_GAPPED_MODE off: unchanged.


@both_replies
def test_without_air_gapped_mode_the_configured_fallback_is_called(stubs, monkeypatch, stream):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stubs.gateway.url)
    monkeypatch.setattr(settings, "EGRESS_GATEWAY_URL", stubs.gateway.url)  # ignored while the mode is off
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", f"{stubs.provider.url}/v1")
    monkeypatch.setattr(settings, "FALLBACK_API_KEY", "fallback-key")
    stubs.gateway.statuses = [503]

    assert _chat(stream).status_code == 200
    (seen,) = stubs.provider.seen
    assert seen.path == "/v1/chat/completions"
    assert seen.headers["authorization"] == "Bearer fallback-key"
    assert seen.headers["host"] == "127.0.0.1"


@both_replies
def test_without_air_gapped_mode_the_client_headers_choose_the_destination(stubs, lookups, monkeypatch, stream):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stubs.gateway.url)
    monkeypatch.setattr(settings, "ALLOW_CLIENT_UPSTREAM_OVERRIDE", True)
    chosen = f"http://provider.example:{stubs.provider.port}/team/v1"

    assert _chat(stream, **{"X-Upstream-Base-Url": chosen}).status_code == 200
    stubs.gateway.statuses = [503]
    assert _chat(stream, **{"X-Shield-Fallback-Url": chosen}).status_code == 200

    assert [r.path for r in stubs.provider.seen] == ["/team/v1/chat/completions"] * 2
    assert stubs.provider.seen[0].headers["host"] == f"provider.example:{stubs.provider.port}"
    assert stubs.provider.seen[1].headers["host"] == "provider.example"
    assert len(stubs.gateway.seen) == 1
    assert lookups == ["provider.example", "provider.example"]
