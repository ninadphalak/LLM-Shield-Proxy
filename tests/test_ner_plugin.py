"""Bring your own name model: Tier 3 through a name-detection service (NER_PLUGIN_URL).

The service in these tests is a real HTTP server on 127.0.0.1, run in a thread, that finds
names from a fixed list; the end-to-end tests go through the app with the provider mocked.
Every name assertion is paired with the same text on an engine with no name model, which
finds no PERSON at all: a pass can only come from the service.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Iterator, List, Optional

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import ner_plugin
from llm_shield_proxy.engines.ner_plugin import NamePlugin, NamePluginFailed
from llm_shield_proxy.engines.pii_engine import CompiledProfile, PIIEngine, pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import redact_model_originated_text

NAMES = ("Ravi Kumar", "Okonkwo", "Zoë Ångström")
EMAIL = "ravi.kumar@example.com"


def _find(text: str) -> List[Dict[str, Any]]:
    spans = []
    for name in NAMES:
        start = text.find(name)
        while start != -1:
            spans.append({"start": start, "end": start + len(name), "entity_type": "PERSON", "score": 0.85})
            start = text.find(name, start + 1)
    return spans


class _Service:
    """A name-detection service on 127.0.0.1. `answer(body) -> (status, payload)` decides each reply."""

    def __init__(self) -> None:
        self.requests: List[Dict[str, Any]] = []
        self.answer: Callable[[Dict[str, Any]], Any] = lambda body: (200, _find(body["text"]))
        self.delay = 0.0
        service = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = json.loads(raw)
                service.requests.append({"body": body, "headers": dict(self.headers), "path": self.path})
                if service.delay:
                    time.sleep(service.delay)
                status, payload = service.answer(body)
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(status)
                if status in (301, 302, 307, 308):
                    self.send_header("Location", "http://127.0.0.1:9/elsewhere")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/analyze"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def service() -> Iterator[_Service]:
    running = _Service()
    yield running
    running.close()


def _plugin(url: str, **options: Any) -> NamePlugin:
    options.setdefault("timeout", 2.0)
    return NamePlugin(url, **options)


def _engine_with(plugin: Optional[NamePlugin]) -> PIIEngine:
    engine = PIIEngine(enable_tier3=True)
    engine._ner_plugin = plugin
    return engine


def _people(spans) -> List[str]:
    return [value for _start, _end, entity, value in spans if entity == "PERSON"]


def test_a_service_that_refuses_nul_reads_a_reply_with_a_stand_in(service, monkeypatch):
    """The reply scan shows the detectors a filler for the caller's values. No NUL of it leaves."""
    service.answer = lambda body: (400, b"") if "\0" in body["text"] else (200, _find(body["text"]))
    monkeypatch.setattr(pii_engine, "enable_tier3", True)
    monkeypatch.setattr(pii_engine, "_ner_plugin", _plugin(service.url))
    vault = Vault(session_id="s")
    own = vault.get_or_create_token("+49 30 1234567", "PHONE")
    text = f"Call {own}, that is Ravi Kumar, or Okonkwo."

    out = vault.rehydrate(redact_model_originated_text(text, vault))

    assert out == "Call +49 30 1234567, that is [PERSON_REDACTED], or [PERSON_REDACTED]."
    (request,) = service.requests
    assert len(request["body"]["text"]) == len(text)
    assert own not in request["body"]["text"]


# --- The contract ----------------------------------------------------------------------


def test_the_service_gets_the_text_language_entities_and_key_and_its_names_come_back(service):
    plugin = _plugin(service.url, api_key="k-123", language="de")
    text = "Please escalate this to Okonkwo and Ravi Kumar."

    spans = plugin.find_names(text)

    assert [text[start:end] for start, end, _ in spans] == ["Ravi Kumar", "Okonkwo"]
    assert {entity for _, _, entity in spans} == {"PERSON"}
    sent = service.requests[0]
    assert sent["body"] == {"text": text, "language": "de", "entities": ["PERSON"]}
    assert sent["headers"]["Authorization"] == "Bearer k-123"
    assert sent["path"] == "/analyze"


@pytest.mark.parametrize(
    "answer",
    [
        {"entities": [{"start": 4, "end": 11, "type": "PERSON"}]},
        [{"start": 4, "end": 11, "label": "PER"}],
        [{"start": 4, "end": 11, "entity_type": "person", "text": "Okonkwo"}],
        # Presidio adds fields of its own; other types are ignored.
        [
            {"start": 4, "end": 11, "entity_type": "PERSON", "score": 0.85, "analysis_explanation": None},
            {"start": 15, "end": 20, "entity_type": "LOCATION", "score": 0.85},
        ],
    ],
)
def test_the_answer_shapes_the_contract_allows(service, answer):
    service.answer = lambda body: (200, answer)

    assert _plugin(service.url).find_names("Ask Okonkwo in Lagos") == [(4, 11, "PERSON")]


def test_offsets_count_characters_so_non_ascii_names_land_where_they_are(service):
    text = "Grüße an Zoë Ångström 😀 und Ravi Kumar"

    spans = _plugin(service.url).find_names(text)

    assert sorted(text[start:end] for start, end, _ in spans) == ["Ravi Kumar", "Zoë Ångström"]


@pytest.mark.parametrize(
    "answer,reason",
    [
        ((500, {"error": "boom"}), "bad_status"),
        ((404, {}), "bad_status"),
        ((307, {}), "bad_status"),  # a redirect is not followed: it could send the text elsewhere
        ((200, b"not json"), "bad_answer"),
        ((200, {"results": []}), "bad_answer"),
        ((200, [{"start": 0, "end": 99, "entity_type": "PERSON"}]), "bad_answer"),
        ((200, [{"start": 3, "end": 3, "entity_type": "PERSON"}]), "bad_answer"),
        ((200, [{"start": "0", "end": 4, "entity_type": "PERSON"}]), "bad_answer"),
        ((200, [{"start": True, "end": 4, "entity_type": "PERSON"}]), "bad_answer"),
        ((200, [{"start": 0, "end": 4}]), "bad_answer"),
        ((200, ["PERSON"]), "bad_answer"),
        # Offsets counted in UTF-16, caught by the text the service quotes back.
        ((200, [{"start": 9, "end": 13, "entity_type": "PERSON", "text": "Zoë"}]), "bad_answer"),
    ],
)
def test_an_answer_outside_the_contract_is_a_failure_and_never_quotes_the_text(service, answer, reason):
    service.answer = lambda body: answer
    text = "Hi 😀😀 Zoë, mail ravi@example.com"
    plugin = _plugin(service.url)

    with pytest.raises(NamePluginFailed) as raised:
        plugin.find_names(text)

    assert raised.value.reason == reason
    assert "Zoë" not in str(raised.value) and "ravi@" not in str(raised.value)
    assert plugin.failing and plugin.last_failure_reason == reason


def test_a_slow_service_times_out():
    gate = threading.Event()
    slow = _Service()
    slow.answer = lambda body: (gate.wait(5), (200, []))[1]
    try:
        started = time.monotonic()
        with pytest.raises(NamePluginFailed) as raised:
            _plugin(slow.url, timeout=0.3).find_names("Escalate to Okonkwo")
        assert raised.value.reason == "timeout"
        assert time.monotonic() - started < 3
    finally:
        gate.set()
        slow.close()


def test_a_service_that_is_not_running_is_unreachable():
    server = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = server.server_address[1]
    server.server_close()

    with pytest.raises(NamePluginFailed) as raised:
        _plugin(f"http://127.0.0.1:{port}/analyze").find_names("Escalate to Okonkwo")

    assert raised.value.reason == "unreachable"


def test_the_environment_proxy_is_never_used(service, monkeypatch):
    # A proxy that does not exist: the call works only if the client ignores it.
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    assert _plugin(service.url).find_names("Escalate to Okonkwo") == [(12, 19, "PERSON")]


def test_text_with_no_letters_is_not_sent(service):
    assert _plugin(service.url).find_names("4111 1111 1111 1111 / 2026-12-16 + 42") == []
    assert service.requests == []


def test_an_answer_is_reused_for_the_same_text_and_a_failure_is_not(service):
    plugin = _plugin(service.url)
    text = "Escalate to Okonkwo"

    service.answer = lambda body: (503, {})
    with pytest.raises(NamePluginFailed):
        plugin.find_names(text)
    service.answer = lambda body: (200, _find(body["text"]))
    first = plugin.find_names(text)
    again = plugin.find_names(text)

    assert first == again == [(12, 19, "PERSON")]
    assert len(service.requests) == 2  # the failure and the first answer; the repeat was cached
    assert not plugin.failing


def test_the_cache_can_be_turned_off(service):
    plugin = _plugin(service.url, cache_entries=0)
    plugin.find_names("Escalate to Okonkwo")
    plugin.find_names("Escalate to Okonkwo")
    assert len(service.requests) == 2


def test_the_cache_keeps_its_size():
    cache = ner_plugin._AnswerCache(2)
    keys = [cache.key(f"text {n}", "en") for n in range(3)]
    for key in keys:
        cache.put(key, [(0, 1, "PERSON")])
    assert cache.get(keys[0]) is None and cache.get(keys[2]) == ((0, 1, "PERSON"),)
    assert all(isinstance(key, bytes) and b"text" not in key for key in keys)


# --- Where the service may be -------------------------------------------------------------


@pytest.fixture
def dns(monkeypatch) -> Dict[str, List[str]]:
    """A resolver whose answers the test sets: name -> addresses. Any other name does not resolve."""
    answers: Dict[str, List[str]] = {}

    def lookup(name, port, *rest, **options):
        if name not in answers:
            raise OSError("no such host")
        return [(2, 1, 6, "", (address, 0)) for address in answers[name]]

    monkeypatch.setattr(ner_plugin.socket, "getaddrinfo", lookup)
    return answers


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "::1", "[::1]", "10.2.3.4", "172.20.0.5", "192.168.1.10", "169.254.10.1", "100.64.3.2", "fd00::5", "::ffff:10.0.0.1"],
)
def test_addresses_inside_a_private_network(address, dns):
    assert ner_plugin.host_is_internal(address) is True


@pytest.mark.parametrize("address", ["8.8.8.8", "1.1.1.1", "2606:4700::1111", "::ffff:8.8.8.8"])
def test_addresses_outside_it(address, dns):
    assert ner_plugin.host_is_internal(address) is False


def test_a_name_is_judged_by_every_address_it_resolves_to_whatever_it_looks_like(dns):
    dns.update(
        {
            "presidio-analyzer": ["172.18.0.3"],
            "names.shield.svc.cluster.local": ["10.96.4.7"],
            "mixed.example.com": ["10.0.0.7", "8.8.8.8"],
            "looks-internal.svc": ["93.184.215.14"],
        }
    )

    assert ner_plugin.host_is_internal("presidio-analyzer") is True
    assert ner_plugin.host_is_internal("names.shield.svc.cluster.local") is True
    assert ner_plugin.host_is_internal("mixed.example.com") is False
    assert ner_plugin.host_is_internal("looks-internal.svc") is False
    assert ner_plugin.host_is_internal("gone.example.com") is None


def test_the_connection_goes_to_the_address_that_was_checked(dns, monkeypatch):
    seen: List[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=[])

    clock = [1000.0]
    monkeypatch.setattr(ner_plugin.time, "monotonic", lambda: clock[0])
    dns["names.corp.example"] = ["10.1.2.3"]
    plugin = _plugin("http://names.corp.example:5002/analyze", transport=httpx.MockTransport(record), cache_entries=0)

    plugin.find_names("Escalate to Okonkwo")
    # The name now points outside: within the pin the checked address is still the one used.
    dns["names.corp.example"] = ["8.8.8.8"]
    clock[0] += ner_plugin.PIN_SECONDS - 1
    plugin.find_names("Escalate to Okonkwo")

    assert [str(request.url) for request in seen] == ["http://10.1.2.3:5002/analyze"] * 2
    assert {request.headers["host"] for request in seen} == {"names.corp.example:5002"}

    # After the pin, the name is resolved and checked again, and the text is not sent.
    clock[0] += 2
    with pytest.raises(NamePluginFailed) as raised:
        plugin.find_names("Escalate to Okonkwo")
    assert raised.value.reason == "host_refused" and len(seen) == 2


def test_a_name_that_does_not_resolve_is_retried_on_the_next_call(dns):
    plugin = _plugin(
        "http://names.corp.example/analyze",
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[])),
        cache_entries=0,
    )
    with pytest.raises(NamePluginFailed) as raised:
        plugin.find_names("Escalate to Okonkwo")
    assert raised.value.reason == "unreachable"

    dns["names.corp.example"] = ["10.1.2.3"]
    assert plugin.find_names("Escalate to Okonkwo") == []


def test_no_text_is_sent_to_a_host_outside_the_network():
    sent: List[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json=[])

    plugin = _plugin("https://8.8.8.8/analyze", transport=httpx.MockTransport(record))

    for _ in range(2):
        with pytest.raises(NamePluginFailed) as raised:
            plugin.find_names("Escalate to Okonkwo")
        assert raised.value.reason == "host_refused"
        assert "NER_PLUGIN_ALLOW_PUBLIC_HOST" in str(raised.value)
    assert sent == []


def test_a_public_host_is_used_only_when_allowed():
    plugin = _plugin(
        "https://8.8.8.8/analyze",
        allow_public_host=True,
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[])),
    )
    assert plugin.find_names("Escalate to Okonkwo") == []


@pytest.mark.parametrize(
    "url,problem",
    [
        ("presidio:3000/analyze", "not a usable URL"),
        ("ftp://presidio/analyze", "not a usable URL"),
        ("http:///analyze", "not a usable URL"),
        ("http://user:secret@presidio:3000/analyze", "NER_PLUGIN_API_KEY"),
        ("http://presidio:3000/analyze", ""),
    ],
)
def test_url_problems(url, problem):
    found = ner_plugin.url_problem(url)
    assert (problem in found) if problem else found == ""
    assert "secret" not in found


# --- In the engine ------------------------------------------------------------------------


def test_names_are_found_and_redacted_only_with_the_service(service):
    text = f"Escalate to Ravi Kumar ({EMAIL}) today."
    with_service = _engine_with(_plugin(service.url))
    without = _engine_with(None)

    assert _people(without.detect_spans(text)) == []
    assert _people(with_service.detect_spans(text)) == ["Ravi Kumar"]
    assert with_service.name_redaction_active and not without.name_redaction_active

    redacted = with_service.redact_text(text, Vault())
    assert "Ravi Kumar" not in redacted and EMAIL not in redacted


def test_refuse_raises_for_request_text_and_drops_only_names_elsewhere(service):
    service.answer = lambda body: (500, {})
    engine = _engine_with(_plugin(service.url, on_error="refuse"))
    text = f"Escalate to Ravi Kumar ({EMAIL})."

    with pytest.raises(NamePluginFailed):
        engine.detect_spans(text)
    # A reply (not request text): every other detector's spans are kept.
    reply = engine.detect_spans(text, metered=False)
    assert _people(reply) == [] and [span[3] for span in reply] == [EMAIL]


def test_warn_forwards_request_text_with_the_other_redactions(service):
    service.answer = lambda body: (500, {})
    engine = _engine_with(_plugin(service.url, on_error="warn"))

    spans = engine.detect_spans(f"Escalate to Ravi Kumar ({EMAIL}).")

    assert [span[3] for span in spans] == [EMAIL]


def test_a_reply_scanned_on_the_event_loop_is_not_sent(service):
    import asyncio

    engine = _engine_with(_plugin(service.url))
    text = f"Okonkwo can be reached at {EMAIL}."

    async def on_the_loop():
        return engine.detect_spans(text, metered=False)

    spans = asyncio.run(on_the_loop())

    assert [span[3] for span in spans] == [EMAIL]
    assert service.requests == []
    # Off the loop, the same reply text is checked.
    assert _people(engine.detect_spans(text, metered=False)) == ["Okonkwo"]


def test_the_service_is_not_asked_when_names_are_not_wanted(service):
    engine = _engine_with(_plugin(service.url))
    no_names = CompiledProfile(name="no-names", tier1_patterns=engine._global_strict_profile.tier1_patterns)

    assert _people(engine.detect_spans("Escalate to Okonkwo", no_names)) == []
    assert _people(engine.detect_spans("Escalate to Okonkwo", tier1_only=True)) == []
    assert service.requests == []


def test_an_engine_with_tier3_off_has_no_service(monkeypatch, service):
    monkeypatch.setattr(settings, "NER_PLUGIN_URL", service.url)
    assert PIIEngine(enable_tier3=False)._ner_plugin is None
    on = PIIEngine(enable_tier3=True)
    assert on._ner_plugin is not None and on.name_redaction_active


def test_the_engine_reads_every_plugin_setting(monkeypatch):
    for name, value in {
        "NER_PLUGIN_URL": "http://presidio:3000/analyze",
        "NER_PLUGIN_TIMEOUT_SECONDS": 0.75,
        "NER_PLUGIN_ON_ERROR": "warn",
        "NER_PLUGIN_LANGUAGE": "fr",
        "NER_PLUGIN_API_KEY": "k-9",
        "NER_PLUGIN_ALLOW_PUBLIC_HOST": True,
        "NER_PLUGIN_CACHE_ENTRIES": 0,
    }.items():
        monkeypatch.setattr(settings, name, value)

    plugin = PIIEngine()._ner_plugin

    assert plugin is not None
    assert (plugin.url, plugin.timeout, plugin.refuse_on_error, plugin.language) == (
        "http://presidio:3000/analyze",
        0.75,
        False,
        "fr",
    )
    assert plugin._api_key == "k-9" and plugin._allow_public_host and plugin._cache._entries == 0


def test_coverage_reports_the_service_and_its_failures(service):
    engine = _engine_with(_plugin(service.url, api_key="k-123"))
    report = engine.describe_ner_coverage()["plugin"]
    assert report == {"url": service.url.rsplit("/", 1)[0] + " (rest of the URL not shown)", "on_error": "refuse", "failing": False, "last_failure_reason": None}

    service.answer = lambda body: (503, {})
    with pytest.raises(NamePluginFailed):
        engine.detect_spans("Escalate to Okonkwo")
    report = engine.describe_ner_coverage()["plugin"]
    assert report["failing"] and report["last_failure_reason"] == "bad_status"
    assert "k-123" not in repr(engine.describe_ner_coverage())


# --- Start-up -----------------------------------------------------------------------------


def test_start_up_refuses_a_public_host_and_an_unusable_url(monkeypatch):
    from llm_shield_proxy.core.startup_checks import StartupRefusal, check_before_serving, ner_plugin_check

    monkeypatch.setattr(settings, "NER_PLUGIN_URL", "https://8.8.8.8/analyze")
    engine = PIIEngine()
    refusal, _ = ner_plugin_check(settings, engine)
    assert "not an address inside your own network" in refusal

    monkeypatch.setattr(settings, "NER_PLUGIN_ALLOW_PUBLIC_HOST", True)
    assert ner_plugin_check(settings, engine) == ("", "")

    monkeypatch.setattr(settings, "NER_PLUGIN_URL", "presidio:3000")
    engine = PIIEngine()
    assert "not a usable URL" in ner_plugin_check(settings, engine)[0]
    monkeypatch.setattr("llm_shield_proxy.engines.pii_engine.pii_engine", engine)
    with pytest.raises(StartupRefusal, match="NER_PLUGIN_URL"):
        check_before_serving(settings)


def test_start_up_accepts_a_service_inside_the_network_and_says_so(monkeypatch, dns):
    from llm_shield_proxy.core.startup_checks import ner_plugin_check, startup_summary

    dns["presidio-analyzer"] = ["172.18.0.3"]
    monkeypatch.setattr(settings, "NER_PLUGIN_URL", "http://presidio-analyzer:3000/analyze")
    engine = PIIEngine()

    assert ner_plugin_check(settings, engine) == ("", "")
    summary = startup_summary(settings, engine)
    assert "3 (name service)" in summary
    assert "Names detected: yes" in summary
    assert "Name service: http://presidio-analyzer:3000 (rest of the URL not shown) (first called for a request)" in summary


def test_start_up_warns_when_the_name_does_not_resolve_yet(monkeypatch, dns):
    from llm_shield_proxy.core.startup_checks import ner_plugin_check

    monkeypatch.setattr(settings, "NER_PLUGIN_URL", "http://presidio-analyzer:3000/analyze")
    refusal, warning = ner_plugin_check(settings, PIIEngine())

    assert refusal == "" and "does not resolve" in warning


# --- Through the proxy --------------------------------------------------------------------

UPSTREAM = "https://api.openai.com/v1/chat/completions"
PLUGIN_HOST = "names.shield.internal"
# What the client connects to: the address the host name resolved to and passed the check.
PLUGIN_URL = "http://10.20.30.40/analyze"


@pytest.fixture
def proxied(monkeypatch, dns):
    """The app's engine with a name service on PLUGIN_HOST (answered through httpx_mock)."""
    dns[PLUGIN_HOST] = ["10.20.30.40"]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(pii_engine, "_ner_plugin", NamePlugin(f"http://{PLUGIN_HOST}/analyze", timeout=2.0))
    from llm_shield_proxy.api.main import app

    return TestClient(app)


def _chat(client: TestClient, content: str):
    return client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-proj-mock-key"},
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": content}]},
    )


def _names_service(request: httpx.Request) -> httpx.Response:
    assert request.headers["host"] == PLUGIN_HOST
    return httpx.Response(200, json=_find(json.loads(request.content)["text"]))


def test_the_provider_never_sees_a_name_the_service_found(proxied, httpx_mock):
    upstream: List[Dict[str, Any]] = []

    def provider(request: httpx.Request) -> httpx.Response:
        upstream.append(json.loads(request.content))
        return httpx.Response(200, json={"id": "c", "choices": [{"message": {"role": "assistant", "content": "ok"}}]})

    httpx_mock.add_callback(_names_service, url=PLUGIN_URL, is_reusable=True)
    httpx_mock.add_callback(provider, url=UPSTREAM)

    response = _chat(proxied, f"Ask Ravi Kumar to mail {EMAIL} about the audit.")

    assert response.status_code == 200, response.text
    sent = upstream[0]["messages"][0]["content"]
    assert "Ravi Kumar" not in sent and EMAIL not in sent
    assert "PERSON" in sent


@pytest.mark.parametrize("label", ["persName", "PRS", "PS"])
def test_the_provider_never_sees_a_name_passed_through_with_spacys_label(proxied, httpx_mock, label):
    upstream: List[Dict[str, Any]] = []

    def names_service(request: httpx.Request) -> httpx.Response:
        text = json.loads(request.content)["text"]
        spans = []
        for word, kind in (("Ravi Kumar", label), ("Lagos", "placeName")):
            start = text.find(word)
            if start >= 0:
                spans.append({"start": start, "end": start + len(word), "label": kind})
        return httpx.Response(200, json=spans)

    def provider(request: httpx.Request) -> httpx.Response:
        upstream.append(json.loads(request.content))
        return httpx.Response(200, json={"id": "c", "choices": [{"message": {"role": "assistant", "content": "ok"}}]})

    httpx_mock.add_callback(names_service, url=PLUGIN_URL, is_reusable=True)
    httpx_mock.add_callback(provider, url=UPSTREAM)

    response = _chat(proxied, "Ask Ravi Kumar about the audit in Lagos.")

    assert response.status_code == 200, response.text
    sent = upstream[0]["messages"][0]["content"]
    assert "Ravi Kumar" not in sent and "PERSON" in sent
    assert "Lagos" in sent


def test_a_request_is_refused_and_not_forwarded_when_the_service_fails(proxied, httpx_mock):
    httpx_mock.add_response(url=PLUGIN_URL, status_code=503, is_reusable=True)

    response = _chat(proxied, "Ask Ravi Kumar about the audit.")

    assert response.status_code == 503
    assert "Ravi Kumar" not in response.text
    assert [request.url for request in httpx_mock.get_requests() if str(request.url) == UPSTREAM] == []


def test_warn_forwards_without_names_when_the_service_fails(proxied, httpx_mock, monkeypatch):
    monkeypatch.setattr(pii_engine._ner_plugin, "refuse_on_error", False)
    upstream: List[Dict[str, Any]] = []

    def provider(request: httpx.Request) -> httpx.Response:
        upstream.append(json.loads(request.content))
        return httpx.Response(200, json={"id": "c", "choices": [{"message": {"role": "assistant", "content": "ok"}}]})

    httpx_mock.add_response(url=PLUGIN_URL, status_code=503, is_reusable=True)
    httpx_mock.add_callback(provider, url=UPSTREAM)

    response = _chat(proxied, f"Ask Ravi Kumar to mail {EMAIL}.")

    assert response.status_code == 200, response.text
    sent = upstream[0]["messages"][0]["content"]
    assert "Ravi Kumar" in sent and EMAIL not in sent


def test_readyz_says_when_the_service_is_failing(proxied, httpx_mock):
    httpx_mock.add_response(url=PLUGIN_URL, status_code=503, is_reusable=True)
    _chat(proxied, "Ask Ravi Kumar about the audit.")

    body = proxied.get("/readyz").json()

    assert body["components"]["name_redaction"] == "degraded"
    warning = next(w for w in body.get("warnings", []) if w["component"] == "name_redaction")
    assert "refused" in warning["detail"] and "bad_status" in warning["detail"]


def test_fail_open_still_refuses_when_the_service_fails_again(proxied, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    httpx_mock.add_response(url=PLUGIN_URL, status_code=503, is_reusable=True)

    response = _chat(proxied, "Ask Ravi Kumar about the audit.")

    assert response.status_code == 503
    assert [request for request in httpx_mock.get_requests() if str(request.url) == UPSTREAM] == []


# --- The spaCy example server -------------------------------------------------------------


def _example_server():
    """Load examples/integrations/name-model/spacy_server.py. It imports spaCy only when used."""
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "examples/integrations/name-model/spacy_server.py"
    spec = importlib.util.spec_from_file_location("spacy_server_example", path)
    assert spec and spec.loader
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    return example


def _fake_spacy(monkeypatch, labels: List[str], ents: List[tuple]) -> None:
    """Stand in for spaCy: a model with these NER labels that finds these (word, label) entities."""
    import sys
    from types import SimpleNamespace

    class Model:
        pipe_labels = {"ner": labels}

        def __call__(self, text: str) -> Any:
            found = []
            for word, label in ents:
                start = text.index(word)
                found.append(SimpleNamespace(label_=label, start_char=start, end_char=start + len(word), text=word))
            return SimpleNamespace(ents=found)

    monkeypatch.setitem(sys.modules, "spacy", SimpleNamespace(load=lambda name, **kwargs: Model()))


@pytest.mark.parametrize("label", ["PERSON", "PER", "persName", "PRS", "PS"])
def test_the_example_server_returns_every_person_label_as_a_person(monkeypatch, capsys, label):
    _fake_spacy(monkeypatch, [label, "placeName"], [("Jan Kowalski", label), ("Krakowie", "placeName")])

    find_names = _example_server().build_find_names("some_model")

    assert find_names("Jan Kowalski mieszka w Krakowie.") == [
        {"start": 0, "end": 12, "entity_type": "PERSON", "text": "Jan Kowalski"}
    ]
    assert capsys.readouterr().err == ""


def test_the_example_server_warns_when_the_model_has_no_person_label(monkeypatch, capsys):
    _fake_spacy(monkeypatch, ["ORG", "LOC"], [])

    _example_server().build_find_names("some_model")

    warning = capsys.readouterr().err
    assert warning.count("\n") == 1
    assert "WARNING" in warning and "some_model" in warning and "LOC, ORG" in warning


def test_the_example_server_speaks_the_contract():
    """examples/integrations/name-model/spacy_server.py, with a stand-in for spaCy."""
    example = _example_server()

    def find_names(text: str) -> List[Dict[str, Any]]:
        return [dict(span, text=text[span["start"] : span["end"]]) for span in _find(text)]

    server = ThreadingHTTPServer(("127.0.0.1", 0), example.make_handler(find_names))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/analyze"
        assert _plugin(url).find_names("Grüße an Zoë Ångström 😀") == [(9, 21, "PERSON")]
        assert httpx.post(url, content=b"{}", headers={"Content-Type": "application/json"}).status_code == 400
    finally:
        server.shutdown()
        server.server_close()
