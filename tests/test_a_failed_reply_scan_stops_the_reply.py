"""After a failed reply scan, no text that was not scanned reaches the client (ENABLE_RESPONSE_PII_REDACTION).

Under SHIELD_FAILURE_MODE=FAIL_CLOSED, the default, a whole reply is answered with HTTP 502 and a
stream ends with the proxy's own error event. Under FAIL_OPEN the text goes out not scanned.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest
from pytest_httpx import IteratorStream

from llm_shield_proxy.core.config import Settings, settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming import reply_scan, streaming
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer
from tests import test_whole_replies_use_one_reply_scan as whole
from tests.test_a_streamed_reply_is_scanned_like_a_whole_one import AUTH, EXPECTED, PHONE, ROUTES, WRITTEN, _said
from tests.test_text_sent_past_a_stream_window import CHANNELS, _body, client
from tests.test_the_reply_scan_leaves_stand_ins import _splits

MODES = ("FAIL_CLOSED", "FAIL_OPEN")
SECRET = "quoted-by-the-detector"
VALUES = ("Tr0ub4dor3x", "kim4821@northwind.io")


@pytest.fixture(autouse=True)
def _scan_on(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")


@pytest.fixture
def detector(monkeypatch):
    """The detectors on reply text: `calls` counts, and call number `fails` raises, that one only."""

    class Detector:
        calls, fails = 0, -1

        def start(self, fails: int = -1) -> None:
            self.calls, self.fails = 0, fails

    state, real = Detector(), pii_engine.detect_spans

    def detect(text, *args, **kwargs):
        if kwargs.get("metered") is False:
            state.calls += 1
            if state.calls - 1 == state.fails:
                raise RuntimeError(f"{SECRET} {text}")
        return real(text, *args, **kwargs)

    monkeypatch.setattr(pii_engine, "detect_spans", detect)
    return state


def _loses_nothing(sent: str, written: str) -> bool:
    """Whether `sent` is `written`, but for markers in the place of a value or of a part of one."""
    part = "(?:" + "|".join({re.escape(v[a:b]) for v in VALUES for a in range(len(v)) for b in range(a + 1, len(v) + 1)}) + ")"
    return re.fullmatch(re.sub(r"\\\[[A-Z_]+_REDACTED\\\]", lambda _: part, re.escape(sent)), written) is not None


def test_the_default_is_fail_closed():
    assert Settings.model_fields["SHIELD_FAILURE_MODE"].default == "FAIL_CLOSED"


@pytest.mark.parametrize("mode", MODES)
def test_every_split_with_a_failure_at_each_call(monkeypatch, detector, caplog, mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    vault = Vault(session_id="s")
    text, expected = WRITTEN.format(vault.get_or_create_token(PHONE, "PHONE")), EXPECTED.format(PHONE)

    def stream(chunks: list) -> tuple:
        """The text sent, and whether the scan stopped the stream."""
        buffer, sent = SSERehydrationBuffer(vault), ""
        try:
            for chunk in chunks:
                sent += buffer.process_delta_text(chunk)
            return sent + streaming.drain_window(buffer), False
        except reply_scan.ReplyScanFailed as exc:
            assert SECRET not in str(exc) and exc.__suppress_context__
            return sent, True

    failures = 0
    for chunks in _splits(text, 5):
        detector.start()
        assert stream(chunks) == (expected, False)
        for call in range(detector.calls):
            detector.start(fails=call)
            sent, stopped = stream(chunks)
            failures += 1
            if mode == "FAIL_CLOSED":
                assert stopped and expected.startswith(sent) and detector.calls == call + 1, (chunks[:2], call)
            else:
                assert not stopped and _loses_nothing(sent, WRITTEN.format(PHONE)), (chunks[:2], call)
    assert failures > len(text)
    assert caplog.text.count("RuntimeError") == failures
    assert SECRET not in caplog.text and not any(value in caplog.text for value in VALUES)


def _stream_answer(channel: str, written: str, size: int, tail: str = "", broken: bool = False):
    write, ndjson = CHANNELS[channel][1], channel == "ollama"

    def answer(request: httpx.Request) -> httpx.Response:
        text = written.format(re.search("mail (.+?) end", request.content.decode())[1])

        def frames():
            for at in range(0, len(text), size):
                yield (("" if ndjson else "data: ") + json.dumps(write(text[at : at + size])) + ("\n" if ndjson else "\n\n")).encode()
            if broken:
                raise httpx.ReadError("cut off")
            yield tail.encode()

        kind = "application/x-ndjson" if ndjson else "text/event-stream"
        return httpx.Response(200, headers={"content-type": kind}, stream=IteratorStream(frames()))

    return answer


@pytest.mark.parametrize("size", [3, 40, 500])
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("route", [*ROUTES, "chat with [DONE]"])
def test_every_streamed_route_with_a_failure_at_each_call(httpx_mock, monkeypatch, detector, caplog, route, mode, size):
    """The stream ends in the provider's last text, so the scan of the held text comes after it."""
    channel, upstream = ROUTES.get(route, ROUTES["chat"])
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    path = "/v1/chat/completions" if route == "chat on Messages" else CHANNELS[channel][0]
    written, expected = ('{{"a":"%s"}}' % text.replace("\n", "\\n") if "tool" in channel else text for text in (WRITTEN, EXPECTED))
    answer = _stream_answer(channel, written, size, "data: [DONE]\n\n" if "DONE" in route else "")
    httpx_mock.add_callback(answer, method="POST", is_reusable=True)

    def ask(fails: int = -1) -> str:
        detector.start(fails)
        response = client.post(path, headers=AUTH, json=_body(path, f"mail {PHONE} end"))
        assert response.status_code == 200, response.text
        return response.text

    assert _said(ask()) == expected.format(PHONE)
    calls = detector.calls
    assert calls
    for call in range(calls):
        body = ask(fails=call)
        said, stopped = _said(body), body.count("The response stream was stopped by LLM-Shield-Proxy")
        assert SECRET not in body
        if mode == "FAIL_CLOSED":
            assert stopped == 1 and expected.format(PHONE).startswith(said), (call, said)
            assert not any(value in body for value in VALUES)
            last = [line for line in body.split("\n") if line.strip()][-1]
            own_event = channel in ("gemini", "ollama") or path == "/v1/messages"
            assert "was stopped by" in last if own_event else last == "data: [DONE]"
        elif not channel.startswith("responses"):  # there the text of a failed event can arrive twice (LIMITATIONS.md)
            assert not stopped and _loses_nothing(said, written.format(PHONE)), call
    assert SECRET not in caplog.text and not any(value in caplog.text for value in VALUES)


@pytest.mark.parametrize("cause", ["first scan", "last scan", "line too long"])
def test_a_stop_on_the_messages_route_is_a_messages_error_event(httpx_mock, monkeypatch, detector, cause):
    """Named `error`, or an SDK of that API skips it and shows a short reply. The same for each stop of the proxy."""
    provider = _stream_answer("messages", WRITTEN if cause != "line too long" else WRITTEN + "x" * 5000, 5500 if cause == "line too long" else 40)
    httpx_mock.add_callback(provider, is_reusable=True)

    def ask(fails: int = -1) -> str:
        detector.start(fails)
        return client.post("/v1/messages", headers=AUTH, json=_body("/v1/messages", f"mail {PHONE} end")).text

    if cause == "line too long":
        monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 4096)
        body = ask()
    else:
        assert "event: error" not in ask()
        body = ask(0 if cause == "first scan" else detector.calls - 1)
    *before, stop, rest = body.split("\n\n")
    name, data = stop.split("\n")
    assert (name, rest) == ("event: error", "") and "[DONE]" not in body and all(event.startswith("data: ") for event in before)
    event = json.loads(data.removeprefix("data: "))
    assert (event["type"], event["error"]["type"], event["error"]["code"]) == ("error", "shield_stream_aborted", "stream_aborted")


@pytest.mark.parametrize("channel", ["chat", "gemini"])
def test_after_a_provider_that_breaks_off_there_is_one_error_event(httpx_mock, monkeypatch, detector, channel):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    path = CHANNELS[channel][0]
    httpx_mock.add_callback(_stream_answer(channel, "All {} is fine. Mail kim4821@northwind.io", 500, broken=True), is_reusable=True)
    detector.start()
    client.post(path, headers=AUTH, json=_body(path, f"mail {PHONE} end"))
    detector.start(fails=detector.calls - 1)  # the scan of the held text
    body = client.post(path, headers=AUTH, json=_body(path, f"mail {PHONE} end")).text
    assert body.count('"error"') == 1 and "was stopped by" not in body and "northwind" not in body


@pytest.mark.parametrize("mode", MODES)
def test_a_field_beside_the_text_with_a_failure_at_each_call(httpx_mock, monkeypatch, detector, mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    monkeypatch.setitem(CHANNELS, "note", ("/v1/chat/completions", lambda t: {"choices": [{"index": 0, "delta": {"note": t}}]}))
    httpx_mock.add_callback(_stream_answer("note", WRITTEN, 25), is_reusable=True)

    def ask(fails: int = -1) -> tuple:
        detector.start(fails)
        text = client.post("/v1/chat/completions", headers=AUTH, json=_body("", f"mail {PHONE} end")).text
        events = [json.loads(line[6:]) for line in text.split("\n") if line.startswith("data: {")]
        return "".join(event["choices"][0]["delta"]["note"] for event in events if "choices" in event), "shield_stream_aborted" in text

    (scanned, _), calls = ask(), detector.calls
    for call in range(calls):
        said, stopped = ask(fails=call)
        assert stopped == (mode == "FAIL_CLOSED")
        assert (scanned.startswith(said) and said != scanned) if stopped else "done." in said


WHOLE = {**whole.ROUTES, "JSON-RPC": (), "retrieval": ()}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("route", WHOLE)
def test_every_whole_reply_with_a_failure_at_each_call(httpx_mock, monkeypatch, detector, caplog, route, mode):
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    rpc = ("/v1/chat/completions", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}},
           {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "{}"}]}})
    stored = ("/v1/responses/resp_1", {}, whole.ROUTES["responses"][3])
    upstream, path, body, reply = WHOLE[route] or (whole.OPENAI, *(rpc if route == "JSON-RPC" else stored))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)
    own_value = PHONE if WHOLE[route] else "them"

    def answer(request: httpx.Request) -> httpx.Response:
        own = re.search("<<(.*?)>>", request.content.decode())
        filled = whole._filled(reply, WRITTEN.format(json.loads(f'"{own[1]}"') if own else "them"))
        return httpx.Response(200, text=filled) if isinstance(filled, str) else httpx.Response(200, json=filled)

    def ask(fails: int = -1) -> httpx.Response:
        detector.start(fails)
        return whole._send(httpx_mock, path, whole._filled(body, PHONE), answer)

    def texts(response: httpx.Response) -> list:
        return [response.text] if isinstance(reply, str) else [text for text in whole._strings(response.json()) if isinstance(text, str)]

    assert EXPECTED.format(own_value) in texts(ask())
    for call in range(detector.calls):
        response = ask(fails=call)
        assert SECRET not in response.text
        if mode == "FAIL_CLOSED":
            assert response.status_code == 502
            error = response.json()["error"]
            assert (error["type"], error["code"]) == ("shield_reply_stopped", "reply_scan_failed")
            assert response.json().get("type") == ("error" if path == "/v1/messages" else None)
            assert not any(value in response.text for value in (*VALUES, "24 hours"))
        else:
            assert response.status_code == 200 and any(_loses_nothing(t, WRITTEN.format(own_value)) for t in texts(response)), call
    assert SECRET not in caplog.text and not any(value in caplog.text for value in VALUES)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("streamed", [False, True])
@pytest.mark.asyncio
async def test_behind_envoy_with_a_failure_at_each_call(monkeypatch, detector, mode, streamed):
    pytest.importorskip("grpclib", reason="ext_proc needs the ext-proc extra")
    from tests.test_values_in_ext_proc_reply_urls import _cut, _frames, _Streaming, betterproto

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", "ab12" * 16)

    def pieces(own: str) -> list:
        text = WRITTEN.format(own)
        return _frames("chat", _cut(text, 40)) if streamed else _cut(json.dumps(whole._filled(whole.CHAT_REPLY, text)).encode(), 40)

    async def ask() -> tuple:
        kind, body = ("text/event-stream", None) if streamed else ("application/json", {})
        exchange = _Streaming("/v1/chat/completions", pieces, kind, value=PHONE, body=body)
        try:
            return 200, await exchange.run()
        except (AssertionError, AttributeError):  # not one answer to each message: the last one ends the exchange
            _name, answer = betterproto.which_one_of(exchange.responses[-1], "response")
            return answer.status.code, answer.body

    detector.start()
    await ask()
    for call in range(detector.calls):
        detector.start(fails=call)
        status, body = await ask()
        assert SECRET.encode() not in body
        if mode == "FAIL_CLOSED":
            assert not any(value.encode() in body for value in VALUES)
            assert (status == 200 and body.count(b"shield_stream_aborted") == 1) if streamed else (status == 502 and b"reply_scan_failed" in body)
        else:
            assert status == 200 and b"24 hours" in body


def test_a_step_of_the_guard_route_answers_no_text(monkeypatch, detector):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    headers = {"X-Session-ID": "guard-scan-fails", "Authorization": "Bearer dev-key"}
    client.post("/v1/guard/redact", headers=headers, json={"texts": [PHONE]})
    for mode, status in (("FAIL_CLOSED", 500), ("FAIL_OPEN", 200)):
        monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
        detector.start(fails=0)
        response = client.post("/v1/guard/rehydrate/stream", headers=headers, json={"text": WRITTEN, "carry": "", "final": True})
        assert response.status_code == status and SECRET not in response.text
        assert (VALUES[0] in response.text) == (mode == "FAIL_OPEN")


@pytest.mark.parametrize("stream", [False, True])
def test_with_the_scan_off_nothing_of_this_is_reached(httpx_mock, monkeypatch, stream):
    def reached(*_args, **_kwargs):
        raise AssertionError("the reply scan was reached")

    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    for place, name in ((reply_scan.ReplyScan, "__init__"), (reply_scan, "refuse_unscanned"), (streaming, "refuse_unscanned")):
        monkeypatch.setattr(place, name, reached, raising=False)
    if stream:
        httpx_mock.add_callback(_stream_answer("chat", WRITTEN, 7))
    else:
        httpx_mock.add_response(json=whole._filled(whole.CHAT_REPLY, WRITTEN))
    response = client.post("/v1/chat/completions", headers=AUTH, json={**_body("", f"mail {PHONE} end"), "stream": stream})
    said = _said(response.text) if stream else response.json()["choices"][0]["message"]["content"]
    assert said == WRITTEN.format(PHONE if stream else "{}")


@pytest.mark.parametrize("mode", MODES)
def test_a_failure_of_the_scan_of_unusual_characters(monkeypatch, detector, mode):
    """The second scan reads the text with its unusual characters as plain ones, here the "@"."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    text, vault = "Mail kim4821\uff20northwind.io today.", Vault(session_id="s")
    detector.start()
    assert streaming.redact_model_originated_text(text, vault) == "Mail [EMAIL_REDACTED] today."
    assert detector.calls == 2
    detector.start(fails=1)
    if mode == "FAIL_CLOSED":
        with pytest.raises(reply_scan.ReplyScanFailed):
            streaming.redact_model_originated_text(text, vault)
    else:
        assert streaming.redact_model_originated_text(text, vault) == text
