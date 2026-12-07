"""A detection that a field's own rule ignores never hides another value there.

JSON object keys and request headers act on fewer detections than message text: a key
ignores phone numbers, IP addresses and cards below high confidence; a header ignores IP
addresses outside client-IP headers, bare-digit phone numbers and cards below high
confidence. When two detections overlapped, the resolver kept the one that started first
(or, for an SSN and a card at the same character, the SSN) and the field's rule then
removed it, so the value it overlapped was gone too: "+1 219-09-1000" as a key was
forwarded whole because the international phone number won over the SSN, and then keys
ignore phone numbers. The field's rule is now applied before overlaps are resolved, and a
card's confidence is judged on the whole number.

Each test sends a request through the proxy to a stub provider. Key-shaped values are
built from parts at run time.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)

SSN = "219-09" + "-1000"
VISA = "4111" + "1111" + "1111" + "1111"  # issuer prefix and check digit: high confidence
CARD = "4306" + "7236" + "7278" + "9581"  # fails the check digit: medium confidence

# name: (text, a piece of a value 1.8.0 replaced in this field, that must not be forwarded)
KEY_AND_HEADER = {
    "card written 3-2-4-7": (f"{VISA[:3]}-{VISA[3:5]}-{VISA[5:9]}-{VISA[9:]}", VISA[9:]),
    "card written 3 2 4 7": (f"{VISA[:3]} {VISA[3:5]} {VISA[5:9]} {VISA[9:]}", VISA[9:]),
}
KEY_ONLY = {
    "SSN after +1": ("+1 " + SSN, SSN[-4:]),
    "SSN after +44": ("+44 " + SSN, SSN[-4:]),
}
HEADER_ONLY = {
    "grouped card after an underscore": (f"card_{CARD[:4]} {CARD[4:8]} {CARD[8:12]} {CARD[12:]}", CARD[12:]),
    "dashed card before an underscore": (f"{CARD[:4]}-{CARD[4:8]}-{CARD[8:12]}-{CARD[12:]}_x", CARD[12:]),
}


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)


def _sent(httpx_mock, *, key: str | None = None, header: str | None = None, message: str = "hi") -> str:
    """The body and headers the stub provider received, as one text."""
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": message}]}
    headers = dict(BYOK)
    if key is not None:
        body["metadata"] = {key: "v"}
    if header is not None:
        headers["X-Note"] = header
    response = client.post("/v1/chat/completions", headers=headers, json=body)
    assert response.status_code == 200, response.text
    request = httpx_mock.get_requests()[-1]
    return request.content.decode() + "\n" + "\n".join(f"{k}: {v}" for k, v in request.headers.items())


@pytest.mark.parametrize("name", sorted({**KEY_AND_HEADER, **KEY_ONLY}))
def test_a_value_overlapped_by_a_detection_keys_ignore_is_not_forwarded_in_a_key(name, httpx_mock):
    text, piece = {**KEY_AND_HEADER, **KEY_ONLY}[name]

    sent = _sent(httpx_mock, key=text)

    assert piece not in sent, sent


@pytest.mark.parametrize("name", sorted({**KEY_AND_HEADER, **HEADER_ONLY}))
def test_a_value_overlapped_by_a_detection_headers_ignore_is_not_forwarded_in_a_header(name, httpx_mock):
    text, piece = {**KEY_AND_HEADER, **HEADER_ONLY}[name]

    sent = _sent(httpx_mock, header=text)

    assert piece not in sent, sent


@pytest.mark.parametrize("name", sorted({**KEY_AND_HEADER, **KEY_ONLY, **HEADER_ONLY}))
def test_the_same_values_in_message_text_are_replaced(name, httpx_mock):
    text, piece = {**KEY_AND_HEADER, **KEY_ONLY, **HEADER_ONLY}[name]

    sent = _sent(httpx_mock, message=f"note {text} end")

    assert piece not in sent, sent


def test_a_high_confidence_card_keeps_its_type_in_a_key(httpx_mock):
    text = f"{VISA[:3]}-{VISA[3:5]}-{VISA[5:9]}-{VISA[9:]}"

    sent = _sent(httpx_mock, key=text)

    assert "[CREDIT_CARD_" in sent, sent


@pytest.mark.parametrize(
    "key",
    ["415-555-2671", "10.0.0.1", "order_20240115", "550e8400-e29b-41d4-a716-446655440000"],
)
def test_keys_the_key_rule_ignores_are_forwarded_unchanged(key, httpx_mock):
    sent = _sent(httpx_mock, key=key)

    assert json.dumps({key: "v"}, separators=(",", ":")) in sent, sent


@pytest.mark.parametrize("value", ["4155552671", "req-550e8400-e29b-41d4-a716-446655440000"])
def test_header_values_the_header_rule_ignores_are_forwarded_unchanged(value, httpx_mock):
    sent = _sent(httpx_mock, header=value)

    assert f"x-note: {value}" in sent, sent


@pytest.mark.parametrize("mode", ["STATELESS_CRYPTO", "SCRUB"])
@pytest.mark.parametrize("name", ["SSN after +1", "card written 3-2-4-7"])
def test_other_masking_modes_apply_the_key_rule_the_same_way(name, mode, httpx_mock):
    text, piece = {**KEY_AND_HEADER, **KEY_ONLY}[name]
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "metadata": {text: "v"}}

    response = client.post("/v1/chat/completions", headers={**BYOK, "X-Shield-Masking-Mode": mode}, json=body)

    assert response.status_code == 200, response.text
    assert piece not in httpx_mock.get_requests()[-1].content.decode()


@pytest.mark.parametrize("unit", ["415 555 2671 ", "1 2 3 4 5 6 7 8 9 ", "219-09-1000-", "4111 1111 1111 1111 "])
def test_the_key_and_header_rules_stay_linear_on_long_runs_of_values(unit):
    """Each detection is judged at a few growths only; counted, not timed."""
    import sys

    from llm_shield_proxy.engines import header_scan
    from llm_shield_proxy.engines.pii_engine import PIIEngine

    engine = PIIEngine(enable_tier2=True, enable_tier3=False)
    counts = []
    for size in (16 * 1024, 32 * 1024):
        text = (unit * 10000)[:size]
        calls = [0]

        def profile(_frame, event, _arg, calls=calls):
            if event in ("call", "c_call"):
                calls[0] += 1

        sys.setprofile(profile)
        try:
            engine.detect_key_spans(text)
            header_scan._scan_piece(text, None, False)
        finally:
            sys.setprofile(None)
        counts.append(calls[0])

    assert counts[1] <= 2.2 * counts[0], counts
