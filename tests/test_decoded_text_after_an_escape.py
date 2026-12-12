"""A value right after a JSON escape inside base64, percent-encoded or HTML-entity text is found.

The decoders read the decoded text with the 1.8.0 patterns. Their left boundary takes the "n" of
"\\n" for a word character, so an SSN, card number, IP address, AWS key, IBAN or UK NINO right
after an escape in the decoded text was not found, and the encoded run reached the provider as
it came. Text read as it stands has the escape-aware form since the JSON-escape fix
(test_value_after_json_escape.py). The decoded text now has it too, and only where it holds a
backslash: decoded text without one is read exactly as before.
"""

from __future__ import annotations

import base64
import json
import random
import time
from typing import Any, Dict
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import pii_engine as pe

client = TestClient(app)

BS = chr(92)
CHAT = "https://api.openai.com/v1/chat/completions"
# Built at run time: a key-shaped literal is not written into the repository.
BYOK = {"Authorization": "Bearer " + "sk-" + "proj-" + "decoded-escape-key"}

VALUES = {
    "ssn": "123-45-6789",
    "ip": "10.0.0.5",
    "card": "4111" + "1111" + "1111" + "1111",
    "aws-key": "AKIA" + "IOSFODNN7EXAMPLE",
    "iban": "GB82" + "WEST12345698765432",
    "uk-nino": "AB" + "123456C",
}
ESCAPES = {"n": BS + "n", "t": BS + "t", "r": BS + "r", "b": BS + "b", "f": BS + "f", "u000a": BS + "u000a"}
KINDS = {"base64": "BASE64_OBFUSCATED_PII", "percent": "PERCENT_OBFUSCATED_PII", "entity": "ENTITY_OBFUSCATED_PII"}


def _encode(decoder: str, decoded: str) -> str:
    if decoder == "base64":
        return base64.b64encode(decoded.encode()).decode()
    if decoder == "percent":
        return quote(decoded, safe="")
    return decoded.replace(BS, "&#92;").replace(" ", "&#32;")


def _the_run_is_replaced(text: str, run: str, decoder: str) -> bool:
    """The run is inside one span: its own type, or a high-entropy token that wins the overlap."""
    start = text.index(run)
    return any(
        kind in (KINDS[decoder], "SECRET_KEY") and begin <= start and start + len(run) <= end
        for begin, end, kind, _value in pe.pii_engine.detect_spans(text, metered=False)
    )


@pytest.mark.parametrize("value", list(VALUES))
@pytest.mark.parametrize("escape", list(ESCAPES))
@pytest.mark.parametrize("decoder", list(KINDS))
def test_a_value_after_an_escape_in_decoded_text_is_found(decoder, escape, value):
    run = _encode(decoder, "id:" + ESCAPES[escape] + VALUES[value])
    assert _the_run_is_replaced("please check " + run + " thanks", run, decoder)


@pytest.mark.parametrize("decoder", list(KINDS))
def test_a_value_after_an_escaped_backslash_in_decoded_text_is_found_as_before(decoder):
    run = _encode(decoder, "id:" + BS + BS + VALUES["ssn"])
    assert _the_run_is_replaced("see " + run, run, decoder)


@pytest.mark.parametrize("decoder", list(KINDS))
def test_an_escaped_backslash_then_n_is_no_escape_in_decoded_text(decoder):
    """Two backslashes are one backslash, so the "n" after them is a letter before the digits."""
    run = _encode(decoder, "id:" + BS + BS + "n" + VALUES["ssn"])
    assert not _the_run_is_replaced("see " + run, run, decoder)


def test_a_value_after_an_escape_in_nested_base64_is_found():
    inner = base64.b64encode(("SSN:" + BS + "n" + VALUES["ssn"]).encode())
    run = base64.b64encode(inner).decode()
    assert _the_run_is_replaced("blob " + run, run, "base64")


@pytest.mark.parametrize(
    "decoded",
    [
        "id:n" + VALUES["ssn"],
        "id: " + VALUES["ssn"],
        "note x" + VALUES["aws-key"],
        "C:/temp/nancy@example.com",
        "nothing to see here at all",
    ],
)
def test_decoded_text_without_a_backslash_is_read_with_the_patterns_as_written(monkeypatch, decoded):
    """The escape-aware forms are not consulted, so what is found there is what 1.8.0 found."""
    patterns = [entry for entry in pe.TIER1_PATTERNS if not isinstance(entry[1], pe._Gated)]
    expected = any(pattern.search(decoded) for _entity_type, pattern in patterns)

    def no_escape_forms(_pattern: Any) -> Any:
        raise AssertionError("escape-aware form used on decoded text without a backslash")

    monkeypatch.setattr(pe, "_escape_aware", no_escape_forms)
    assert pe._found_in_decoded(decoded, patterns) is expected


def test_the_decoders_patterns_have_the_rewritten_boundary_only_at_their_start():
    """_found_in_decoded tries the escape-aware forms right after each escape only. That finds
    all they find where the patterns as written found nothing, because the only difference is
    the left boundary at the start of the pattern."""
    for _entity_type, pattern in pe.TIER1_PATTERNS:
        if isinstance(pattern, pe._Gated):
            continue
        rest = pattern.pattern[len(pe._ASCII_LEFT_BOUNDARY):] if pe._on_an_escape(pattern) else pattern.pattern
        assert not any(old in rest for old, _new in pe._ESCAPE_AWARE_REWRITES), pattern.pattern


def test_the_escape_aware_forms_are_tried_right_after_each_escape():
    patterns = [entry for entry in pe.TIER1_PATTERNS if not isinstance(entry[1], pe._Gated)]
    for decoded in (
        "a" + BS + "nb" + BS + "t" + VALUES["ssn"],
        BS + "u00e9x" + BS + "u000a" + VALUES["ip"] + BS + "n",
        "C:" + BS + BS + "n" + BS + "r" + VALUES["aws-key"],
    ):
        assert pe._found_in_decoded(decoded, patterns)
    for decoded in ("a" + BS + "nx" + VALUES["ssn"], BS + "u00z" + VALUES["ip"], BS + BS + "t" + VALUES["card"]):
        assert not pe._found_in_decoded(decoded, patterns)


def test_one_search_per_pattern_finds_what_the_escape_aware_form_finds_after_each_escape():
    """_after_an_escape writes the escape in front of the escape-aware form. It finds a match
    exactly where the escape-aware form matches right after one of the escapes in the text."""
    patterns = [entry for entry in pe.TIER1_PATTERNS if not isinstance(entry[1], pe._Gated)]
    twins = [twin for _entity_type, pattern in patterns if (twin := pe._escape_aware(pattern)) is not pattern]
    forms = [form for _entity_type, pattern in patterns if (form := pe._after_an_escape(pattern)) is not None]
    assert len(forms) == len(twins) > 0
    chosen = random.Random(1291)
    pieces = list("abnrtu0123456789-.:@ ") + [BS] * 4 + list(ESCAPES.values()) + list(VALUES.values())
    found = 0
    for _ in range(4000):
        text = "".join(chosen.choice(pieces) for _ in range(chosen.randint(2, 12)))
        expected = any(twin.match(text, escape.end()) for escape in pe._AN_ESCAPE.finditer(text) for twin in twins)
        assert any(form.search(text) for form in forms) is expected, text
        found += expected
    assert found > 0


def test_the_escapes_tried_in_decoded_text_are_the_escapes_of_the_boundary():
    """_AN_ESCAPE, where the escape-aware forms are tried, covers every escape after which the
    escape-aware boundary lets an SSN start, and nothing else."""
    ssn = next(
        pattern for entity_type, pattern in pe.TIER1_PATTERNS if entity_type == "SSN" and not isinstance(pattern, pe._Gated)
    )
    twin = pe._escape_aware(ssn)
    bodies = [chr(c) for c in range(33, 127) if chr(c) != BS] + ["u000a", "u00E9", "u00g1", "u12"]
    for body in bodies:
        text = "x" + BS + body + VALUES["ssn"]
        if ssn.search(text):
            continue  # a boundary as written already: nothing to try after it
        assert bool(pe._AN_ESCAPE.fullmatch(BS + body)) is bool(twin.search(text)), body


def test_a_custom_pattern_is_searched_as_written_in_decoded_text():
    custom = [("EMPLOYEE_ID", pe.re.compile(r"EMP-\d{6}"))]
    assert pe._found_in_decoded("id:" + BS + "nEMP-123456", custom)
    assert not pe._found_in_decoded("id:" + BS + "nEMP-12", custom)


def test_one_megabyte_of_encoded_escapes_is_scanned_in_linear_time():
    """Each decoded probe is bounded (8,192 characters, or the edges of a longer run), and
    the escape-aware forms are linear: 1 MB of runs that decode to escapes and digits with no
    value in them, the worst case for the second search, stays within seconds."""
    decoded = (BS + "n1" + BS + "t22" + BS + "u000a333") * 300
    percent = quote(decoded, safe="")[:8000]
    entity = decoded.replace(BS, "&#92;")[:8000]
    b64 = base64.b64encode(decoded.encode()).decode()[:8000]
    b64_dense = base64.b64encode(((BS + "n1") * 2000).encode()).decode()[:8000]
    unit = percent + " " + entity + " " + b64 + " " + b64_dense + " "
    text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]
    start = time.perf_counter()
    pe.pii_engine.detect_spans(text, metered=False)
    elapsed = time.perf_counter() - start
    assert elapsed < 10, f"{elapsed:.1f} s"


# ---------------------------------------------------------------------------
# At the HTTP boundary: HTTP in, stub provider out.


def _tag_mode(monkeypatch) -> None:
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")


def _sent(httpx_mock) -> Dict[str, Any]:
    return json.loads(httpx_mock.get_requests()[0].content.decode("utf-8"))


def _post(httpx_mock, body: Dict[str, Any], headers: Dict[str, str] = BYOK) -> Dict[str, Any]:
    httpx_mock.add_response(method="POST", url=CHAT, json={"choices": [{"message": {"content": "ok"}}]})
    response = client.post("/v1/chat/completions", headers=headers, json=body)
    assert response.status_code == 200
    return _sent(httpx_mock)


HTTP_CASES = {
    "base64-newline-ssn": ("base64", BS + "n", VALUES["ssn"]),
    "percent-tab-aws-key": ("percent", BS + "t", VALUES["aws-key"]),
    "entity-u000a-card": ("entity", BS + "u000a", VALUES["card"]),
    "base64-b-iban": ("base64", BS + "b", VALUES["iban"]),
}


@pytest.mark.parametrize("case", list(HTTP_CASES))
def test_message_content_with_an_encoded_value_after_an_escape_is_replaced(httpx_mock, monkeypatch, case):
    _tag_mode(monkeypatch)
    decoder, escape, value = HTTP_CASES[case]
    run = _encode(decoder, "id:" + escape + value)

    sent = _post(httpx_mock, {"model": "gpt-4o", "messages": [{"role": "user", "content": f"check {run} now"}]})

    assert sent["messages"][0]["content"] == f"check [{KINDS[decoder]}_1] now"


@pytest.mark.parametrize("case", list(HTTP_CASES))
def test_tool_call_arguments_with_an_encoded_value_after_an_escape_are_replaced(httpx_mock, monkeypatch, case):
    _tag_mode(monkeypatch)
    decoder, escape, value = HTTP_CASES[case]
    run = _encode(decoder, "id:" + escape + value)
    call = {"id": "c1", "type": "function", "function": {"name": "send", "arguments": json.dumps({"blob": run})}}
    body = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": None, "tool_calls": [call]}],
    }

    arguments = _post(httpx_mock, body)["messages"][1]["tool_calls"][0]["function"]["arguments"]

    assert json.loads(arguments) == {"blob": f"[{KINDS[decoder]}_1]"}


def test_an_allowed_value_after_an_escape_in_an_encoded_run_is_still_replaced(httpx_mock, monkeypatch):
    """REDACTION_ALLOW_VALUES never keeps an encoded run, whatever it decodes to."""
    _tag_mode(monkeypatch)
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", VALUES["ssn"])
    run = _encode("base64", "id:" + BS + "n" + VALUES["ssn"])

    sent = _post(httpx_mock, {"model": "gpt-4o", "messages": [{"role": "user", "content": f"{VALUES['ssn']} {run}"}]})

    assert sent["messages"][0]["content"] == f"{VALUES['ssn']} [BASE64_OBFUSCATED_PII_1]"


def test_redaction_disabled_types_still_turns_off_one_encoded_type(httpx_mock, monkeypatch):
    _tag_mode(monkeypatch)
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "BASE64_OBFUSCATED_PII")
    run, other = _encode("base64", "id:" + BS + "n" + VALUES["ssn"]), _encode("entity", "id:" + BS + "n" + VALUES["ssn"])

    sent = _post(httpx_mock, {"model": "gpt-4o", "messages": [{"role": "user", "content": f"{run} and {other}"}]})

    assert sent["messages"][0]["content"] == f"{run} and [ENTITY_OBFUSCATED_PII_1]"


NORMAL = {
    "base64-of-prose": _encode("base64", "hello from the docs team"),
    "percent-path-with-backslash": quote("C:" + BS + "Users" + BS + "docs" + BS + "notes.txt", safe=""),
    "entity-quotes": "&quot;title&quot;",
    "percent-newline-escape-no-value": quote("line one" + BS + "nline two", safe=""),
}


@pytest.mark.parametrize("case", list(NORMAL))
def test_encoded_text_without_a_value_is_forwarded_unchanged(httpx_mock, monkeypatch, case):
    _tag_mode(monkeypatch)
    content = "see " + NORMAL[case] + " please"

    sent = _post(httpx_mock, {"model": "gpt-4o", "messages": [{"role": "user", "content": content}]})

    assert sent["messages"][0]["content"] == content


@pytest.fixture
def virtual_key(monkeypatch) -> Dict[str, str]:
    """A proxy key, so the request headers are scanned as on a deployed proxy."""
    key = "vk-decoded-escape"
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "redact")
    monkeypatch.setattr(settings, "REQUEST_HEADER_SCAN_EXEMPT", "")
    for name in ("ENABLE_FINOPS_METERING", "ENABLE_RETRY_FAILOVER", "ENABLE_CANARY_TRIPWIRE", "ENABLE_BLAST_RADIUS_LIMITS"):
        monkeypatch.setattr(settings, name, False)
    return {"Authorization": f"Bearer {key}"}


def test_a_header_value_with_an_encoded_value_after_an_escape_is_redacted(httpx_mock, virtual_key):
    run = _encode("base64", "id:" + BS + "n" + VALUES["ssn"])

    _post(httpx_mock, {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
          headers={**virtual_key, "X-Request-Note": run})

    assert run not in httpx_mock.get_requests()[0].headers.get("x-request-note", "")


def test_a_reply_with_an_encoded_value_after_an_escape_is_redacted(httpx_mock, monkeypatch):
    """ENABLE_RESPONSE_PII_REDACTION: the reply is read by the same decoders."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    run = _encode("percent", "id:" + BS + "n" + VALUES["ssn"])
    reply = {"choices": [{"index": 0, "message": {"role": "assistant", "content": f"see {run} now"}}]}
    httpx_mock.add_response(method="POST", url=CHAT, json=reply)

    response = client.post(
        "/v1/chat/completions", headers=BYOK, json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}
    )

    content = response.json()["choices"][0]["message"]["content"]
    assert run not in content
    assert content.startswith("see ") and content.endswith(" now")


def test_a_streamed_reply_with_an_encoded_value_after_an_escape_is_redacted(httpx_mock, monkeypatch):
    """ENABLE_RESPONSE_PII_REDACTION on a streamed reply: the text deltas go through the same decoders."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    run = _encode("base64", "id:" + BS + "n" + VALUES["ssn"])
    frames = [
        "data: " + json.dumps({"id": "x", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta}]})
        + "\n\n"
        for delta in ({"role": "assistant", "content": "see "}, {"content": run}, {"content": " now"})
    ]
    httpx_mock.add_response(
        method="POST",
        url=CHAT,
        stream=IteratorStream([frame.encode() for frame in frames] + [b"data: [DONE]\n\n"]),
        headers={"content-type": "text/event-stream"},
    )

    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
    )

    content = "".join(
        choice["delta"].get("content") or ""
        for line in response.text.splitlines()
        if line.startswith("data: {")
        for choice in json.loads(line[6:]).get("choices", [])
    )
    assert run not in content
    assert content.startswith("see ") and content.endswith(" now")
