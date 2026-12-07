"""Two detections that overlap: every character either one found is replaced, and restored.

The span resolver used to keep the span that starts first and drop any later span that
overlapped it. The part of the later span past the first one then reached the provider: an
entropy token that ends inside an email ("<token>-alice.smith@example.com") hid the email,
and "smith@example.com" went out. The part of a dropped span that no kept span covers is
now replaced too.

Each test sends a request through the proxy to a stub provider. The restore tests echo the
redacted text back, so the client must get its own text back in every masking mode that
restores, streamed and not, with the stream cut at every offset.
"""

from __future__ import annotations

import json
import random

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security.circuit_breaker import circuit_breaker_cache

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)

_ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


def _random_token(seed: int, length: int) -> str:
    """A high-entropy token with no known key prefix, the same on every run."""
    rng = random.Random(seed)
    return "Q" + "".join(rng.choice(_ALNUM) for _ in range(length - 1))


# The token is longer than an email's 64-character local part, so the email can only start
# after the dash; the entropy token runs to the dot and so overlaps the email.
TOKEN = _random_token(7, 70)
EMAIL_LOCAL_TAIL = "smith@example.com"
OVERLAP_TEXT = f"token {TOKEN}-alice.{EMAIL_LOCAL_TAIL} end"


def _forwarded(text: str, httpx_mock, headers: dict | None = None) -> str:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post(
        "/v1/chat/completions",
        headers={**BYOK, **(headers or {})},
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


@pytest.fixture(autouse=True)
def entropy_on(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


def test_a_value_that_an_earlier_detection_overlaps_never_reaches_the_provider(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)

    sent = _forwarded(OVERLAP_TEXT, httpx_mock)

    assert "smith" not in sent and "example.com" not in sent, sent
    assert TOKEN[:16] not in sent, sent
    assert sent.startswith("token [SECRET_KEY_") and sent.endswith("] end"), sent
    assert "[EMAIL_" in sent, sent


def test_text_with_no_overlapping_detections_is_redacted_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    text = f"token {TOKEN} and mail alice.{EMAIL_LOCAL_TAIL} please"

    sent = _forwarded(text, httpx_mock)

    assert sent == "token [SECRET_KEY_1] and mail [EMAIL_1] please", sent


def test_ordinary_text_is_forwarded_unchanged(httpx_mock):
    text = "Please summarise the meeting notes from Tuesday, version 2.3.1, room 4-12."

    assert _forwarded(text, httpx_mock) == text


# --- Restore ------------------------------------------------------------------------------

# Masking modes that give the value back to the client, as (header, synthetic default).
RESTORING_MODES = {
    "tags": ("STRUCTURAL_TAG", False),
    "synthetic": ("SYNTHETIC", True),
    "stateless crypto": ("STATELESS_CRYPTO", False),
}
# Modes that never give a value back: the client gets the stand-in.
ONE_WAY_MODES = {"scrub": "SCRUB", "hmac": "HMAC"}


def _echo(chunks):
    """A stub provider that echoes the text it received, as JSON or as an event stream."""

    def callback(request: httpx.Request) -> httpx.Response:
        received = json.loads(request.content)["messages"][0]["content"]
        if chunks is None:
            return httpx.Response(
                200,
                json={"choices": [{"index": 0, "message": {"role": "assistant", "content": received}}]},
            )
        pieces = chunks(received)
        assert "".join(pieces) == received
        events = "".join(
            "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": piece}}]}) + "\n\n"
            for piece in pieces
        )
        return httpx.Response(
            200, content=(events + "data: [DONE]\n\n").encode(), headers={"content-type": "text/event-stream"}
        )

    return callback


def _round_trip(text: str, mode: str, session: str, httpx_mock, chunks=None) -> tuple[str, str]:
    """(what the provider received, what the client got back)."""
    httpx_mock.add_callback(_echo(chunks), method="POST", url=OPENAI_CHAT)
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    if chunks is not None:
        body["stream"] = True
    response = client.post(
        "/v1/chat/completions",
        headers={**BYOK, "X-Session-ID": session, "X-Shield-Masking-Mode": mode},
        json=body,
    )
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    if chunks is None:
        return sent, response.json()["choices"][0]["message"]["content"]
    got = "".join(
        (choice.get("delta") or {}).get("content") or ""
        for line in response.text.splitlines()
        if line.startswith("data: {")
        for choice in json.loads(line[6:]).get("choices", [])
    )
    return sent, got


def _one_by_one(text: str) -> list[str]:
    return list(text)


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
def test_two_overlapping_values_are_restored_in_every_restoring_mode(mode, stream, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)

    sent, got = _round_trip(
        OVERLAP_TEXT, header, f"overlap-{mode}-{stream}", httpx_mock, _one_by_one if stream else None
    )

    assert "smith" not in sent and TOKEN[:16] not in sent, sent
    assert got == OVERLAP_TEXT, (sent, got)


@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
def test_two_overlapping_values_are_restored_wherever_the_stream_is_cut(mode, httpx_mock, monkeypatch):
    """The reply arrives in two events, cut at every offset of the two stand-ins and around them."""
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    session = f"overlap-cut-{mode}"
    sent, _ = _round_trip(OVERLAP_TEXT, header, session, httpx_mock)
    assert sent.startswith("token ") and sent.endswith(" end"), sent

    failures = []
    for cut in range(len(sent) + 1):
        httpx_mock.reset()
        circuit_breaker_cache.clear()  # the same request again and again is not an agent loop here
        _, got = _round_trip(OVERLAP_TEXT, header, session, httpx_mock, lambda text, cut=cut: [text[:cut], text[cut:]])
        if got != OVERLAP_TEXT:
            failures.append((cut, got))

    assert not failures, failures[:3]


# Another shape where one detection starts inside another and the part past it is kept:
# digits after an SSN that a card match also covered. It leaves two stand-ins with nothing
# between them.
OVERLAP_SHAPES = {
    "ssn then card digits": "ssn 536-22-8147-1234 ok",
}


@pytest.mark.parametrize("shape", sorted(OVERLAP_SHAPES))
@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
def test_other_overlap_shapes_are_restored_wherever_the_stream_is_cut(shape, mode, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    text = OVERLAP_SHAPES[shape]
    session = f"overlap-shape-{mode}-{shape}"
    sent, got = _round_trip(text, header, session, httpx_mock)
    assert got == text, (sent, got)
    assert sent.startswith(text.split()[0] + " ") and sent.endswith(" ok"), sent
    assert "alice" not in sent and "8147" not in sent and TOKEN[:12] not in sent, sent

    failures = []
    for cut in range(len(sent) + 1):
        httpx_mock.reset()
        circuit_breaker_cache.clear()
        _, got = _round_trip(text, header, session, httpx_mock, lambda reply, cut=cut: [reply[:cut], reply[cut:]])
        if got != text:
            failures.append((cut, got))

    assert not failures, (sent, failures[:3])


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
@pytest.mark.parametrize("mode", sorted(ONE_WAY_MODES))
def test_a_one_way_mode_replaces_both_overlapping_values_and_gives_neither_back(mode, stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "hmac-test-secret-not-a-real-one")

    sent, got = _round_trip(
        OVERLAP_TEXT, ONE_WAY_MODES[mode], f"overlap-{mode}-{stream}", httpx_mock, _one_by_one if stream else None
    )

    for text in (sent, got):
        assert "smith" not in text and "example.com" not in text and TOKEN[:16] not in text, text
    assert sent.startswith("token [") and sent.endswith("] end"), sent


# A part kept from an overlapping detection that a letter or digit touches. A private-key header
# has no right boundary, so it can be written against a word: the part of it past a secret or
# a card would get a stand-in that is part of a longer word. In synthetic mode the value before
# it was not restored either, and a streamed reply with response redaction kept a bracket tag
# next to it. That part is left as 1.8.0 left it, and the values restore as in 1.8.0. The
# values are built from parts at run time.
_KEY_HEADER = "-----" + "BEGIN RSA PRIVATE KEY" + "-----"
GLUED_PART_SHAPES = {
    "secret, key header, letter": "agh" + "r_Bt2zhVfubsTMAjjRkQPho30pqHxopd30I172-" + _KEY_HEADER + "b",
    "card, key header, digits": (
        "a411-16-4592-0223625 " + _KEY_HEADER + "5076:bd8f:4a72:fbd5:8269:35e6:86e8:c7ec " + "AK" + "IAOQ4IV4ZSFS22U95Wb"
    ),
}


# Response redaction scans the reply for values: a synthetic stand-in looks like one and is
# rewritten, in 1.8.0 too, and a crypto token is replaced as a secret. So it is tested with tags.
@pytest.mark.parametrize("shape", sorted(GLUED_PART_SHAPES))
@pytest.mark.parametrize(
    "mode, response_redaction",
    [("tags", False), ("tags", True), ("synthetic", False)],
    ids=["tags", "tags with response redaction", "synthetic"],
)
def test_a_part_glued_to_a_word_does_not_stop_the_restore(shape, mode, response_redaction, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    text = GLUED_PART_SHAPES[shape]
    session = f"glued-part-{mode}-{shape}-{response_redaction}"
    sent, got = _round_trip(text, header, session, httpx_mock)
    assert got == text, (sent, got)

    failures = []
    for cut in range(len(sent) + 1):
        httpx_mock.reset()
        circuit_breaker_cache.clear()
        _, got = _round_trip(text, header, session, httpx_mock, lambda reply, cut=cut: [reply[:cut], reply[cut:]])
        if got != text:
            failures.append((cut, got))
    _, got = _round_trip(text, header, session, httpx_mock, lambda reply: list(reply))
    if got != text:
        failures.append(("one character per event", got))

    assert not failures, (sent, failures[:3])


@pytest.mark.parametrize("shape", sorted(GLUED_PART_SHAPES))
def test_a_part_glued_to_a_word_is_restored_in_stateless_crypto_mode(shape, httpx_mock, monkeypatch):
    """Without response redaction (crypto tokens and the reply scan do not mix, as in 1.8.0)."""
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)
    text = GLUED_PART_SHAPES[shape]
    sent, got = _round_trip(text, "STATELESS_CRYPTO", f"glued-part-crypto-{shape}", httpx_mock)
    assert got == text, (sent, got)


def test_a_secret_after_an_email_is_redacted_past_the_email(httpx_mock, monkeypatch):
    """The part of an entropy detection past an earlier email is replaced too, not only the
    part of a Tier 1 detection: in 1.8.0 the secret after the email reached the provider."""
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    secret = _random_token(11, 44)

    sent = _forwarded(f"x alice.{EMAIL_LOCAL_TAIL}-{secret} y", httpx_mock)

    assert secret[:12] not in sent and secret[-12:] not in sent, sent
    assert "smith" not in sent and "[EMAIL_" in sent, sent
