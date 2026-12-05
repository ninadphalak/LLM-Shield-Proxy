"""Values the Tier 1 detectors used to miss, checked at the HTTP boundary.

Each test sends a request through the proxy (or the guard API) to a stub provider and reads
what the provider received, or what the client received when the value comes from the
provider. Each fix has a test that proves the value no longer leaks and a test that
ordinary traffic of the same shape is unchanged.
"""

from __future__ import annotations

import base64
import json
import random
import re
import time

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import PIIEngine
from llm_shield_proxy.engines.vault import Vault

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
GUARD = {"X-Session-ID": "detector-misses", "Authorization": "Bearer dev-key"}

client = TestClient(app)


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    """Placeholders rather than synthetic values, so a test can read the entity type."""
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)


def _forwarded(text: str, httpx_mock) -> str:
    """The message text the stub provider received."""
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


def _guard_redacted(text: str, monkeypatch) -> str:
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    response = client.post("/v1/guard/redact", headers=GUARD, json={"texts": [text]})
    assert response.status_code == 200, response.text
    return response.json()["texts"][0]


def _reply_seen_by_client(reply_text: str, httpx_mock, monkeypatch) -> str:
    """A provider reply carrying `reply_text`, with response redaction on."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    httpx_mock.add_response(
        method="POST",
        url=OPENAI_CHAT,
        json={"choices": [{"index": 0, "message": {"role": "assistant", "content": reply_text}}]},
    )
    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "list them"}]},
    )
    assert response.status_code == 200, response.text
    return response.json()["choices"][0]["message"]["content"]


# --- Long lists joined without spaces --------------------------------------------------
#
# A run of more than 8,192 characters from the base64 alphabet used to have only its first
# and last 256 characters scanned, whatever it contained. Digits, dashes, slashes and
# underscores are in that alphabet, so a list of SSNs or phone numbers joined by dashes or
# slashes, with empty cells at both ends, reached the provider whole.


def _joined_list(separator: str, size: int = 100 * 1024) -> tuple[str, str]:
    """`size` characters of SSNs joined by `separator`, empty cells at both ends."""
    edge = separator.join(["n/a"] * 80)
    values = [f"219-09-{1000 + i % 9000:04d}" for i in range(size // 12)]
    middle = values[len(values) // 2]
    text = separator.join([edge, *values, edge])
    assert text.index(middle) > 8192 and len(text) - text.index(middle) > 8192
    return text, middle


@pytest.mark.parametrize("separator", ["-", "/", "_"], ids=["dash", "slash", "underscore"])
def test_a_value_inside_a_long_joined_list_never_reaches_the_provider(separator, httpx_mock):
    text, middle = _joined_list(separator)

    sent = _forwarded(text, httpx_mock)

    assert middle not in sent


def test_the_guard_api_redacts_inside_a_long_joined_list(monkeypatch):
    text, middle = _joined_list("-", size=20 * 1024)

    redacted = _guard_redacted(text, monkeypatch)

    assert middle not in redacted


def test_a_value_inside_a_long_joined_list_in_a_reply_is_redacted(httpx_mock, monkeypatch):
    text, middle = _joined_list("-", size=20 * 1024)

    seen = _reply_seen_by_client(text, httpx_mock, monkeypatch)

    assert middle not in seen


def test_the_interior_of_a_binary_attachment_is_forwarded_unchanged(httpx_mock):
    """Encoded binary keeps its treatment: the interior is not scanned as text."""
    blob = base64.b64encode(random.Random(7).randbytes(12_000)).decode()
    interior = blob[1000:-1000]

    sent = _forwarded(f"attachment {blob} end", httpx_mock)

    assert interior in sent


# A run of identifiers that happens to be valid base64 (both letter cases, few digits, and
# it decodes) was still taken for an attachment, so only its edges were scanned. Only a run
# whose decoded bytes are a file (a known format's signature, or bytes close to random) keeps
# its interior out of the text scan.

_FILLER_CELL = "Ab12cd"
LONG_RUN_VALUES = {"ssn": "219-09-9999", "card": "4111-1111-1111-1111"}


def _identifier_run(value: str, offset: int | None = None, cells: int = 2000) -> str:
    """About 28 KB of dash-joined cells with `value` starting at `offset` (default: middle)."""
    run = "-".join([_FILLER_CELL] * (2 * cells))
    offset = len(run) // 2 if offset is None else offset
    offset -= offset % (len(_FILLER_CELL) + 1)  # start on a cell boundary
    return run[:offset] + value + "-" + run[offset:]


def _as_tool_argument(text: str) -> dict:
    call = {"id": "c", "type": "function", "function": {"name": "save", "arguments": json.dumps({"ids": text})}}
    return {"role": "assistant", "content": None, "tool_calls": [call]}


def _as_tool_result(text: str) -> dict:
    return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": text}]}


@pytest.mark.parametrize("place", ["message text", "tool argument", "tool result"])
@pytest.mark.parametrize("kind", sorted(LONG_RUN_VALUES))
def test_a_value_inside_a_long_run_of_identifiers_never_reaches_the_provider(kind, place, httpx_mock):
    value = LONG_RUN_VALUES[kind]
    text = _identifier_run(value)
    message = {
        "message text": {"role": "user", "content": text},
        "tool argument": _as_tool_argument(text),
        "tool result": _as_tool_result(text),
    }[place]
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})

    response = client.post("/v1/chat/completions", headers=BYOK, json={"model": "gpt-4o", "messages": [message]})

    assert response.status_code == 200, response.text
    assert value not in httpx_mock.get_requests()[0].content.decode()


@pytest.mark.parametrize("where", ["start", "255", "256", "257", "middle", "end-257", "end-256", "end-255", "end"])
def test_a_value_at_any_offset_of_a_long_run_never_reaches_the_provider(where, httpx_mock):
    value = LONG_RUN_VALUES["ssn"]
    length = len(_identifier_run(value)) - len(value) - 1
    offset = {"start": 0, "middle": None, "end": length}.get(where)
    if where.isdigit():
        offset = int(where)
    elif where.startswith("end-"):
        offset = length - int(where[4:])

    sent = _forwarded(_identifier_run(value, offset), httpx_mock)

    assert value not in sent


def test_fail_open_does_not_reopen_the_long_run(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")

    sent = _forwarded(_identifier_run(LONG_RUN_VALUES["card"]), httpx_mock)

    assert LONG_RUN_VALUES["card"] not in sent


@pytest.mark.parametrize("kind", ["png", "pdf"])
def test_a_base64_image_or_pdf_in_message_text_is_forwarded_unchanged_and_fast(kind, httpx_mock, monkeypatch):
    """Encoded files keep their treatment: the interior is not scanned, and costs little."""
    from tests.test_pii_lists_are_not_blobs import _pdf, _png

    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    data = {"png": _png, "pdf": _pdf}[kind](750_000, random.Random(11))
    blob = base64.b64encode(data).decode()
    text = f"attachment {blob} end"

    started = time.perf_counter()
    sent = _forwarded(text, httpx_mock)
    elapsed = time.perf_counter() - started

    assert sent == text
    # Measured at about 0.1 s here; a text scan of the same megabyte takes several times that.
    assert elapsed < 2.0, f"{elapsed:.2f} s"


# --- SSNs joined by a dash or a space -------------------------------------------------
#
# The card pattern accepts a dash or a space between any two digits, so two SSNs joined that
# way (18 digits) were redacted as one CREDIT_CARD. Nothing leaked, but the provider was told
# a card number was there, and with synthetic masking it received a fake card.


@pytest.mark.parametrize("separator", ["-", " "], ids=["dash", "space"])
def test_ssns_joined_by_a_dash_or_space_are_each_redacted_as_an_ssn(separator, httpx_mock):
    sent = _forwarded(separator.join(["219-09-1000", "219-09-1001", "219-09-1002"]), httpx_mock)

    assert re.fullmatch(re.escape(separator).join([r"\[SSN_\d+\]"] * 3), sent), sent


def test_a_card_number_written_in_groups_is_still_a_card(httpx_mock):
    sent = _forwarded("pay with 4556-7375-8689-9855 or 4556 7375 8689 9855", httpx_mock)

    assert re.fullmatch(r"pay with \[CREDIT_CARD_\d+\] or \[CREDIT_CARD_\d+\]", sent), sent


# --- Phone extensions ------------------------------------------------------------------
#
# "415-555-2671x204" was not redacted at all: the letter after the last digit failed the
# right boundary. With " ext. 204" the number was redacted and the extension was left.


@pytest.mark.parametrize("number", ["415-555-2671x204", "(415) 555-2671 ext. 204", "+1 415 555 2671 Ext 204"])
def test_a_phone_number_with_an_extension_is_redacted_whole(number, httpx_mock):
    sent = _forwarded(f"call {number} today", httpx_mock)

    assert re.fullmatch(r"call \[PHONE_\d+\] today", sent), sent


def test_screen_sizes_are_not_phone_numbers(httpx_mock):
    text = "a 1920x1080 or 3840x2160 display, 1024x768 fallback"

    assert _forwarded(text, httpx_mock) == text


# --- International phone numbers -------------------------------------------------------
#
# The PHONE pattern knew only the 3-3-4 grouping. A number written the way most countries
# write it reached the provider whole ("+33 1 42 68 53 07", "+49 30 901820",
# "+91 98765 43210") or with its country and area code left in ("+44 20" of
# "+44 20 7946 0958").


@pytest.mark.parametrize(
    "number",
    [
        "+44 20 7946 0958",
        "+44 (0)20 7946 0958",
        "+33 1 42 68 53 07",
        "+49 30 901820",
        "+91 98765 43210",
        "+61 4 1234 5678",
        "+81 3-1234-5678",
        "+55 11 91234-5678",
        "+86 138 0013 8000",
        "+7 495 123-45-67",
    ],
)
def test_an_international_phone_number_is_redacted_whole(number, httpx_mock):
    sent = _forwarded(f"call {number} today", httpx_mock)

    assert re.fullmatch(r"call \[PHONE_\d+\] today", sent), sent


def test_short_signed_numbers_are_not_phone_numbers(httpx_mock):
    text = "diff +12 -3, score +5 points, C++ 17, x +1 2 3, offsets +0.25 0.5 0.75 and +1.5 2.0 3.25 4.75"

    assert _forwarded(text, httpx_mock) == text


# --- Provider keys and GitHub tokens with newer prefixes -----------------------------
#
# Tier 1 knew only the legacy "sk-" key and the classic "ghp_" GitHub token. OpenAI project
# and service-account keys, Anthropic keys, and GitHub OAuth, app and refresh tokens reached
# the provider unless the Tier 2 entropy check happened to flag them.

TOKENS = {
    "openai project key": "sk-proj-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3_rS5tU7vW9xY1zA3",
    "openai service account key": "sk-svcacct-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3_rS5",
    "anthropic key": "sk-ant-api03-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3-rS5tU7-AAAA",
    "github oauth token": "gh" + "o_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github server token": "gh" + "s_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github user token": "gh" + "u_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github refresh token": "gh" + "r_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
}


@pytest.mark.parametrize("name", sorted(TOKENS))
def test_a_provider_key_or_github_token_never_reaches_the_provider_with_tier1_alone(name, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)

    sent = _forwarded(f'export TOKEN="{TOKENS[name]}"', httpx_mock)

    assert TOKENS[name] not in sent
    assert re.fullmatch(r'export TOKEN="\[(AWS_API_KEY|GITHUB_PAT)_\d+\]"', sent), sent


def test_words_with_the_same_prefixes_are_not_tokens(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    text = "see sk-proj-readme, sk-ant-docs, gho_short and the ghs_ prefix"

    assert _forwarded(text, httpx_mock) == text


# --- Private keys ----------------------------------------------------------------------
#
# SSH_PRIVATE_KEY matched only the BEGIN line. The key itself, the base64 body, reached the
# provider unless Tier 2 flagged its lines by entropy.

# Built from parts so the source holds no credential-shaped string (see test_needle_registry).
_BEGIN = "-----" + "BEGIN"
_KEY_BODY = base64.b64encode(random.Random(3).randbytes(1190)).decode()
_KEY_LINES = "\n".join(_KEY_BODY[i : i + 64] for i in range(0, len(_KEY_BODY), 64))
RSA_KEY = f"{_BEGIN} RSA PRIVATE KEY-----\n{_KEY_LINES}\n-----END RSA PRIVATE KEY-----"
ENCRYPTED_KEY = (
    f"{_BEGIN} RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
    f"DEK-Info: AES-128-CBC,2B3C4D5E6F708192A3B4C5D6E7F80912\n\n{_KEY_LINES}\n-----END RSA PRIVATE KEY-----"
)


def _any_key_line_in(text: str) -> bool:
    return any(line in text for line in _KEY_LINES.splitlines())


@pytest.mark.parametrize(
    "text",
    [
        f"my key:\n{RSA_KEY}\nthanks",
        f"my key:\n{ENCRYPTED_KEY}\nthanks",
        f"my key:\n{RSA_KEY.replace('RSA PRIVATE', 'OPENSSH PRIVATE')}\nthanks",
        f"my key:\n{RSA_KEY.replace('RSA PRIVATE KEY', 'PGP PRIVATE KEY BLOCK')}\nthanks",
    ],
    ids=["rsa", "encrypted", "openssh", "pgp"],
)
def test_a_private_key_never_reaches_the_provider_with_tier1_alone(text, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)

    sent = _forwarded(text, httpx_mock)

    assert re.fullmatch(r"my key:\n\[SSH_PRIVATE_KEY_\d+\]\nthanks", sent), sent


def test_a_private_key_inside_json_tool_arguments_never_reaches_the_provider(httpx_mock, monkeypatch):
    """Tool arguments are JSON text, so the key's line breaks arrive as literal \\n."""
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    call = {"id": "c", "type": "function", "function": {"name": "save", "arguments": json.dumps({"key": RSA_KEY})}}

    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "assistant", "content": None, "tool_calls": [call]}]},
    )

    assert response.status_code == 200, response.text
    assert not _any_key_line_in(httpx_mock.get_requests()[0].content.decode())


def test_a_truncated_private_key_is_redacted_and_the_question_after_it_is_not(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    partial = "\n".join(_KEY_LINES.splitlines()[:5])

    sent = _forwarded(f"{_BEGIN} PRIVATE KEY-----\n{partial}\nWhy does ssh reject it?", httpx_mock)

    assert re.fullmatch(r"\[SSH_PRIVATE_KEY_\d+\]\nWhy does ssh reject it\?", sent), sent


def test_public_keys_and_certificates_are_forwarded_unchanged(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    text = (
        "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----\n"
        "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----"
    )

    assert _forwarded(text, httpx_mock) == text


# --- Values glued to a word by an underscore --------------------------------------------
#
# The boundary check treated "_" as a letter, so a value in a snake_case name or a file name
# had no boundary and reached the provider: "w2_536-22-8147.pdf", "phone_+14155552671".

GLUED_BY_UNDERSCORE = {
    "ssn in a file name": ("w2_536-22-8147.pdf", "536-22-8147"),
    "email in a file name": ("export_marta.kowalczyk@example.org_2024.csv", "marta.kowalczyk@example.org"),
    "e164 phone after a word": ("voicemail_+14155552671.wav", "+14155552671"),
    "grouped phone between words": ("call_415-555-2671_notes", "415-555-2671"),
    "international phone after a word": ("contact_+44 20 7946 0958", "+44 20 7946 0958"),
    "grouped card after a word": ("card_4556-7375-8689-9855", "4556-7375-8689-9855"),
    "ipv4 between words": ("host_203.0.113.47_up", "203.0.113.47"),
    "nino after a word": ("ni_AB123456C", "AB123456C"),
    "iban after a word": ("iban_GB82WEST12345698765432", "GB82WEST12345698765432"),
    "mrn after a word": ("mrn_123-45-67A", "123-45-67A"),
}


@pytest.mark.parametrize("name", sorted(GLUED_BY_UNDERSCORE))
def test_a_value_glued_to_a_word_by_an_underscore_never_reaches_the_provider(name, httpx_mock):
    text, value = GLUED_BY_UNDERSCORE[name]

    sent = _forwarded(text, httpx_mock)

    assert value not in sent
    assert "[" in sent, sent


def test_dates_timestamps_and_ids_in_snake_case_names_are_forwarded_unchanged(httpx_mock):
    """A bare digit run after an underscore is kept as it was: it is usually a date or an id."""
    text = (
        "report_20240115.csv app_1705312800.log build_20240115_153000 test_issue_1234567 "
        "user_123456789 order_4150170102362944 MAX_RETRIES_3 v_1_2_3 __init__"
    )

    assert _forwarded(text, httpx_mock) == text


def test_the_1_7_3_underscore_rule_can_be_restored(monkeypatch):
    """TIER1_UNDERSCORE_IS_SEPARATOR=false: an underscore is part of a word again."""
    monkeypatch.setattr(settings, "TIER1_UNDERSCORE_IS_SEPARATOR", False)
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    glued = [
        "ssn in a file name",
        "email in a file name",
        "ipv4 between words",
        "nino after a word",
        "mrn after a word",
    ]
    text = " ".join(GLUED_BY_UNDERSCORE[name][0] for name in glued)

    assert engine.redact_text(text, Vault(synthetic=False)) == text
    assert engine.redact_text("ssn 536-22-8147", Vault(synthetic=False)) == "ssn [SSN_1]"


# --- More dash characters ---------------------------------------------------------------
#
# SSN, PHONE and CREDIT_CARD accepted "-", U+2010 to U+2014 and the minus sign. A number
# written with a horizontal bar (U+2015), a hyphen bullet (U+2043), a modifier-letter minus
# (U+02D7) or the katakana prolonged sound mark (U+30FC, which Japanese input methods often
# produce for a dash) reached the provider.


@pytest.mark.parametrize("dash", ["\u2015", "\u2043", "\u02d7", "\u30fc"])
def test_an_ssn_written_with_another_dash_character_never_reaches_the_provider(dash, httpx_mock):
    sent = _forwarded(f"ssn 536{dash}22{dash}8147", httpx_mock)

    assert re.fullmatch(r"ssn \[SSN_\d+\]", sent), sent


def test_japanese_text_with_the_prolonged_sound_mark_is_forwarded_unchanged(httpx_mock):
    text = "\u30b3\u30fc\u30d2\u30fc\u3092 2 \u676f\u3001\u30c1\u30fc\u30e0 10 \u4eba"

    assert _forwarded(text, httpx_mock) == text


# --- SSNs written with spaces -----------------------------------------------------------
#
# Only the dashed form was an SSN. "536 22 8147" matched no pattern and reached the
# provider. The spaced form must pass the SSA's structural rules, so number tables that
# happen to have the same shape are left alone.


@pytest.mark.parametrize("text", ["ssn 536 22 8147", "SSN: 536 22 8147.", "w2_536 22 8147.pdf"])
def test_an_ssn_written_with_spaces_never_reaches_the_provider(text, httpx_mock):
    sent = _forwarded(text, httpx_mock)

    assert "536 22 8147" not in sent
    assert "[SSN_" in sent, sent


def test_spaced_numbers_outside_the_ssn_rules_are_forwarded_unchanged(httpx_mock):
    text = "rows: 900 12 3456, 666 12 3456, 000 12 3456, 123 00 4567, 123 45 0000"

    assert _forwarded(text, httpx_mock) == text


# --- Every path that redacts text uses the same detectors ------------------------------
#
# One value from each fix above, through each route that redacts text: the chat request in
# placeholder, synthetic and stateless masking modes, the guard API, MCP tool arguments, and
# model output with response redaction on, as JSON and as a stream.

NEW_FORMATS = {
    "ssn with spaces": "536 22 8147",
    "ssn with a horizontal bar": "536―22―8149",
    "international phone": "+33 1 42 68 53 07",
    "phone with extension": "415-555-2671x204",
    "ssn after an underscore": "219-09-1000",
    "openai project key": TOKENS["openai project key"],
    "github oauth token": TOKENS["github oauth token"],
}
NEW_FORMAT_TEXT = (
    f"ssn {NEW_FORMATS['ssn with spaces']} and {NEW_FORMATS['ssn with a horizontal bar']}, "
    f"call {NEW_FORMATS['international phone']} or {NEW_FORMATS['phone with extension']}, "
    f"file w2_{NEW_FORMATS['ssn after an underscore']}.pdf, "
    f"keys {NEW_FORMATS['openai project key']} {NEW_FORMATS['github oauth token']}"
)
MCP_URL = "http://93.184.216.34/mcp"


def _through_chat(httpx_mock, monkeypatch, mode=None):
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    headers = {**BYOK, **({"X-Shield-Masking-Mode": mode} if mode else {})}
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": NEW_FORMAT_TEXT}]}
    assert client.post("/v1/chat/completions", headers=headers, json=body).status_code == 200
    return httpx_mock.get_requests()[-1].content.decode()


def _through_stateless(httpx_mock, monkeypatch):
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)
    return _through_chat(httpx_mock, monkeypatch, "STATELESS_CRYPTO")


def _through_mcp(httpx_mock, monkeypatch):
    from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
    from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

    class _Allow(BasePolicyResolver):
        async def resolve_policy(self, virtual_key: str) -> dict:
            return {"allowed_tools": ["search"], "blocked_tools": []}

    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"test-key"}))
    monkeypatch.setitem(app.dependency_overrides, get_mcp_policy_resolver, lambda: _Allow())
    httpx_mock.add_response(url=MCP_URL, json={"jsonrpc": "2.0", "id": 1, "result": {}})
    client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": MCP_URL},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {"q": NEW_FORMAT_TEXT}},
        },
    )
    return httpx_mock.get_requests()[-1].content.decode()


def _through_streamed_reply(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    chunk = json.dumps({"choices": [{"index": 0, "delta": {"content": NEW_FORMAT_TEXT}}]})
    httpx_mock.add_response(
        method="POST",
        url=OPENAI_CHAT,
        text=f"data: {chunk}\n\ndata: [DONE]\n\n",
        headers={"content-type": "text/event-stream"},
    )
    body = {"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "list them"}]}
    return client.post("/v1/chat/completions", headers=BYOK, json=body).text


PATHS = {
    "chat request, placeholders": lambda m, p: _through_chat(m, p),
    "chat request, synthetic values": lambda m, p: (
        p.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True),
        _through_chat(m, p),
    )[1],
    "chat request, stateless crypto": _through_stateless,
    "guard api": lambda m, p: _guard_redacted(NEW_FORMAT_TEXT, p),
    "mcp tool arguments": _through_mcp,
    "model reply, json": lambda m, p: _reply_seen_by_client(NEW_FORMAT_TEXT, m, p),
    "model reply, stream": _through_streamed_reply,
}


@pytest.mark.parametrize("path", sorted(PATHS))
def test_every_path_redacts_the_new_formats(path, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)

    seen = PATHS[path](httpx_mock, monkeypatch)

    leaked = sorted(name for name, value in NEW_FORMATS.items() if value in seen)
    assert not leaked, f"{path}: {leaked}"


# --- IPv6 addresses ---------------------------------------------------------------------
#
# IP_ADDRESS matched IPv4 only. An IPv6 address reached the provider in every form.


@pytest.mark.parametrize(
    "text, address",
    [
        ("from 2001:0db8:85a3:0000:0000:8a2e:0370:7334 today", "2001:0db8:85a3:0000:0000:8a2e:0370:7334"),
        ("from 2001:db8:85a3::8a2e:370:7334 today", "2001:db8:85a3::8a2e:370:7334"),
        ("from 2001:DB8:0:0:8:800:200C:417A today", "2001:DB8:0:0:8:800:200C:417A"),
        ("link fe80::1ff:fe23:4567:890a%eth0 up", "fe80::1ff:fe23:4567:890a%eth0"),
        ("url http://[2001:db8:cafe::17]:8443/health", "2001:db8:cafe::17"),
        ("mapped ::ffff:198.51.100.23 here", "::ffff:198.51.100.23"),
        ("nat64 64:ff9b::198.51.100.23 here", "64:ff9b::198.51.100.23"),
        ("log host_2a00:1450:4001:82b::200e_x", "2a00:1450:4001:82b::200e"),
    ],
)
def test_an_ipv6_address_never_reaches_the_provider(text, address, httpx_mock):
    sent = _forwarded(text, httpx_mock)

    assert address not in sent
    assert "[IP_ADDRESS_" in sent, sent


def test_colon_separated_text_that_is_not_an_ipv6_address_is_forwarded_unchanged(httpx_mock):
    text = (
        "mac 00:1A:2B:3C:4D:5E at 12:30:45.123, fingerprint MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48, "
        "id de:ad:be:ef:00:11:22:33, std::vector<int> a::b dead::beef, x[1::2], ratio 1:2:3:4:5:6:7:8, "
        "ports 8080:80, loopback ::1 and ::, John 3:16"
    )

    assert _forwarded(text, httpx_mock) == text


def test_an_ipv6_address_is_redacted_in_a_client_ip_header_only(httpx_mock):
    """The header rule for IPv4 holds for IPv6: acted on only in client-IP headers."""
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    headers = {
        **BYOK,
        "X-Forwarded-For": "2001:db8::1, 198.51.100.2",
        "Forwarded": 'for="[2001:db8:cafe::17]:4711";proto=https',
        "X-Debug-Node": "node 2001:db8::99",
    }

    client.post(
        "/v1/chat/completions",
        headers=headers,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
    )

    sent = httpx_mock.get_requests()[0].headers
    assert sent["x-forwarded-for"] == "[REDACTED_IP_ADDRESS], [REDACTED_IP_ADDRESS]"
    assert "2001:db8:cafe::17" not in sent["forwarded"]
    assert sent["x-debug-node"] == "node 2001:db8::99"
