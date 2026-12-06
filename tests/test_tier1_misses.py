"""Values the Tier 1 detectors used to miss, checked at the HTTP boundary.

Each test sends a request through the proxy (or the guard API) to a stub provider and reads
what the provider received, or what the client received when the value comes from the
provider. Each fix has a test that proves the value no longer leaks and a test that
ordinary traffic of the same shape is unchanged. Key-shaped values are built from parts at
run time, so the source holds no credential-shaped string.
"""

from __future__ import annotations

import base64
import json
import random
import re

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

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


# --- More dash characters ---------------------------------------------------------------
#
# SSN, PHONE and CREDIT_CARD accepted "-", U+2010 to U+2014 and the minus sign. A number
# written with a horizontal bar (U+2015), a hyphen bullet (U+2043), a modifier-letter minus
# (U+02D7) or the katakana prolonged sound mark (U+30FC, which Japanese input methods often
# produce for a dash) reached the provider.


@pytest.mark.parametrize("dash", ["―", "⁃", "˗", "ー"])
def test_an_ssn_written_with_another_dash_character_never_reaches_the_provider(dash, httpx_mock):
    sent = _forwarded(f"ssn 536{dash}22{dash}8147", httpx_mock)

    assert re.fullmatch(r"ssn \[SSN_\d+\]", sent), sent


@pytest.mark.parametrize("dash", ["―", "ー"])
def test_a_phone_number_written_with_another_dash_character_never_reaches_the_provider(dash, httpx_mock):
    sent = _forwarded(f"call 415{dash}555{dash}2671 today", httpx_mock)

    assert re.fullmatch(r"call \[PHONE_\d+\] today", sent), sent


def test_japanese_text_with_the_prolonged_sound_mark_is_forwarded_unchanged(httpx_mock):
    text = "コーヒーを 2 杯、チーム 10 人"

    assert _forwarded(text, httpx_mock) == text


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


def test_digits_after_an_ssn_that_were_part_of_a_card_match_stay_redacted(httpx_mock):
    """The SSN is typed first; the card's digits past it are still replaced."""
    sent = _forwarded("ssn 536-22-8147-1234 and 536-22-8147 1234 5678 end", httpx_mock)

    assert "1234" not in sent and "5678" not in sent, sent
    assert re.fullmatch(r"ssn \[SSN_\d+\]\[CREDIT_CARD_\d+\] and \[SSN_\d+\]\[CREDIT_CARD_\d+\] end", sent), sent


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


def test_a_policy_profile_that_lists_phone_gets_the_international_format_too(tmp_path, monkeypatch):
    """A type may have more than one pattern; a profile that lists the type gets all of them,
    and a custom pattern with a built-in type's name still replaces the built-in ones."""
    pytest.importorskip("re2")
    import yaml

    from llm_shield_proxy.engines.pii_engine import PIIEngine
    from llm_shield_proxy.engines.vault import Vault

    config = {
        "custom_patterns": [{"name": "EMAIL", "pattern": r"corp-mail-\d{3}"}],
        "profiles": [
            {"name": "phones", "tier1_regex": ["PHONE"], "tier2_ner": []},
            {"name": "own_email", "tier1_regex": ["EMAIL"], "tier2_ner": []},
        ],
        "tenant_mappings": {"t_phones": "phones", "t_email": "own_email"},
    }
    path = tmp_path / "custom.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    monkeypatch.setattr(settings, "CUSTOM_REGEX_PATH", str(path))
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)

    phones = engine.redact_text("call +33 1 42 68 53 07 or 415-555-2671", Vault(synthetic=False), engine.get_profile("t_phones"))
    email = engine.redact_text("mail a@example.com or corp-mail-123", Vault(synthetic=False), engine.get_profile("t_email"))

    assert phones == "call [PHONE_2] or [PHONE_1]", phones
    assert email == "mail a@example.com or [EMAIL_1]", email


# --- Provider keys and GitHub tokens with newer prefixes -----------------------------
#
# Tier 1 knew only the legacy "sk-" key and the classic "ghp_" GitHub token. OpenAI project,
# service-account and admin keys, Anthropic keys, and GitHub OAuth, app and refresh tokens
# reached the provider unless the Tier 2 entropy check happened to flag them.

_BODY = "Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3"
_GH_BODY = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
TOKENS = {
    "openai project key": "sk-" + "proj-" + _BODY + "_rS5tU7vW9xY1zA3",
    "openai service account key": "sk-" + "svcacct-" + _BODY + "_rS5",
    "openai admin key": "sk-" + "admin-" + _BODY + "-rS5tU7",
    "anthropic key": "sk-" + "ant-api03-" + _BODY + "-rS5tU7-AAAA",
    "github oauth token": "gh" + "o_" + _GH_BODY,
    "github server token": "gh" + "s_" + _GH_BODY,
    "github user token": "gh" + "u_" + _GH_BODY,
    "github refresh token": "gh" + "r_" + _GH_BODY,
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


def test_a_key_rule_stops_within_a_bounded_length(httpx_mock, monkeypatch):
    """The key body has an upper bound, so the rule cannot run on through the text after it."""
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    key = "sk-" + "proj-" + "u7x2" * 10
    tail = "-".join(["note"] * 200)
    text = f"key {key}-{tail} end"

    sent = _forwarded(text, httpx_mock)

    assert key not in sent and sent.startswith("key [AWS_API_KEY_1]-note-note"), sent
    assert sent.endswith("-note end") and len(sent) > len(text) - 300, sent


def test_an_email_after_a_key_is_redacted_whatever_the_key_rule_covers(httpx_mock):
    cells = "-".join(f"{1000 + 37 * i:04d}" for i in range(30))
    key = "sk-" + "proj-" + "u7x2" * 10
    text = f"key {key}-{cells}+alice.smith@example.com end"

    sent = _forwarded(text, httpx_mock)

    assert "alice" not in sent and "smith" not in sent and "example.com" not in sent, sent
    assert key not in sent and "[AWS_API_KEY_" in sent, sent


# --- Private keys ----------------------------------------------------------------------
#
# SSH_PRIVATE_KEY matched only the BEGIN line. The key itself, the base64 body, reached the
# provider unless Tier 2 flagged its lines by entropy.

# Built from parts at run time, so the source holds no key-shaped string.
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
        f"{_BEGIN} PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----\n"
        f"{_BEGIN} CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----"
    )

    assert _forwarded(text, httpx_mock) == text


# --- SSNs written with spaces -----------------------------------------------------------
#
# Only the dashed form was an SSN. "536 22 8147" matched no pattern and reached the
# provider. The spaced form must pass the SSA's structural rules, so number tables that
# happen to have the same shape are left alone.


@pytest.mark.parametrize("text", ["ssn 536 22 8147", "SSN: 536 22 8147.", "ssns 536 22 8147 536 22 8148"])
def test_an_ssn_written_with_spaces_never_reaches_the_provider(text, httpx_mock):
    sent = _forwarded(text, httpx_mock)

    assert "536 22 8147" not in sent and "8147" not in sent
    assert "[SSN_" in sent and "CREDIT_CARD" not in sent, sent


def test_spaced_numbers_outside_the_ssn_rules_are_forwarded_unchanged(httpx_mock):
    text = "rows: 900 12 3456, 666 12 3456, 000 12 3456, 123 00 4567, 123 45 0000"

    assert _forwarded(text, httpx_mock) == text
