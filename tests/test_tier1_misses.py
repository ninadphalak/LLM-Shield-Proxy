"""Values the Tier 1 detectors used to miss, checked at the HTTP boundary.

Each test sends a request through the proxy (or the guard API) to a stub provider and reads
what the provider received, or what the client received when the value comes from the
provider. Each fix has a test that proves the value no longer leaks and a test that
ordinary traffic of the same shape is unchanged. Key-shaped values are built from parts at
run time, so the source holds no credential-shaped string.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import random
import re

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
GUARD = {"X-Session-ID": "tier1-misses", "Authorization": "Bearer dev-key"}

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


@pytest.mark.parametrize("name", ["openai project key", "anthropic key"])
def test_keys_joined_by_dashes_are_each_redacted_whole(name, httpx_mock, monkeypatch):
    """The bounded key body stops before "-sk-", so the bound never cuts a key in two."""
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    key = TOKENS[name]

    sent = _forwarded(f"keys {key}-{key}-{key} end", httpx_mock)

    assert re.fullmatch(r"keys \[AWS_API_KEY_1\]-\[AWS_API_KEY_1\]-\[AWS_API_KEY_1\] end", sent), sent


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


def _wrapped(width: int, end: str = "", newline: str = "\n") -> str:
    return newline.join(_KEY_BODY[i : i + width] + end for i in range(0, len(_KEY_BODY), width))


@pytest.mark.parametrize(
    "body",
    [
        _wrapped(64),
        _wrapped(70),
        _wrapped(128),
        _wrapped(129),
        _KEY_BODY,
        _wrapped(76, end=" "),
        _wrapped(64, end="\t"),
        _wrapped(64, newline="\r\n"),
        "  " + _wrapped(64).replace("\n", "\n  "),
    ],
    ids=[
        "lines of 64",
        "lines of 70",
        "lines of 128",
        "lines of 129",
        "one line of 1,600",
        "lines of 76 with a trailing space",
        "lines with a trailing tab",
        "CRLF line breaks",
        "indented lines",
    ],
)
def test_every_line_of_a_truncated_private_key_is_redacted(body, httpx_mock, monkeypatch):
    """A key without its END line: the lines after BEGIN that hold only base64, of any length,
    with blanks before or after, are part of the key."""
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    newline = "\r\n" if "\r\n" in body else "\n"

    sent = _forwarded(f"{_BEGIN} PRIVATE KEY-----{newline}{body}{newline}why?", httpx_mock)

    pieces = [_KEY_BODY[i : i + 16] for i in range(0, len(_KEY_BODY) - 16, 16)]
    assert not [piece for piece in pieces if piece in sent], sent
    assert re.fullmatch(r"\[SSH_PRIVATE_KEY_\d+\]\r?\nwhy\?", sent), sent


def test_a_truncated_private_key_at_the_end_of_the_text_is_redacted(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)

    sent = _forwarded(f"why is this rejected? {_BEGIN} PRIVATE KEY-----\n{_wrapped(64)}", httpx_mock)

    assert re.fullmatch(r"why is this rejected\? \[SSH_PRIVATE_KEY_\d+\]", sent), sent


def test_a_base64_run_past_the_ceiling_after_a_key_line_is_forwarded_as_in_1_8_0(httpx_mock, monkeypatch):
    """A run of more than 8,192 base64 characters is read only at its edges (first and last 256
    characters), as in 1.8.0. Its first 256 characters do not become part of the key."""
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    run = base64.b64encode(random.Random(4).randbytes(15000)).decode()

    sent = _forwarded(f"{_BEGIN} PRIVATE KEY-----\n{run}\nwhy?", httpx_mock)

    assert re.fullmatch(r"\[SSH_PRIVATE_KEY_\d+\]\n" + re.escape(run) + r"\nwhy\?", sent), sent[:120]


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


# --- Values glued to a word by an underscore --------------------------------------------
#
# The boundary check treated "_" as a letter, so a value in a snake_case name or a file name
# had no boundary and reached the provider: "w2_536-22-8147.pdf", "phone_+14155552671".

GLUED_BY_UNDERSCORE = {
    "ssn in a file name": ("w2_536-22-8147.pdf", "536-22-8147"),
    "spaced ssn in a file name": ("w2_536 22 8147.pdf", "536 22 8147"),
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
def test_a_value_glued_to_a_word_by_an_underscore_never_reaches_the_provider(name, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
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


def test_a_value_next_to_an_underscore_and_a_secret_keeps_both_redacted(httpx_mock):
    """The underscore form starts a match earlier than the 1.8.0 one did. The secret that
    1.8.0 found after the value is still replaced."""
    secret = "Q" + "u8jzV3kq9WmT2xLr7HcN5bYp4FgD6sAe1Rw0ZtKoMv"
    sent = _forwarded(f"from alice@example.com_{secret} and host 10.1.2.3_{secret} end", httpx_mock)

    assert secret[:12] not in sent and "alice" not in sent and "10.1.2.3" not in sent, sent


@pytest.mark.parametrize("separator", [True, False], ids=["underscore is a separator", "1.8.0 rule"])
def test_the_underscore_setting_decides_at_startup(separator, httpx_mock):
    """TIER1_UNDERSCORE_IS_SEPARATOR=false: an underscore is part of a word again, as in 1.8.0."""
    from llm_shield_proxy.engines.pii_engine import pii_engine

    original = settings.TIER1_UNDERSCORE_IS_SEPARATOR
    settings.TIER1_UNDERSCORE_IS_SEPARATOR = separator
    pii_engine._init_custom_regex()  # what startup and a policy reload do
    try:
        sent = _forwarded("files w2_536-22-8147.pdf host_203.0.113.47_up and ssn 536-22-8148", httpx_mock)
    finally:
        settings.TIER1_UNDERSCORE_IS_SEPARATOR = original
        pii_engine._init_custom_regex()

    if separator:
        assert re.fullmatch(r"files w2_\[SSN_\d+\]\.pdf host_\[IP_ADDRESS_\d+\]_up and ssn \[SSN_\d+\]", sent), sent
    else:
        assert sent == "files w2_536-22-8147.pdf host_203.0.113.47_up and ssn [SSN_1]", sent


# --- The added patterns stay linear ------------------------------------------------------

_SEEDS = {
    "underscored digits": "1_2-3_",
    "underscored groups": "_4556-7375-",
    "underscored dots": "_1.2.3.",
    "plus groups": "+44 20 ",
    "plus digits": "+1234567",
    "key prefix": "sk-proj-a_",
    "key header": _BEGIN + " RSA PRIVATE KEY-----\n",
    "base64 lines": "QUJD\\n",
    "colons": "a1:b2:",
}


@pytest.mark.parametrize("seed", sorted(_SEEDS))
def test_no_added_pattern_grows_faster_than_its_input(seed):
    """Work per character must not grow with the length of a run of plausible input.

    Counted by time on two sizes, as the 1.8.0 pattern test does, best of three each.
    """
    import time

    from llm_shield_proxy.engines.pii_engine import tier1_patterns

    small_text = _SEEDS[seed] * (20_000 // len(_SEEDS[seed]))
    large_text = small_text * 2

    def cost(pattern, text):
        best = float("inf")
        for _ in range(3):
            start = time.perf_counter()
            list(pattern.finditer(text))
            best = min(best, time.perf_counter() - start)
        return best

    offenders = []
    for name, pattern in tier1_patterns():
        small = cost(pattern, small_text)
        if small < 2e-4:
            continue
        large = cost(pattern, large_text)
        if large / small >= 3.0 and large > 0.05:
            offenders.append(f"{name} {pattern.pattern[:40]!r} grew {large / small:.1f}x")
    assert not offenders, offenders


# --- IPv6 addresses ---------------------------------------------------------------------
#
# IP_ADDRESS matched IPv4 only. An IPv6 address reached the provider in every form. Every
# form is redacted as one span: a group may have one to four hex digits, and an address
# with an IPv4 tail is never cut at the tail, leaving the groups before it in the text.

_PLACEHOLDER = r"\[IP_ADDRESS_[^\]]+\]"


def _replaced_whole(text: str, address: str, sent: str) -> bool:
    """`sent` is `text` with `address` replaced by one placeholder and nothing else changed."""
    before, after = text.split(address)
    return re.fullmatch(re.escape(before) + _PLACEHOLDER + re.escape(after), sent) is not None


IPV6_FORMS = {
    "eight groups": "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
    "eight groups, mixed widths": "2001:DB8:0:0:8:800:200C:417A",
    "eight one-digit groups, loopback": "0:0:0:0:0:0:0:1",
    "eight one-digit groups": "1:2:3:4:5:6:7:8",
    "eight two-digit groups": "fd:12:34:56:78:9a:bc:de",
    "compressed": "2001:db8:85a3::8a2e:370:7334",
    "compressed, one-digit groups": "1:2::3",
    "compressed, leading": "::1:2",
    "compressed, trailing prefix": "fe80::",
    "six groups and ipv4": "1:2:3:4:5:6:1.2.3.4",
    "six groups and ipv4, documentation": "1:2:3:4:5:6:198.51.100.23",
    "ipv4-mapped": "::ffff:198.51.100.23",
    "ipv4-compatible": "::198.51.100.23",
    "nat64 prefix and ipv4": "64:ff9b::198.51.100.23",
    "compressed, group after it, ipv4": "2001:db8::1:198.51.100.23",
    "five groups, compressed, ipv4": "1:2:3:4:5::198.51.100.23",
    "zone id": "fe80::1ff:fe23:4567:890a%eth0",
    "zone id, one-digit groups": "1:2::3%en0",
}


@pytest.mark.parametrize("name", sorted(IPV6_FORMS))
def test_an_ipv6_address_never_reaches_the_provider(name, httpx_mock):
    address = IPV6_FORMS[name]
    text = f"from {address} today"

    sent = _forwarded(text, httpx_mock)

    assert _replaced_whole(text, address, sent), sent


@pytest.mark.parametrize(
    "text, address",
    [
        ("url http://[2001:db8:cafe::17]:8443/health", "2001:db8:cafe::17"),
        ("url http://[0:0:0:0:0:0:0:1]:8080/", "0:0:0:0:0:0:0:1"),
        ("log host_2a00:1450:4001:82b::200e_x", "2a00:1450:4001:82b::200e"),
        ("log host_1:2:3:4:5:6:1.2.3.4.txt", "1:2:3:4:5:6:1.2.3.4"),
        ("hosts 1:2:3:4:5:6:7:8, all down.", "1:2:3:4:5:6:7:8"),
        ("peer ::ffff:192.168.1.5:52344 closed", "::ffff:192.168.1.5"),
        ("peer 1:2:3:4:5:6:1.2.3.4:443 closed", "1:2:3:4:5:6:1.2.3.4"),
    ],
)
def test_an_ipv6_address_in_brackets_a_file_name_or_before_a_port_never_reaches_the_provider(text, address, httpx_mock):
    sent = _forwarded(text, httpx_mock)

    assert _replaced_whole(text, address, sent), sent


@pytest.mark.parametrize(
    "text, address",
    [
        ("addr:1:2:3:4:5:6:198.51.100.23 closed", "1:2:3:4:5:6:198.51.100.23"),
        ("peer=client:2001:db8::1:198.51.100.23 closed", "2001:db8::1:198.51.100.23"),
        ("value:::ffff:198.51.100.23.", "::ffff:198.51.100.23"),
    ],
)
def test_an_ipv6_address_with_an_ipv4_tail_after_a_colon_is_redacted_whole(text, address, httpx_mock):
    """The IPv4 tail alone was redacted and the groups before it were forwarded."""
    sent = _forwarded(text, httpx_mock)

    assert _replaced_whole(text, address, sent), sent


@pytest.mark.parametrize(
    "text, address",
    [
        ("[id: 0x5f3a1b2c, L:/0:0:0:0:0:0:0:1:8080 - R:unresolved]", "0:0:0:0:0:0:0:1"),
        ("Connection refused: localhost/2001:db8:0:0:0:0:0:1:8080", "2001:db8:0:0:0:0:0:1"),
        ("bound to /0:0:0:0:0:0:0:1%0:443 ok", "0:0:0:0:0:0:0:1%0"),
        ("peer /fe80:0:0:0:1ff:fe23:4567:890a%eth0:5432 closed", "fe80:0:0:0:1ff:fe23:4567:890a%eth0"),
        ("Failed to connect to /2001:db8:0:0:0:0:0:1:8080: Connection refused", "2001:db8:0:0:0:0:0:1"),
        # Nine colon groups after "/" whose last is all digits read as an address and a port,
        # whatever they are: the first eight are redacted. Ten or more are not matched.
        ("id /3f:72:1f:cb:19:71:17:44:94 seen", "3f:72:1f:cb:19:71:17:44"),
    ],
)
def test_a_java_socket_address_with_a_bare_port_never_reaches_the_provider(text, address, httpx_mock):
    """Java before JDK 14 and Netty print "/", eight groups and ":port" with no brackets."""
    sent = _forwarded(text, httpx_mock)

    assert _replaced_whole(text, address, sent), sent


def test_nine_colon_groups_after_a_slash_that_are_not_a_socket_address_are_forwarded_unchanged(httpx_mock):
    text = (
        "ratio /1:2:3:4:5:6:7:8:9:10, id /ab:cd:ef:01:23:45:67:89:ab, "
        "fp /" + ":".join(["a1"] * 20) + ", v /1:2:3:4:5:6:7:8:443.5, big /1:2:3:4:5:6:7:8:123456"
    )

    assert _forwarded(text, httpx_mock) == text


def test_an_ipv6_address_with_an_ipv4_tail_is_not_cut_at_the_tail(httpx_mock):
    """The IPv4 part alone was redacted and the six groups before it reached the provider."""
    text = "host 1:2:3:4:5:6:1.2.3.4 is down"

    sent = _forwarded(text, httpx_mock)

    assert "1:2:3:4:5:6" not in sent
    assert sent.count("[IP_ADDRESS_") == 1, sent
    assert _replaced_whole(text, "1:2:3:4:5:6:1.2.3.4", sent), sent


def test_colon_separated_text_that_is_not_an_ipv6_address_is_forwarded_unchanged(httpx_mock):
    text = (
        "mac 00:1A:2B:3C:4D:5E and 00:1a:2b:3c:4d:5e at 12:30:45.123 and 23:59, "
        "fingerprint MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48, "
        "std::vector<int> a::b dead::beef std::io::Error x::Int, x[1::2] a[::2] a[10::] a[::-1], "
        "ratios 1:2 and 1:2:3:4 and 16:9, seven parts 1:2:3:4:5:6:7, nine parts 1:2:3:4:5:6:7:8:9, "
        "ports 8080:80, loopback ::1 and ::, John 3:16, versions 1.2.3 and v2.0.1-beta, "
        "css a:hover::before li::marker"
    )

    assert _forwarded(text, httpx_mock) == text


# The longest address the rule matches: eight groups' worth with an IPv4 tail and a
# 15-character zone id, 61 characters, close to the 64-character reply hold-back window.
_LONGEST_IPV6 = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255%" + "enp0s31f6vlan10"
_PROSE = "The monitoring job lists the host below as not responding since the last restart. "


def _streamed_reply_content(pieces: list[str], httpx_mock, monkeypatch) -> str:
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    events = "".join(
        f"data: {json.dumps({'choices': [{'index': 0, 'delta': {'content': piece}}]})}\n\n" for piece in pieces
    )
    httpx_mock.add_response(
        method="POST",
        url=OPENAI_CHAT,
        text=events + "data: [DONE]\n\n",
        headers={"content-type": "text/event-stream"},
    )
    body = {"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "which hosts?"}]}
    stream = client.post("/v1/chat/completions", headers=BYOK, json=body).text
    return "".join(
        json.loads(line[6:])["choices"][0]["delta"].get("content") or ""
        for line in stream.splitlines()
        if line.startswith("data: {") and json.loads(line[6:]).get("choices")
    )


@pytest.mark.parametrize("chunk", [1, 7, 16])
@pytest.mark.parametrize("before", [70, 140], ids=["70 chars before", "140 chars before"])
@pytest.mark.parametrize(
    "address", ["1:2:3:4:5:6:1.2.3.4", "0:0:0:0:0:0:0:1", _LONGEST_IPV6], ids=["ipv4 tail", "loopback", "61 chars"]
)
def test_an_ipv6_address_split_across_streamed_reply_events_is_redacted_whole(
    address, before, chunk, httpx_mock, monkeypatch
):
    """More than the 64-character hold-back window comes first, so the cut lands inside the address."""
    assert len(_LONGEST_IPV6) == 61
    prefix = (_PROSE * 2)[: before - 1] + " "
    text = f"{prefix}{address} is down."
    pieces = [text[i : i + chunk] for i in range(0, len(text), chunk)]

    content = _streamed_reply_content(pieces, httpx_mock, monkeypatch)

    assert content.startswith(prefix) and content.endswith(" is down."), content
    assert content.count("IP_ADDRESS") == 1, content
    leaked = [address[i : i + 6] for i in range(len(address) - 5) if address[i : i + 6] in content]
    assert not leaked, (leaked, content)


def test_synthetic_mode_gives_an_ipv6_address_an_ipv6_stand_in_and_restores_it(httpx_mock, monkeypatch):
    """An IPv6 or EUI-64 value used to get an IPv4 stand-in; IPv4 keeps an IPv4 stand-in."""
    import httpx

    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    originals = ["0:0:0:0:0:0:0:1", "de:ad:be:ef:00:11:22:33", "2001:db8::1:198.51.100.23", "198.51.100.7"]
    text = "hosts " + " ; ".join(originals) + " ; done"

    def echo(request: httpx.Request) -> httpx.Response:
        content = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": content}}]})

    httpx_mock.add_callback(echo, method="POST", url=OPENAI_CHAT)
    response = client.post(
        "/v1/chat/completions",
        headers={**BYOK, "X-Session-ID": "ipv6-synthetic"},
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )

    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    stand_ins = sent[len("hosts ") : -len(" ; done")].split(" ; ")
    assert not set(stand_ins) & set(originals), sent
    assert [type(ipaddress.ip_address(value)) for value in stand_ins] == [
        ipaddress.IPv6Address,
        ipaddress.IPv6Address,
        ipaddress.IPv6Address,
        ipaddress.IPv4Address,
    ], sent
    assert response.json()["choices"][0]["message"]["content"] == text


def test_an_ipv6_address_is_redacted_in_a_client_ip_header_only(httpx_mock):
    """The header rule for IPv4 holds for IPv6: acted on only in client-IP headers."""
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    headers = {
        **BYOK,
        "X-Forwarded-For": "2001:db8::1, 198.51.100.2",
        "Forwarded": 'for="[2001:db8:cafe::17]:4711";proto=https',
        "X-Real-IP": "1:2:3:4:5:6:198.51.100.2",
        "X-Debug-Node": "node 2001:db8::99 and 0:0:0:0:0:0:0:1",
    }

    client.post(
        "/v1/chat/completions",
        headers=headers,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
    )

    sent = httpx_mock.get_requests()[0].headers
    assert sent["x-forwarded-for"] == "[REDACTED_IP_ADDRESS], [REDACTED_IP_ADDRESS]"
    assert "2001:db8:cafe::17" not in sent["forwarded"]
    assert sent["x-real-ip"] == "[REDACTED_IP_ADDRESS]"
    assert sent["x-debug-node"] == "node 2001:db8::99 and 0:0:0:0:0:0:0:1"


_SECRET = "u8jz" + "V3kq9WmT2xLr7HcN5bYp4FgD6sAe1Rw0ZtKoMvQ8nB3cX5yJ7pL2hG4fD6sA9eR1"


@pytest.mark.parametrize("joiner", ["=", "-", "_"])
def test_a_secret_glued_to_an_ipv6_address_is_still_redacted(joiner, httpx_mock):
    """The IPv6 match starts before the entropy token that 1.8.0 found on the address's last
    group. Both stay replaced: nothing of the secret reaches the provider."""
    text = f"addr 2001:db8::1{joiner}{_SECRET} ok"

    sent = _forwarded(text, httpx_mock)

    assert _SECRET[:8] not in sent and _SECRET[-8:] not in sent and "2001:db8" not in sent, sent
    assert sent.startswith("addr [IP_ADDRESS_") and sent.endswith("] ok"), sent


def test_a_secret_glued_to_an_ipv6_address_is_still_redacted_in_metadata(httpx_mock):
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    note = f"peer 2001:db8::1={_SECRET} ok"

    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "metadata": {"note": note}},
    )

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[-1].content.decode()
    assert _SECRET[:8] not in sent and _SECRET[-8:] not in sent, sent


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
    "ipv6, one-digit groups": "0:0:0:0:0:0:0:1",
    # The groups before an IPv4 tail: what leaked when only the tail was redacted.
    "ipv6 with an ipv4 tail, its groups": "1:2:3:4:5:6:",
}
NEW_FORMAT_TEXT = (
    f"ssn {NEW_FORMATS['ssn with spaces']} and {NEW_FORMATS['ssn with a horizontal bar']}, "
    f"call {NEW_FORMATS['international phone']} or {NEW_FORMATS['phone with extension']}, "
    f"file w2_{NEW_FORMATS['ssn after an underscore']}.pdf, "
    f"keys {NEW_FORMATS['openai project key']} {NEW_FORMATS['github oauth token']}, "
    f"hosts {NEW_FORMATS['ipv6, one-digit groups']} and {NEW_FORMATS['ipv6 with an ipv4 tail, its groups']}198.51.100.23"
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


def _through_ext_proc(httpx_mock, monkeypatch):
    """The Envoy ext_proc gRPC service: the body it hands back to the gateway."""
    import asyncio

    from llm_shield_proxy.api.ext_proc_pb import HttpBody, ProcessingRequest
    from llm_shield_proxy.api.grpc_service import ExtProcService

    class _Stream:
        def __init__(self, requests):
            self.requests, self.responses = requests, []

        async def recv_message(self):
            return self.requests.pop(0) if self.requests else None

        async def send_message(self, response):
            self.responses.append(response)

    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": NEW_FORMAT_TEXT}]}
    stream = _Stream([ProcessingRequest(request_body=HttpBody(body=json.dumps(body).encode(), end_of_stream=True))])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]
    return stream.responses[0].request_body.response.body_mutation.body.decode()


PATHS = {
    "envoy ext_proc": _through_ext_proc,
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


# Text dense in underscores and free of values. Each underscore used to cost a Python loop
# over the forms that could end there: 16 to 21 times the 1.8.0 work per MB.
_UNDERSCORE_DENSE = {
    "digits": "1_1_1_1_1_1_1_1_1_1_ ",
    "colons": "a:b:_",
    "capitals": "A_A_A_A_A_A_A_A_A_A_ ",
    "digit groups": "1234_1234_1234_1234_ ",
    "letters and digits": "AB12_AB12_AB12_ ",
    "a digit and a capital": "1D_1D_1D_1D_ ",
    "constants": "MAX_RETRY_COUNT = DEFAULT_TIMEOUT_MS + HTTP_STATUS_OK; ",
    "source code": "def load_user_profile(user_id, max_retries=3):\n    cache_key = f'user_profile_{user_id}'\n",
}


@pytest.mark.parametrize("shape", sorted(_UNDERSCORE_DENSE))
def test_underscore_dense_text_costs_about_what_1_8_0_costs(shape, monkeypatch):
    """Python calls of one detect_spans run, with the underscore forms and without (the 1.8.0
    rule); counted, not timed. The forms are two regex scans, whatever the underscores."""
    import sys

    from llm_shield_proxy.engines import pii_engine as module

    text = (_UNDERSCORE_DENSE[shape] * 4000)[:64 * 1024]
    counts = {}
    for separator in (True, False):
        monkeypatch.setattr(settings, "TIER1_UNDERSCORE_IS_SEPARATOR", separator)
        engine = module.PIIEngine(enable_tier2=True, enable_tier3=False)
        calls = [0]

        def profile(_frame, event, _arg, calls=calls):
            if event in ("call", "c_call"):
                calls[0] += 1

        sys.setprofile(profile)
        try:
            spans = engine.detect_spans(text, metered=False)
        finally:
            sys.setprofile(None)
        assert spans == [], spans[:3]
        counts[separator] = calls[0]

    assert counts[True] <= 1.3 * counts[False] + 1000, counts
