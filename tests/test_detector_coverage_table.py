"""Every Tier 1 format, in every context it is commonly written in, through the proxy.

Each documented Tier 1 entity is sent in its common real formats, and each format is sent
joined to its neighbours by every usual separator, wrapped in quotes, brackets, JSON, CSV,
Markdown, code, URLs and key=value pairs, at the start and the end of the text, repeated,
and mixed with other values. One request per format carries every context as its own
message, and the test reads what the stub provider received.

`KNOWN_LIMITS` lists the contexts where a format still reaches the provider. Each entry is
described in LIMITATIONS.md. The test fails both ways: a new leak fails it, and so does a
limit that no longer leaks, so the table always says what the detector actually does.

Tier 2 (entropy) is switched off here. These are the Tier 1 claims, and they must hold
for an operator who runs Tier 1 alone.
"""

from __future__ import annotations

import json
import re
import unicodedata

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)

# Synthetic values. The card numbers pass Luhn, the IBANs pass MOD-97.
FORMATS = {
    "card visa 16 digits": "4556737586899855",
    "card visa 16 spaced": "4556 7375 8689 9855",
    "card visa 16 dashed": "4556-7375-8689-9855",
    "card amex 15 spaced": "3714 496353 98431",
    "card diners 14 spaced": "3056 930902 5904",
    "card visa 13 digits": "4222222222222",
    "card unionpay 19 spaced": "6221 2673 8495 0162 745",
    "card mastercard 2-series": "2221 0083 7465 9201",
    "ssn dashed": "536-22-8147",
    "ssn digits only": "536228147",
    "phone us e164": "+14155552671",
    "phone us national": "(415) 555-2671",
    "phone us dashed": "415-555-2671",
    "phone us dotted": "415.555.2671",
    "phone us +1 spaced": "+1 415 555 2671",
    "phone us with x extension": "415-555-2671x204",
    "phone uk international": "+44 20 7946 0958",
    "phone fr international": "+33 1 42 68 53 07",
    "phone de international": "+49 30 901820",
    "phone in international": "+91 98765 43210",
    "email plain": "marta.kowalczyk@example.org",
    "email plus tag and subdomain": "marta+billing@mail.example.co.uk",
    "email upper case": "MARTA.KOWALCZYK@EXAMPLE.ORG",
    "ipv4": "203.0.113.47",
    "aws access key id": "AKIA" + "2E0A8F3B244C9986",
    "openai legacy key": "sk-a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0",
    "openai project key": "sk-proj-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3_rS5tU7vW9xY1zA3bC5dE7",
    "anthropic key": "sk-ant-api03-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3-rS5tU7vW9xY1zA-AAAA",
    "github classic token": "gh" + "p_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github oauth token": "gh" + "o_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github fine-grained token": "github_pat_11ABCDEFG0a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6a7B8c9D0e1F2",
    "slack bot token": "xox" + "b-2048-4096-a1B2c3D4e5F6g7H8i9J0k1L2",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "mrn": "123-45-67A",
    "uk nino spaced": "AB 12 34 56 C",
    "uk nino compact": "AB123456C",
    "iban spaced": "DE89 3704 0044 0532 0130 00",
    "iban compact": "GB82WEST12345698765432",
}

CONTEXTS = {
    "alone": "{v}",
    "sentence": "Please update the record to {v} today.",
    "start of text": "{v} is on file",
    "end of text": "on file: {v}",
    "dash-joined": "{v}-{v}",
    "slash-joined": "{v}/{v}",
    "comma, no space": "{v},{v}",
    "semicolon": "{v};{v}",
    "pipe": "{v}|{v}",
    "tab": "{v}\t{v}",
    "newline": "{v}\n{v}",
    "crlf": "{v}\r\n{v}",
    "underscore-joined": "{v}_{v}",
    "underscore prefix": "customer_{v}",
    "underscore suffix": "{v}_backup",
    "after colon, no space": "value:{v}.",
    "after period, no space": "Done.{v}",
    "double quotes": '"{v}"',
    "single quotes": "'{v}'",
    "backticks": "`{v}`",
    "brackets": "[{v}]",
    "parentheses": "({v})",
    "braces": "{{{v}}}",
    "angle brackets": "<{v}>",
    "json": '{{"value": "{v}", "n": 1}}',
    "json escaped in a string": '{{\\"value\\":\\"{v}\\"}}',
    "csv": "id,name,value\n7,Marta,{v}\n",
    "markdown table": "| name | value |\n|---|---|\n| Marta | {v} |",
    "code": 'value = "{v}"  # from the form',
    "key=value": "value={v}&next=1",
    "url query": "https://example.com/api?value={v}&page=2",
    "url path": "https://example.com/u/{v}/profile",
    "repeated, space": "{v} {v}",
    "repeated three times, dash-joined": "{v}-{v}-{v}",
    "mixed list": "olga@example.net, {v}, 198.51.100.7",
    "letters glued before": "ID{v}",
    "letters glued after": "{v}abc",
    "back to back, no separator": "{v}{v}",
}

# A value glued to letters or digits has no boundary, and Tier 1 needs one: matching
# inside a longer word or number is what turns hashes and ids into false positives. These
# contexts may leak for any format. See LIMITATIONS.md.
NO_BOUNDARY = {"letters glued before", "letters glued after", "back to back, no separator"}
EVERY_CONTEXT = set(CONTEXTS) - NO_BOUNDARY

# format -> the other contexts where it still reaches the provider. See LIMITATIONS.md.
KNOWN_LIMITS: dict[str, set[str]] = {
    "anthropic key": {"underscore prefix"},
    "aws access key id": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "card amex 15 spaced": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "card diners 14 spaced": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "card mastercard 2-series": {"underscore prefix", "underscore-joined"},
    "card unionpay 19 spaced": {"underscore prefix", "underscore-joined"},
    "card visa 13 digits": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "card visa 16 dashed": {"underscore prefix", "underscore-joined"},
    "card visa 16 digits": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "card visa 16 spaced": {"underscore prefix", "underscore-joined"},
    "email plain": {"dash-joined", "underscore suffix", "underscore-joined"},
    "email upper case": {"dash-joined", "underscore suffix", "underscore-joined"},
    "github classic token": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "github fine-grained token": {"underscore prefix"},
    "github oauth token": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "iban compact": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "iban spaced": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "ipv4": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "jwt": {"underscore prefix"},
    "mrn": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "openai legacy key": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "openai project key": {"underscore prefix"},
    "phone de international": {"underscore prefix", "underscore-joined"},
    "phone fr international": {"underscore prefix", "underscore-joined"},
    "phone in international": {"underscore prefix", "underscore-joined"},
    "phone us dashed": {"underscore suffix", "underscore-joined"},
    "phone us dotted": {"underscore suffix", "underscore-joined"},
    "phone us e164": {"underscore suffix", "underscore-joined"},
    "phone us national": {"underscore suffix", "underscore-joined"},
    "phone us with x extension": {"underscore suffix", "underscore-joined"},
    "slack bot token": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "ssn dashed": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "ssn digits only": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "uk nino compact": {"underscore prefix", "underscore suffix", "underscore-joined"},
    "uk nino spaced": {"underscore prefix", "underscore suffix", "underscore-joined"},
}

_ALNUM_GROUP = re.compile(r"[A-Za-z0-9]{4,}")


def _compact(text: str) -> str:
    """Letters and digits only, in any script, after the same NFKC folding the proxy applies."""
    return re.sub(r"[\W_]", "", unicodedata.normalize("NFKC", text))


def _leaks(value: str, template: str, sent: str) -> bool:
    """The value, or a 4+ character group of it that the template does not contain."""
    if _compact(value) in _compact(sent):
        return True
    scaffold = template.format(v="")
    return any(group in sent and group not in scaffold for group in _ALNUM_GROUP.findall(value))


def _forwarded_messages(texts: list[str], httpx_mock) -> list[str]:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    messages = [{"role": "user", "content": text} for text in texts]
    response = client.post("/v1/chat/completions", headers=BYOK, json={"model": "gpt-4o", "messages": messages})
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"]
    return [message["content"] for message in sent]


@pytest.fixture(autouse=True)
def tier1_only(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)


@pytest.mark.parametrize("name", sorted(FORMATS))
def test_each_format_in_each_context_never_reaches_the_provider(name, httpx_mock):
    value = FORMATS[name]
    templates = list(CONTEXTS.values())

    sent = _forwarded_messages([template.format(v=value) for template in templates], httpx_mock)

    leaking = {
        context
        for context, template, text in zip(CONTEXTS, templates, sent)
        if context not in NO_BOUNDARY and _leaks(value, template, text)
    }
    expected = KNOWN_LIMITS.get(name, set())
    assert not leaking - expected, f"{name!r} reaches the provider in {sorted(leaking - expected)}"
    assert not expected - leaking, f"{name!r} is now caught in {sorted(expected - leaking)}: update KNOWN_LIMITS"


# Look-alike spellings the normalizer is meant to fold, and values split by a line wrap.
# name -> (text sent, the value as the provider must never see it)
LOOKALIKES = {
    "card, full-width digits": (
        "card \uff14\uff15\uff15\uff16\uff17\uff13\uff17\uff15\uff18\uff16\uff18\uff19\uff19\uff18\uff15\uff15",
        "4556737586899855",
    ),
    "card, arabic-indic digits": (
        "card \u0664\u0665\u0665\u0666 \u0667\u0663\u0667\u0665 \u0668\u0666\u0668\u0669 \u0669\u0668\u0665\u0665",
        "\u0664\u0665\u0665\u0666\u0667\u0663\u0667\u0665\u0668\u0666\u0668\u0669\u0669\u0668\u0665\u0665",
    ),
    "card, no-break spaces": ("card 4556\u00a07375\u00a08689\u00a09855", "4556737586899855"),
    "card, narrow no-break spaces": ("card 4556\u202f7375\u202f8689\u202f9855", "4556737586899855"),
    "card, thin spaces": ("card 4556\u20097375\u20098689\u20099855", "4556737586899855"),
    "card, ideographic spaces": ("card 4556\u30007375\u30008689\u30009855", "4556737586899855"),
    "card, zero-width spaces": ("card 4556\u200b7375\u200b8689\u200b9855", "4556737586899855"),
    "card, soft hyphens": ("card 4556\u00ad7375\u00ad8689\u00ad9855", "4556737586899855"),
    "card, en dashes": ("card 4556\u20137375\u20138689\u20139855", "4556737586899855"),
    "card, wrapped after the second group": ("card 4556 7375\n8689 9855 on file", "4556737586899855"),
    "card, wrapped with crlf": ("card 4556 7375 8689\r\n9855 on file", "4556737586899855"),
    "ssn, full-width digits and hyphens": (
        "ssn \uff15\uff13\uff16\uff0d\uff12\uff12\uff0d\uff18\uff11\uff14\uff17",
        "536228147",
    ),
    "ssn, en dashes": ("ssn 536\u201322\u20138147", "536228147"),
    "ssn, em dashes": ("ssn 536\u201422\u20148147", "536228147"),
    "ssn, minus signs": ("ssn 536\u221222\u22128147", "536228147"),
    "ssn, non-breaking hyphens": ("ssn 536\u201122\u20118147", "536228147"),
    "ssn, figure dashes": ("ssn 536\u201222\u20128147", "536228147"),
    "ssn, horizontal bars": ("ssn 536\u201522\u20158147", "536228147"),
    "ssn, small hyphen-minus": ("ssn 536\ufe6322\ufe638147", "536228147"),
    "ssn, hyphen bullets": ("ssn 536\u204322\u20438147", "536228147"),
    "ssn, soft hyphen inside a group": ("ssn 536-22-81\u00ad47", "536228147"),
    "ssn, zero-width joiner inside a group": ("ssn 53\u200d6-22-8147", "536228147"),
    "ssn, word joiner before a dash": ("ssn 536\u2060-22-8147", "536228147"),
    "ssn, wrapped after a dash": ("ssn 536-22-\n8147 on file", "536228147"),
    "phone, no-break spaces": ("call +1\u00a0415\u00a0555\u00a02671", "4155552671"),
    "phone, en dashes": ("call 415\u2013555\u20132671", "4155552671"),
    "phone, full-width digits": ("call \uff14\uff11\uff15-\uff15\uff15\uff15-\uff12\uff16\uff17\uff11", "4155552671"),
    "phone, wrapped": ("call 415 555\n2671 today", "4155552671"),
    "email, full-width at sign": ("mail marta.kowalczyk\uff20example.org", "marta.kowalczyk@example.org"),
    "email, zero-width space inside": ("mail marta.kow\u200balczyk@example.org", "marta.kowalczyk@example.org"),
    "ipv4, full-width dots": ("host 203\uff0e0\uff0e113\uff0e47", "203.0.113.47"),
    "iban, no-break spaces": ("iban DE89\u00a03704\u00a00044\u00a00532\u00a00130\u00a000", "DE89370400440532013000"),
    "iban, wrapped": ("iban DE89 3704 0044\n0532 0130 00", "DE89370400440532013000"),
}

# name -> why it still reaches the provider. See LIMITATIONS.md.
LOOKALIKE_LIMITS = {
    "ssn, horizontal bars": "U+2015 is not one of the dashes the patterns accept",
    "ssn, hyphen bullets": "U+2043 is not one of the dashes the patterns accept",
    "ssn, wrapped after a dash": "an SSN split by a line break is not an SSN shape",
}


@pytest.mark.parametrize("name", sorted(LOOKALIKES))
def test_each_look_alike_spelling_never_reaches_the_provider(name, httpx_mock):
    text, value = LOOKALIKES[name]

    (sent,) = _forwarded_messages([text], httpx_mock)

    leaked = _compact(value) in _compact(sent)
    if name in LOOKALIKE_LIMITS:
        assert leaked, f"{name!r} is now caught: remove it from LOOKALIKE_LIMITS"
    else:
        assert not leaked, f"{name!r} reaches the provider: {sent!r}"
