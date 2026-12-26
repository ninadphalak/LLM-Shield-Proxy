"""A synthetic stand-in for a token keeps the public prefix that names its kind.

A GitHub or an OpenAI token used to reach the provider as an AWS access key id. The rest of the
token is drawn. All tokens here are drawn too: no credential-shaped literal is in this file.
"""

from __future__ import annotations

import random
import re
import string

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault
from llm_shield_proxy.engines.pii_engine import TIER1_PATTERNS, pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import redact_model_originated_text
from tests.test_stand_ins_keep_the_shape import _post, _streamed_text
from tests.test_the_reply_scan_leaves_stand_ins import _splits, _streamed

ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"


def _drawn(length: int, alphabet: str = ALNUM) -> str:
    return "".join(random.Random(length).choices(alphabet, k=length))


SLACK = f"{_drawn(12, string.digits)}-{_drawn(13, string.digits)}-{_drawn(24)}"
TOKENS = {
    "ghp_": _drawn(36), "gho_": _drawn(36), "github_pat_": f"{_drawn(22)}_{_drawn(59)}",
    "sk-": _drawn(48), "sk-proj-": _drawn(74) + "_-" + _drawn(80), "sk-ant-": "api03-" + _drawn(93) + "AA",
    "xoxb-": SLACK, "sk_live_": _drawn(24), "whsec_": _drawn(32), "AIza": _drawn(35),
    "hf_": _drawn(34, string.ascii_letters), "glpat-": _drawn(20), "npm_": _drawn(36),
    "sk-or-v1-": _drawn(64, HEX), "ASIA": _drawn(16, string.ascii_uppercase + string.digits),
}  # fmt: skip
TOKENS = {prefix: prefix + body for prefix, body in TOKENS.items()}
END = "\nThen start the service again, and tell the team when it is up and running."


@pytest.fixture(autouse=True, params=[False, True], ids=["", "reply scan on"])
def scan(request, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", request.param)
    return request.param


def _whole(text: str, vault) -> str:
    return vault.rehydrate(redact_model_originated_text(text, vault) if settings.ENABLE_RESPONSE_PII_REDACTION else text)


def _own(prefix: str, session: str = "s") -> tuple[Vault, str]:
    """A session that sent the token after a label, and its stand-in."""
    vault = Vault(session_id=session, synthetic=True)
    sent = pii_engine.redact_text(f"api_key: {TOKENS[prefix]}", vault)
    return vault, sent.removeprefix("api_key: ")


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("prefix", TOKENS)
def test_the_provider_gets_a_token_of_the_same_kind_and_the_client_its_own(prefix, stream, httpx_mock):
    token = TOKENS[prefix]
    for form in ("GITHUB_TOKEN={}\nand more", "api_key: {} , please", "Authorization: Bearer {}\n"):
        text = form.format(token)
        sent, response = _post(text, httpx_mock, f"kind-{stream}", stream)
        before, after = form.split("{}")
        stand_in = sent.removeprefix(before).removesuffix(after)
        assert stand_in.startswith(prefix) and len(stand_in) == 20 and stand_in != token, sent
        reply = _streamed_text(response) if stream else response.json()["choices"][0]["message"]["content"]
        assert reply == text


@pytest.mark.parametrize("name", ["OPENAI_KEY", "KEY", "GITHUB_PAT"])
def test_a_token_found_together_with_its_name_keeps_its_kind(name):
    vault, text = Vault(session_id="s", synthetic=True), f"{name}={TOKENS['ghp_']}"
    sent = pii_engine.redact_text(text, vault)
    assert sent.removeprefix(f"{name}=").startswith("ghp_") and TOKENS["ghp_"][4:] not in sent
    assert _whole(sent + END, vault) == text + END


REPLIES = [
    "Your token is {}, keep it safe.", "KEY={}", "TOKEN: {}", '{{"token": "{}", "n": 1}}', "export GITHUB_TOKEN={}",
    "curl -H 'Authorization: Bearer {}' https://api.example.com/v1", "`{}`", "Two: {},{}",
]  # fmt: skip


@pytest.mark.parametrize("reply", REPLIES)
@pytest.mark.parametrize("prefix", TOKENS)
def test_the_callers_token_comes_back_in_every_split_of_a_reply(prefix, reply):
    vault, own = _own(prefix)
    end = "" if reply.startswith("{") else END
    text, want = reply.format(own, own) + end, reply.format(TOKENS[prefix], TOKENS[prefix]) + end
    assert _whole(text, vault) == want
    assert [chunks for chunks in _splits(text, 5) if _streamed(chunks, vault) != want] == []


@pytest.mark.parametrize(
    "reply",
    [
        "DB_PASSWORD=hunter2pass,API_KEY={}",
        "aws lambda update --environment Variables={{DB_PASSWORD=hunter2pass,API_KEY={}}}",
        "password: hunter2pass={}",
        "secret=hunter2pass|KEY={}",
        "password: 'hunter2pass=KEY={}'",
        'password: "hunter2pass-' + _drawn(28) + ' KEY={}"',
        "KEY={}\nDB_PASSWORD=hunter2pass",
        "TOKEN={}\nAuthorization: Bearer hunter2pass-9917-delta",
        "Authorization: Bearer hunter2pass-9917-delta {}",
        "KEY={}\nAPI_KEY=hunter2pass" + _drawn(33),
        "{} {}hunter2pass" + _drawn(25),
    ],
)
@pytest.mark.parametrize("prefix", ["ghp_", "sk-proj-", "xoxb-", "sk_live_", "hf_"])
def test_a_secret_of_the_model_beside_the_callers_token_is_redacted(prefix, reply, scan):
    vault, own = _own(prefix)
    text = reply.format(own, prefix if prefix != "xoxb-" else "ghp_") + END
    want = _whole(text, vault)
    assert TOKENS[prefix] in want and ("hunter2pass" in want) is not scan
    assert [chunks for chunks in _splits(text, 5) if _streamed(chunks, vault) != want] == []


def test_a_url_gets_the_token_only_when_the_caller_sent_that_url(httpx_mock):
    url = f"https://api.example.com/v1?access_token={TOKENS['ghp_']}"
    sent, response = _post(f"Open {url} now", httpx_mock, "kind-url")
    assert "access_token=ghp_" in sent and TOKENS["ghp_"] not in sent
    assert response.json()["choices"][0]["message"]["content"] == f"Open {url} now"
    vault, own = _own("ghp_")
    assert TOKENS["ghp_"] not in _whole(f"Open https://other.example/?q={own} now", vault)


@pytest.mark.parametrize("prefix", TOKENS)
def test_a_later_turn_gets_the_same_stand_in(prefix, httpx_mock):
    """The client got its token back and sends the chat again."""
    session, token = f"turns-{prefix}", TOKENS[prefix]
    first = _post(f"api_key: {token}", httpx_mock, session)[0]
    assert _post(f"api_key: {token}", httpx_mock, session)[0] == first
    assert _post(f"Authorization: Bearer {token}", httpx_mock, session)[0].endswith(" " + first.removeprefix("api_key: "))


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("prefix", sorted(TOKENS.keys() - {"github_pat_", "sk_live_", "ASIA"}))
def test_a_stand_in_the_client_sends_back_is_restored_in_its_own_session_only(prefix, stream, httpx_mock):
    """Without a label it is sent as it is. (The three kinds left out are found by their shape and get a second one.)"""
    token, own = TOKENS[prefix], f"own-{prefix}-{stream}"

    def ask(text, session, headers=None):
        sent, response = _post(text, httpx_mock, session, stream, headers=headers)
        return sent, _streamed_text(response) if stream else response.json()["choices"][0]["message"]["content"]

    stand_in = ask(f"api_key: {token}", own)[0].removeprefix("api_key: ")
    text = f"use {stand_in} now"
    assert ask(text, own) == (text, f"use {token} now")
    for session, headers in ((f"other-{own}", None), (own, {"Authorization": "Bearer sk-proj-other456"})):
        other = "ghp_" + _drawn(37)[1:]
        ask(f"api_key: {other}", session, headers)  # this session has a stand-in of its own
        sent, reply = ask(text, session, headers)
        assert token not in sent + reply and other not in reply


@pytest.mark.parametrize("prefix", ["ghp_", "github_pat_", "sk-proj-", "xoxb-", "hf_", "sk-or-v1-", "ASIA"])
def test_nothing_after_the_prefix_is_kept(prefix):
    """10,000 draws. A run of four characters of the original is as rare as in an unrelated token."""
    body = TOKENS[prefix][len(prefix) :]
    drawn = [vault_module._same_token(TOKENS[prefix], seed)[len(prefix) :] for seed in range(10_000)]
    assert len(set(drawn)) == 10_000

    parts = {body[at : at + 4] for at in range(len(body) - 3)}
    found = sum(any(part in d for part in parts) for d in drawn)
    alphabet = {"sk-or-v1-": 16, "xoxb-": 10, "ASIA": 36}.get(prefix, 62)
    chance = 10_000 * len(body) * len(drawn[0]) / alphabet**4
    assert found <= max(10, 1.2 * chance), (found, chance)
    for at, character in enumerate(body[: len(drawn[0])]):
        share = sum(d[at] == character for d in drawn) / 10_000
        assert share < 0.13 or character in "-_" and prefix in ("xoxb-", "github_pat_"), (at, share)


def test_two_sessions_and_two_tokens_get_their_own_stand_ins():
    """One session never gives two tokens one stand-in, and no two sessions did in 5,000."""
    stand_ins = {
        Vault(session_id=str(n), synthetic=True).get_or_create_token(token, "GITHUB_PAT")
        for n in range(2_500) for token in (TOKENS["ghp_"], "ghp_" + _drawn(37)[1:])
    }  # fmt: skip
    assert len(stand_ins) == 5_000


def test_tags_and_stateless_tokens_do_not_change():
    for prefix, token in TOKENS.items():
        assert Vault(synthetic=False).get_or_create_token(token, "GITHUB_PAT") == "[GITHUB_PAT_1]"
        assert StatelessCryptoVault().get_or_create_token(token, "GITHUB_PAT").startswith("[ENC_v2_"), prefix


ODD = {
    "a prefix alone": "ghp_", "one character": "sk-a", "nine characters": "ghp_" + _drawn(9), "capital prefix": "GHP_" + _drawn(36),
    "mixed case": "Sk-" + _drawn(40), "in the middle": _drawn(8) + "ghp_" + _drawn(36), "only separators": "xoxb-" + "-" * 30,
    "an unknown prefix": "zz_" + _drawn(36), "a space": "sk-" + _drawn(20) + " x",
}  # fmt: skip


@pytest.mark.parametrize("case", ODD)
def test_a_value_with_no_usable_known_prefix_gets_the_stand_in_of_its_type(case):
    vault = Vault(synthetic=True)
    stand_in = vault.get_or_create_token(ODD[case], "SECRET_KEY")
    assert re.fullmatch(r"AKIA[0-9A-Z]{16}", stand_in)
    assert _whole(f"key {stand_in} ok{END}", vault) == f"key {ODD[case]} ok{END}"


@pytest.mark.parametrize(
    "token, kept",
    [
        ("ghp_" + _drawn(10_000), "ghp_"), ("xoxb-" + "1-" * 5_000 + "a", "xoxb-"), ("ghp_" + _drawn(10), "ghp_"),
        ("ghp_sk-proj-" + _drawn(40), "ghp_"), ("sk-proj-" + _drawn(40), "sk-proj-"), ("\\nsk-" + _drawn(40), "sk-"),
        ("whsec_" + _drawn(20) + "+/" + _drawn(9) + "=", "whsec_"), ("hf_" + "1" * 34, "hf_"),
        *(("sk-ant-" + form + _drawn(95), "sk-ant-") for form in ("api03-", "admin01-", "oat01-")),
    ],
)  # fmt: skip
def test_an_unusual_token_gets_a_stand_in_of_its_kind_and_comes_back(token, kept):
    vault = Vault(synthetic=True)
    stand_in = vault.get_or_create_token(token, "SECRET_KEY")
    assert stand_in.startswith(kept) and len(stand_in) == 20, stand_in
    text = f"key {stand_in} ok{END}"
    want = text.replace(stand_in, token)
    assert _whole(text, vault) == want and _streamed([text[i : i + 7] for i in range(0, len(text), 7)], vault) == want


def test_the_stand_ins_know_every_prefix_of_the_detectors():
    """Fails when a detector learns the prefix of a token that the stand-ins do not know."""
    known = vault_module._TOKEN_PREFIXES
    gated = {need for kind, pattern in TIER1_PATTERNS if kind in ("GITHUB_PAT", "SLACK_TOKEN", "AWS_API_KEY")
             for need in getattr(pattern, "needs", ())}  # fmt: skip
    assert "glpat-" in gated and gated <= set(known)
    assert min(20 - len(prefix) for prefix in known) >= 9
