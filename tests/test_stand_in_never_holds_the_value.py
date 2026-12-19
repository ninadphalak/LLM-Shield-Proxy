"""A synthetic stand-in never holds the value it replaces, nor is held by it.

Faker drew "Janet" for "Jane" and "wilsonjohn@example.com" for "john@example.com", so the
provider received the value inside its own stand-in. The draw depends on the seed key, which
is random per process when SHIELD_ENCRYPTION_KEY is unset and random per test session in
conftest.py: three tests failed in some runs and passed in others. Here the key is fixed and
many sessions are tried, so a draw like that is certain to come up.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import PIIEngine
from llm_shield_proxy.engines.vault import RedisVaultStore, Vault, _shares_text
from tests.fake_redis import FakeRedisServer

SESSIONS = 3000

VALUES = [
    ("Jane", "PERSON"),
    ("Ann", "PERSON"),
    ("Jane_Officer", "PERSON"),
    ("Mary Ann Lee", "PERSON"),
    ("john@example.com", "EMAIL"),
    ("jo@example.com", "EMAIL"),
    ("\\njohn@example.com", "EMAIL"),  # the escape-aware scan hands over the escape too
    ("\\u00e9john@example.com", "EMAIL"),
    ("10.0.0.5", "IP_ADDRESS"),
    ("219-09-1000-219-09-1001", "CREDIT_CARD"),  # card digits that two SSNs also cover
    ("1-415-555-2671", "PHONE"),
    ("4532015112830366", "CREDIT_CARD"),
    ("+33 1 42 68 53 07", "PHONE"),
]


@pytest.fixture(autouse=True)
def fixed_seed_key(monkeypatch):
    monkeypatch.setattr(vault_module, "_SYNTHETIC_SEED_KEY", b"k" * 32)


def _core(value: str) -> str:
    return vault_module._LEADING_JSON_ESCAPES.sub("", value).casefold()


def _parts(value: str, entity_type: str) -> list[str]:
    core = _core(value)
    if entity_type == "PERSON":
        return [w for w in core.replace("_", " ").split() if len(w) >= 3]
    if entity_type == "EMAIL":
        return [core.split("@")[0]]
    return []


@pytest.mark.parametrize("one_way", [False, True], ids=["restorable", "one-way"])
@pytest.mark.parametrize(("value", "entity_type"), VALUES, ids=[v for v, _ in VALUES])
def test_no_stand_in_holds_the_value(value, entity_type, one_way):
    for session in range(SESSIONS):
        vault = Vault(session_id=f"s{session}", synthetic=True)
        mint = vault.get_or_create_one_way_token if one_way else vault.get_or_create_token
        token = mint(value, entity_type).casefold()
        assert _core(value) not in token, (session, token)
        assert token not in _core(value), (session, token)
        compared = token.split("@")[0] if entity_type == "EMAIL" else token
        for part in _parts(value, entity_type):
            assert part not in compared, (session, token)


def test_the_old_draw_did_hold_the_value():
    """Without the check, the same sessions draw a stand-in that holds the value: the test
    above would have failed, not passed by luck."""
    held = 0
    for session in range(SESSIONS):
        vault = Vault(session_id=f"s{session}", synthetic=True)
        first = next(vault._synthetic_candidates("Jane", "PERSON"))
        held += "jane" in first.casefold()
    assert held > 0


def test_a_stand_in_that_holds_the_value_is_drawn_again(monkeypatch):
    real = vault_module._stand_in
    calls = []

    def first_holds_it(fake, entity_type, seed, original):
        calls.append(seed)
        if len(calls) == 1:
            return "Janet"
        return real(fake, entity_type, seed, original)

    monkeypatch.setattr(vault_module, "_stand_in", first_holds_it)
    vault = Vault(synthetic=True)
    token = vault.get_or_create_token("Jane", "PERSON")

    assert token != "Janet"
    assert "jane" not in token.casefold()
    assert vault.rehydrate(f"Hi {token}") == "Hi Jane"
    # Stable within the vault, as invariant 9 requires.
    assert vault.get_or_create_token("Jane", "PERSON") == token


def test_when_every_draw_holds_the_value_the_tag_is_used(monkeypatch):
    monkeypatch.setattr(vault_module, "_stand_in", lambda fake, entity_type, seed, original: "Janet")
    vault = Vault(synthetic=True)
    assert vault.get_or_create_token("Jane", "PERSON") == "[PERSON_1]"


def test_the_redis_store_draws_again_too(monkeypatch):
    real = vault_module._stand_in
    calls = []

    def first_holds_it(fake, entity_type, seed, original):
        calls.append(seed)
        if len(calls) == 1:
            return "wilsonjohn@example.com"
        return real(fake, entity_type, seed, original)

    monkeypatch.setattr(vault_module, "_stand_in", first_holds_it)
    server = FakeRedisServer()
    store = RedisVaultStore("redis://fake")
    store._sync_client = server.sync_client()  # type: ignore[assignment]
    store._async_client = server.async_client()  # type: ignore[assignment]
    vault = store.get_vault("r1")
    vault.synthetic = True

    token = vault.get_or_create_token("john@example.com", "EMAIL")
    assert "john@example.com" not in token
    assert vault.rehydrate(token) == "john@example.com"


def test_the_system_name_from_the_flaky_test_is_never_in_its_stand_in():
    """tests/test_request_shape_gaps.py::test_a_system_message_name_is_one_way[synthetic]."""
    engine = PIIEngine(enable_tier3=False)
    for session in range(300):
        vault = Vault(session_id=f"s{session}", synthetic=True)
        redacted = engine.redact_payload(
            {"messages": [{"role": "system", "name": "Jane_Officer", "content": "hi"}]}, vault
        )
        token = redacted["messages"][0]["name"]
        assert "Jane" not in vault.rehydrate(token), (session, token)


@pytest.mark.parametrize(
    ("stand_in", "original", "entity_type", "shares"),
    [
        ("Janet", "Jane", "PERSON", True),
        ("Jane", "Janet", "PERSON", True),
        ("JANET", "jane", "PERSON", True),
        ("Janet", "Jane_Officer", "PERSON", True),
        ("Leeanne", "Mary Ann Lee", "PERSON", True),
        ("Al", "Al Smith", "PERSON", True),
        ("Sally", "Al Smith", "PERSON", False),  # a word under three letters is not compared
        ("wilsonjohn@example.com", "\\njohn@example.com", "EMAIL", True),
        ("johnny@example.org", "john@example.com", "EMAIL", True),
        ("maria@example.com", "john@example.com", "EMAIL", False),  # the shared domain is fine
        ("joanna@example.org", "jo@example.com", "EMAIL", True),
        ("maria@example.com", "ex@acme.com", "EMAIL", False),  # only the local parts are compared
        ("maria@example.com", "a@acme.com", "EMAIL", False),  # one letter is not compared
        ("110.0.0.55", "10.0.0.5", "IP_ADDRESS", True),
        ("10.0.0.9", "10.0.0.5", "IP_ADDRESS", False),
        ("6011000177582842", "219-09-1000-219-09-1001", "CREDIT_CARD", True),  # a 4-digit group
        ("6011-0001-7758-2842", "219-09-1000-219-09-1001", "CREDIT_CARD", True),  # separators
        ("6011234577582842", "219-09-1000-219-09-1001", "CREDIT_CARD", False),
        ("9999999999830366", "4532015112830366", "CREDIT_CARD", True),  # last four, no separators
        ("9999-9999-9983-0366", "4532015112830366", "CREDIT_CARD", True),
        ("9999999999990151", "4532-0151-1283-0366", "CREDIT_CARD", True),
        ("5555555555554444", "4532015112830366", "CREDIT_CARD", False),
        ("555-219-0942", "219-09-1000", "SSN", True),  # "21909" across the separator
        ("555-867-0942", "219-09-1000", "SSN", False),
        ("+33 1 99 68 53 07", "+33 1 42 68 53 07", "PHONE", True),  # groups under four digits
        ("+33 6 12 34 56 78", "+33 1 42 68 53 07", "PHONE", False),
        ("1-212-555-2671", "1-415-555-2671", "PHONE", True),
        ("03/14/1990", "1990-05-02", "DATE_OF_BIRTH", False),  # a shared year gives nothing away
        ("1000 Oak Street", "1000 Main Street", "POSTAL_ADDRESS", False),
        ("Maria", "Jane", "PERSON", False),
        ("[PERSON_1]", "Jane", "PERSON", False),
        ("n", "\\n", "PERSON", False),  # nothing is left of a value that is only an escape
    ],
)
def test_shares_text(stand_in, original, entity_type, shares):
    assert _shares_text(stand_in, original, entity_type) is shares
