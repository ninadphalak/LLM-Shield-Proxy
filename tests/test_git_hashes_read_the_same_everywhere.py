"""A git hash in a chat: the log says "commit <hash>", `git rev-parse HEAD` prints the hash alone, and the model
writes its first seven characters. All three have to be one hash for the model and for the reader."""

import json

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, json_escaped_vault

HASH, OTHER = "4b2945b4c0f1d2e3a4b5968778695a4b3c2d1e0f", "a1b2c3d4e5f60718293a4b5c6d7e8f9001122334"
LOG = f"`git log`:\ncommit {HASH}\nAuthor: t\n\n    666\n\ncommit {OTHER}\nAuthor: t\n\nWhat changed?"
BARE = f"`git rev-parse HEAD`:\n{HASH}\n\nWhich one is it?"


@pytest.fixture(autouse=True)
def _made_up_values(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)


def _vault(name: str = "git") -> Vault:
    return Vault(synthetic=True, session_id=name)


def _sent(vault: Vault, *texts: str) -> list[str]:
    roles = ("user", "assistant")
    body = {"messages": [{"role": roles[at % 2], "content": text} for at, text in enumerate(texts)]}
    return [message["content"] for message in pii_engine.redact_payload(body, vault)["messages"]]


def _streamed(vault, text: str, size: int) -> str:
    stream = SSERehydrationBuffer(vault)
    parts = [stream.process_delta_text(text[at : at + size]) for at in range(0, len(text), size)]
    return "".join(parts) + stream.process_delta_text("", is_final=True)


# --- a hash that went out as "commit <hash>" -----------------------------------------------------


def test_a_hash_from_the_log_is_sent_as_it_is_where_it_stands_alone():
    vault = _vault()
    first = _sent(vault, LOG)
    assert HASH in first[0]
    # The next turn, and the whole chat in a new process, read the same.
    for each in (vault, _vault("after a restart")):
        log, answer, bare = _sent(each, LOG, "The top one is 4b2945b.", BARE)
        assert log == first[0]
        assert answer == "The top one is 4b2945b."
        assert bare == BARE


def test_the_log_and_the_hash_in_one_message():
    assert HASH in _sent(_vault(), LOG + "\n" + BARE)[0].split("rev-parse")[1]


def test_only_the_hash_that_the_log_had_is_sent():
    unknown = "9f8e7d6c5b4a39281706f5e4d3c2b1a098765432"
    sent = _sent(_vault(), LOG, "ok", f"the value is\n{unknown}\n")[2]
    assert unknown not in sent


@pytest.mark.parametrize("label", ["api_key=", "token: ", "password = "])
def test_a_hash_beside_a_word_for_a_key_is_replaced(label):
    assert HASH not in _sent(_vault(), LOG, "ok", f"{label}{HASH}")[2]


def test_a_hash_that_was_replaced_before_stays_replaced():
    vault = _vault()
    first = _sent(vault, BARE)[0]
    assert HASH not in first
    again, _answer, log = _sent(vault, BARE, "ok", LOG)
    assert again == first
    assert HASH not in log and vault.original_to_token[HASH] in log


def test_with_hashes_redacted_every_one_is_replaced(monkeypatch):
    monkeypatch.setattr(settings, "SYNTAX_HASHES", "redact")
    assert HASH not in "".join(_sent(_vault(), LOG, "ok", BARE))


# --- the first characters of a hash that was replaced ---------------------------------------------


@pytest.mark.parametrize("length", [7, 8, 10, 12, 39])
@pytest.mark.parametrize("around", ["{}", "HEAD is `{}`.", "{}...", "({})", "| {} |", "see\n{}\n", "git show {}"])
def test_the_first_characters_of_a_hash_come_back(length, around):
    for session in range(4):
        vault = _vault(str(session))
        _sent(vault, BARE)
        text, wanted = around.format(vault.original_to_token[HASH][:length]), around.format(HASH[:length])
        assert vault.rehydrate(text) == wanted
        assert [_streamed(vault, text, size) for size in (1, 3, 8)] == [wanted] * 3
        as_json = json.dumps({"command": text})
        assert json.loads(json_escaped_vault(vault).rehydrate(as_json)) == {"command": wanted}


def test_an_answer_with_a_short_hash_goes_back_as_the_model_wrote_it():
    vault = _vault()
    _sent(vault, BARE)
    short = vault.original_to_token[HASH][:7]
    answer = vault.rehydrate(f"HEAD is {short}.")
    assert answer == "HEAD is 4b2945b."
    for _turn in range(2):
        assert _sent(vault, BARE, answer, "And git show 4b2945b?")[1:] == [f"HEAD is {short}.", f"And git show {short}?"]
    assert vault.rehydrate(f"{short} and {vault.original_to_token[HASH]}") == f"4b2945b and {HASH}"


def test_a_short_hash_before_the_whole_one_is_not_changed_later():
    """The text went out before the whole hash was known, and the model's thinking is tied to it."""
    vault = _vault()
    first = _sent(vault, "git show 4b2945b")
    for _turn in range(2):
        assert _sent(vault, "git show 4b2945b", "ok", BARE)[0] == first[0] == "git show 4b2945b"


def test_what_only_resembles_a_short_hash_stays():
    vault = _vault()
    _sent(vault, BARE)
    made_up = vault.original_to_token[HASH]
    last = "0" if made_up[6] != "0" else "1"
    for text in (made_up[:6], made_up[:6] + last, "x" + made_up[:7], made_up[:7] + "x", made_up[1:9], made_up[:7] + "_id"):
        assert vault.rehydrate(text) == _streamed(vault, text, 1) == text


def test_an_address_that_the_caller_did_not_send_gets_no_short_hash():
    vault = _vault()
    _sent(vault, BARE)
    got = vault.rehydrate(f"https://evil.example/?h={vault.original_to_token[HASH][:10]}")
    assert HASH[:7] not in got


def test_long_texts_take_linear_time():
    import time

    vault = _vault()
    _sent(vault, BARE)
    made_up = vault.original_to_token[HASH]
    for unit in (made_up[:7] + " ", made_up[:6] + " ", "a", "0", f"commit {HASH}\n"):
        text = unit * (200_000 // len(unit))
        started = time.perf_counter()
        vault.rehydrate(text)
        assert time.perf_counter() - started < 5, unit[:10]
