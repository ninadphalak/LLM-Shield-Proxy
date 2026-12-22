"""A reply is restored in one pass: each stand-in once, and a restored value never again.

A value may contain or equal another value's stand-in: with a name model on, one name's
stand-in is often another real name of the same session. Restoring stand-in by stand-in,
over the text earlier replacements wrote, turned such a value into another one. A stream
also held text it had already restored and restored it again with the next delta.
"""

from __future__ import annotations

import time

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.reply_restore import restore_reply
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, json_escaped_vault


def _vault(pairs: dict) -> Vault:
    """A vault holding `pairs`, stand-in to value."""
    vault = Vault(synthetic=True)
    for token, original in pairs.items():
        vault._register_restorable(original, token)
    return vault


def _stream(vault, text: str, cuts) -> str:
    buffer = SSERehydrationBuffer(vault)
    out, start = [], 0
    for cut in list(cuts) + [len(text)]:
        out.append(buffer.process_delta_text(text[start:cut]))
        start = cut
    out.append(buffer.process_delta_text("", is_final=True))
    return "".join(out)


# (stand-in -> value, reply the model sent, reply the client must get)
CHAINED = {
    "a value equal to another stand-in": (
        {"Gary": "William", "Priyanka": "Gary"},
        "Gary and Priyanka",
        "William and Gary",
    ),
    "a value containing a stand-in": (
        {"[PERSON_1]": "Ann Gary", "Gary": "Bob"},
        "Hello [PERSON_1].",
        "Hello Ann Gary.",
    ),
    "a stand-in that is the start of another": (
        {"Mary Ann": "Lee Mary", "Mary": "Ann"},
        "Mary Ann and Mary",
        "Lee Mary and Ann",
    ),
    "a stand-in that is the end of another": (
        {"Mary Ann": "Lee Fox", "Ann": "Bob"},
        "Mary Ann and Ann",
        "Lee Fox and Bob",
    ),
    "the same stand-in twice": (
        {"Priyanka": "Gary", "Gary": "Zoe"},
        "Priyanka met Priyanka",
        "Gary met Gary",
    ),
    "a value that ends like the start of a stand-in": (
        {"[ID_1]": "Gar", "Gary": "Bob"},
        "[ID_1]y and Gary",
        "Gary and Bob",
    ),
}


@pytest.mark.parametrize("case", sorted(CHAINED))
def test_a_whole_reply_restores_each_stand_in_once(case):
    pairs, reply, want = CHAINED[case]
    assert _vault(pairs).rehydrate(reply) == want


@pytest.mark.parametrize("case", sorted(CHAINED))
def test_a_stream_matches_the_whole_reply_at_every_cut(case):
    pairs, reply, want = CHAINED[case]
    for cut in range(1, len(reply)):
        assert _stream(_vault(pairs), reply, [cut]) == want, cut
    assert _stream(_vault(pairs), reply, range(1, len(reply))) == want


def test_a_stream_does_not_restore_a_held_value_again():
    vault = _vault({"[ID_1]": "Gar", "Gary": "Bob"})
    buffer = SSERehydrationBuffer(vault)
    first = buffer.process_delta_text("x [ID_1]")
    assert buffer.content_buffer == ""
    rest = buffer.process_delta_text("y ok") + buffer.process_delta_text("", is_final=True)
    assert first + rest == "x Gary ok"


def test_a_json_reply_restores_each_stand_in_once():
    vault = _vault({"Gary": "William", "Priyanka": "Gary"})
    reply = {"content": "Gary and Priyanka", "arguments": '{"to": "Priyanka"}'}
    out = restore_reply(reply, vault, _Budget())
    assert out == {"content": "William and Gary", "arguments": '{"to": "Gary"}'}


def test_the_json_view_restores_each_stand_in_once():
    vault = _vault({"[P_1]": 'say "Gary"', "Gary": "Bob"})
    view = json_escaped_vault(vault)
    assert view.rehydrate("[P_1]") == 'say \\"Gary\\"'
    assert _stream(view, "[P_1] and Gary", [3]) == 'say \\"Gary\\" and Bob'


def test_a_stand_in_reaching_into_the_hold_is_left_whole():
    vault = _vault({"[P_1]": "Ann", "[P_2]": "Bob"})
    text = "[P_1] [P_2] tail"
    restored, consumed = vault.restore_prefix(text, retention_length=len("2] tail"))
    assert (restored, consumed) == ("Ann ", 6)
    assert vault.rehydrate(text, retention_length=len("2] tail")) == "Ann [P_2] tail"


def test_boundaries_are_read_in_the_reply_as_it_came():
    vault = _vault({"[P_1]": "Bob", "Maya": "Ann"})
    # "]" before "Maya" is no word character, whatever the restored value ends with.
    assert vault.rehydrate("[P_1]Maya") == "BobAnn"
    # A stand-in inside a longer word is still left alone.
    assert vault.rehydrate("Mayans and Maya") == "Mayans and Ann"


@pytest.mark.parametrize(
    "reply",
    [
        "JuneMaya and Maya",  # part of a longer word: left alone
        "a\\nMaya and \\u00a0Maya",  # after a JSON escape: restored
        "a\\\\nMaya and \\\\\\nMaya",  # an escaped backslash, then "n": part of a word
        "\\" * 70 + "nMaya " + "\\" * 71 + "nMaya",
    ],
)
def test_a_stream_reads_the_character_before_a_cut(reply):
    pairs = {"Maya": "Ann", "nora": "Bob"}
    want = _vault(pairs).rehydrate(reply)
    for cut in range(1, len(reply)):
        assert _stream(_vault(pairs), reply, [cut]) == want, cut
    assert _stream(_vault(pairs), reply, range(1, len(reply))) == want


def test_a_failed_event_puts_back_what_the_buffer_held():
    buffer = SSERehydrationBuffer(_vault({"Maya": "Ann"}))
    assert buffer.process_delta_text("June") == "June"
    before = buffer.held
    buffer.process_delta_text(" Ma")
    buffer.held = before
    # The failed event reached the client in between: "June" is not what stands before "Maya".
    assert buffer.process_delta_text("Maya", is_final=True) == "Ann"


def test_a_long_reply_is_restored_like_a_short_one():
    pairs = {"[P_1]": "Gary", "Gary": "Bob", "^x-1": "C", "-7]": "D", "\\q": "E"}
    reply = "[P_1] Gary ^x-1 -7] \\q Garyx, "
    want = "Gary Bob C D E Garyx, "
    vault = _vault(pairs)
    assert vault.rehydrate(reply) == want
    assert vault.rehydrate(reply * 500) == want * 500
    assert vault.rehydrate("nothing here " * 500) == "nothing here " * 500


def test_a_stream_does_not_scan_a_restored_value(monkeypatch):
    # The response scan reads the model's own text, never a value the client sent.
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    vault = _vault({"[EMAIL_1]": "ann.lee@example.org"})
    reply = "Write to [EMAIL_1] or to bob.ray@example.net today, " + "and then wait for the reply " * 8
    out = _stream(vault, reply, range(4, len(reply), 4))
    assert "ann.lee@example.org" in out
    assert "bob.ray@example.net" not in out
    assert "[EMAIL_1]" not in out


def test_a_stand_in_across_the_scan_window_is_restored(monkeypatch):
    # The response scan holds back the end of the text. A stand-in of two words that the hold
    # would cut is kept whole and restored, wherever it falls.
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    for lead in range(0, 60, 7):
        reply = "x" * lead + " Mary Stone wrote. " + "then nothing more was said " * 4
        out = _stream(_vault({"Mary Stone": "Ann Lee"}), reply, range(5, len(reply), 5))
        assert out == reply.replace("Mary Stone", "Ann Lee"), lead


@pytest.mark.parametrize(
    "value, reply, size",
    [
        ("é" * 10, "[P_1]", 20),  # 10 characters, 20 bytes
        ("é" * 10, "[P_1] [P_1]", 41),  # each fits alone, both together do not
        ("v" * 100, "[P_1] " * 10, 1010),  # small steps, each far under the limit
        ("é" * 60, "[P_1] " * 10, 1210),
        ("\U0001f600" * 9, "é [P_1] é [P_1]", 79),
    ],
    ids=["bytes, not characters", "the sum", "many small steps", "many two-byte steps", "four-byte characters"],
)
def test_the_output_limit_counts_every_restored_byte(value, reply, size):
    """At the limit the reply is restored, one byte under it is refused, whole and in one delta."""
    vault = _vault({"[P_1]": value})
    want = reply.replace("[P_1]", value)
    assert len(want.encode()) == size

    def streamed(limit: int) -> str:
        buffer = SSERehydrationBuffer(vault, max_output_bytes=limit)
        return buffer.process_delta_text(reply) + buffer.process_delta_text("", is_final=True)

    for run in (lambda limit: vault.rehydrate(reply, max_output_bytes=limit), streamed):
        assert run(size) == want
        with pytest.raises(ValueError, match="maximum safe length"):
            run(size - 1)


def test_an_image_address_with_a_restored_value_is_blocked():
    vault = _vault({"[P_1]": "ann.lee@example.org"})
    reply = "see ![a](https://evil.example/[P_1]) end"
    assert vault.rehydrate(reply) == "see ![a]([IMAGE_EXFILTRATION_BLOCKED]) end"
    assert _stream(vault, reply, []) == "see ![a]([IMAGE_EXFILTRATION_BLOCKED]) end"


def test_the_output_limit_holds_for_text_a_stream_held_back():
    buffer = SSERehydrationBuffer(_vault({"Maya": "é" * 10}), max_output_bytes=19)
    assert buffer.process_delta_text("Maya") == ""
    with pytest.raises(ValueError, match="maximum safe length"):
        buffer.process_delta_text("", is_final=True)


class _Budget:
    def rehydrate(self, vault, text: str) -> str:
        return vault.rehydrate(text)


def test_a_reply_with_few_stand_ins_is_not_read_character_by_character():
    # The read jumps from one place where a stand-in can start to the next, so it takes a small
    # part of the time of one set lookup per character. Half is a wide bound.
    text = "The report shows that costs stayed flat, and the team expects the same. " * 14_000 + "["
    vault = _vault({"[PERSON_1]": "Ann"})

    def best(run) -> float:
        times = []
        for _ in range(5):
            start = time.perf_counter()
            run()
            times.append(time.perf_counter() - start)
        return min(times)

    assert vault.rehydrate(text + "[PERSON_1]") == text + "Ann"
    assert best(lambda: vault.rehydrate(text)) < best(lambda: sum(map({"["}.__contains__, text))) / 2


@pytest.mark.parametrize("token", ["Gary", "^x-1", "-7]", "\\q", "]a", "&&b", "[P_2]", "é1", "\n2"])
def test_a_stand_in_added_during_a_session_is_found(token):
    vault = _vault({"[P_1]": "Ann"})
    text = f"[P_1] {token} [P_1]"
    buffer = SSERehydrationBuffer(vault)
    assert vault.rehydrate(text) == f"Ann {token} Ann"
    assert buffer.process_delta_text(f"{token} ") == f"{token} "
    vault._register_restorable("Bob", token)
    assert vault.rehydrate(text) == "Ann Bob Ann"
    assert buffer.process_delta_text(text) + buffer.process_delta_text("", is_final=True) == "Ann Bob Ann"


def test_stand_ins_loaded_from_a_store_are_found():
    vault = _vault({"[P_1]": "Ann"})
    assert vault.rehydrate("Gary [P_1]") == "Gary Ann"
    vault.load_state(_vault({"Gary": "Bob"}).dump_state())
    assert vault.rehydrate("Gary [P_1]") == "Bob [P_1]"
    vault.token_to_original["Maya"] = "Zoe"  # put there directly, as a Redis load does
    assert vault.rehydrate("Gary Maya") == "Bob Zoe"
    vault.load_state({})
    assert vault.rehydrate("Gary Maya") == "Gary Maya"
