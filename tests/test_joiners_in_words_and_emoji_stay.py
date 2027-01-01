"""A zero-width joiner in an emoji or in a word of Persian or Hindi is part of the writing.

It was removed with the other invisible characters. Every Persian text lost the joints in its words, and a README
with "👩‍💻" came back with two emoji in the place of one, so an agent could not find the line it had to edit.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy import Shield
from llm_shield_proxy.engines.pii_engine import _WRITTEN_JOINER, INVISIBLE_CHARS_PATTERN

ZWNJ, ZWJ, EMAIL = "\u200c", "\u200d", "ana@example.com"
WRITTEN = {
    "persian": f"من می{ZWNJ}روم و کتاب{ZWNJ}ها را می{ZWNJ}خوانم.",
    "hindi": f"रक{ZWJ}षा और श्री{ZWNJ}मान",
    "sinhala": f"ශ්{ZWJ}රී ලංකා",
    "one person": f"Built by \U0001f469{ZWJ}\U0001f4bb in Lisbon",
    "family": f"\U0001f468{ZWJ}\U0001f469{ZWJ}\U0001f467",
    "skin tone": f"\U0001f469\U0001f3fd{ZWJ}\U0001f680",
    "heart on fire": f"\u2764\ufe0f{ZWJ}\U0001f525",
    "sign": f"\U0001f937{ZWJ}\u2640\ufe0f",
}


@pytest.mark.parametrize("text", WRITTEN.values(), ids=WRITTEN)
def test_it_stays_with_and_without_a_value_in_the_text(text):
    assert Shield().redact(text) == text
    shield = Shield()
    sent = shield.redact(f"{text} {EMAIL} {text}")
    assert EMAIL not in sent and sent.startswith(text) and sent.endswith(text)
    assert shield.restore(sent) == f"{text} {EMAIL} {text}"


@pytest.mark.parametrize(
    "text",
    [
        f"jo{ZWJ}hn",
        f"می{ZWNJ}{ZWNJ}روم",
        f"\U0001f469{ZWNJ}\U0001f4bb",
        f"\U0001f469{ZWJ}{ZWJ}\U0001f4bb",
        f"{ZWJ}\U0001f4bb{ZWJ}",
        "\U0001f469" + "".join(chr(0xE0000 + ord(c)) for c in "hidden") + "\U0001f4bb",
        f"{ZWNJ}{ZWJ}\u200b" * 20,
        "می\u200bروم \u202eabc",
    ],
)
def test_any_other_invisible_character_is_removed(text):
    assert _WRITTEN_JOINER.search(text) is None
    assert Shield().redact(text) == INVISIBLE_CHARS_PATTERN.sub("", text)


@pytest.mark.parametrize("joiner", [ZWJ, ZWNJ])
def test_a_value_with_a_joiner_in_it_is_still_found(joiner):
    for value in (f"an{joiner}a@example.com", f"4111{joiner}111111111111", f"123-45{joiner}-6789"):
        sent = Shield().redact(f"card ssn mail {value}")
        assert value.replace(joiner, "") not in sent.replace(joiner, "")


BOM = "\ufeff"


@pytest.mark.parametrize(
    "text",
    [
        f"{BOM}using System;\n\nnamespace Shop;\n",
        f"     1\t{BOM}using System;\n     2\t\n",
        f"     1\u2192{BOM}<Project Sdk=\"Microsoft.NET.Sdk\">\n",
        f"Output:\n{BOM}# title\r\n",
        f"*** Begin Patch\n*** Add File: a.cs\n+{BOM}using System;\n*** End Patch\n",
        f'const t = "{BOM}using System;";',
    ],
)
def test_the_mark_at_the_start_of_a_file_stays(text):
    assert Shield().redact(text) == text
    shield = Shield()
    sent = shield.redact(f"{text}// {EMAIL}")
    assert EMAIL not in sent and sent.startswith(text) and shield.restore(sent) == f"{text}// {EMAIL}"


@pytest.mark.parametrize("text", [f"{BOM}{BOM}using", f"us{BOM}ing", f"a {BOM}b", f"using{BOM}\n", f"{BOM}\u200busing"])
def test_such_a_mark_in_any_other_place_is_removed(text):
    assert Shield().redact(text) == INVISIBLE_CHARS_PATTERN.sub("", text)


@pytest.mark.parametrize("value", ["ana@example.com", "4111111111111111", "415-555-0132"])
def test_a_value_right_after_the_mark_is_replaced(value):
    shield = Shield()
    sent = shield.redact(f"{BOM}{value}\n")
    assert value not in sent and shield.restore(sent) == f"{BOM}{value}\n"
