"""The French social security number (NIR): thirteen characters and a key of two digits.

Two patterns, both read by `pii_engine`: the number with its key anywhere in a text when the key is right,
and the number right after its label, with a wrong key or with none.

Where the rules come from: the parts (sex, year, month, place of birth, "2A" or "2B" for Corsica, order) and
the months 20 to 99 for a month that is not known are described by Insee. The key, 97 less the remainder of
the number divided by 97, is the formula in wide use; no official text was found that states it.
"""

from __future__ import annotations

import random
import re
from typing import Optional, Tuple

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vat_numbers import _BETWEEN, _COMPACT, _LEFT, _NAME_LEFT, _RIGHT, luhn_ok

_S = "[ .]?"
# 1 and 2 for a man and a woman, 3 and 4 before the number is certain, 7 and 8 for a provisional one. All
# groups apart or none (the key can be apart alone): "1850578 00608491" is two numbers.
NIR = re.compile(
    _LEFT
    + "[1-478]([ .]?)[0-9]{2}\\1(?:0[1-9]|1[0-2]|[2-9][0-9])\\1(?:[0-9]{2}|2[ABab])\\1[0-9]{3}\\1[0-9]{3}[ .-]?[0-9]{2}"
    + _RIGHT
)
# The same with less of the shape and without a look-around, so a scan skips ahead to it.
NIR_GATE = re.compile(f"[1-478]{_S}[0-9]{{2}}{_S}[0-9]{{2}}{_S}[0-9][0-9ABab]{_S}[0-9]{{3}}{_S}[0-9]{{3}}")
NIR_AFTER_LABEL = re.compile(
    _LEFT
    + r"(?i:(?:[a-z]{1,16}_){0,2}(?:(?:n[\u00b0\u00bao]?\.?|num[e\u00e9]ro)[ _]?)?(?:d'|de[ _]|d[e']assur[e\u00e9][ _])?"
    + r"(?:s[e\u00e9]curit[e\u00e9][ _]sociale|s[e\u00e9]cu|nir|insee|nss|ss)"
    + _BETWEEN
    + f"(?P<number>[1-8]{_S}[0-9]{{2}}{_S}[0-9]{{2}}{_S}[0-9][0-9AB]{_S}[0-9]{{3}}{_S}[0-9]{{3}}"
    + r"(?:[ ]?[ /.-]?[ ]?(?:\(?cl[e\u00e9][ ]?:?[ ]?)?[0-9]{2})?))"
    + _RIGHT
)
NIR_LABEL_PARTS = ("s\u00e9cu", "secu", "nir", "insee", "ss")
NIR_LABEL = r"(?:s\u00e9cu|secu|nir(?![a-z])|insee|nss(?![a-z])|ss(?<!(?<!\\)[a-z]ss)(?![a-z]))"
# The number in a cell or a field that is named like one, and what names it.
NIR_ANY = re.compile(
    _LEFT + f"(?i:[1-8]{_S}[0-9]{{2}}{_S}[0-9]{{2}}{_S}[0-9][0-9AB]{_S}[0-9]{{3}}{_S}[0-9]{{3}}(?:[ ]?[ /.-]?[ ]?[0-9]{{2}})?)" + _RIGHT
)
NIR_NAME = re.compile(_NAME_LEFT + r"(?:s[e\u00e9]curit[e\u00e9][ _]sociale|s[e\u00e9]cu|nir|insee|nss|ss)(?![a-z0-9])")


def nir_key(thirteen: str) -> int:
    """The key of the first thirteen characters, in capitals. Corsica's 2A counts as 19 and 2B as 18."""
    return 97 - int(thirteen.replace("2A", "19").replace("2B", "18")) % 97


def nir_ok(value: str) -> bool:
    """Whether `value` has its key, and the key is right."""
    number = _COMPACT.sub("", value).upper()
    return len(number) == 15 and nir_key(number[:13]) == int(number[13:])


def nir(value: str) -> Optional[Tuple[int, int]]:
    """The whole of `value`, a match of NIR, or None when its key is wrong. One number of 15 digits in 160
    would pass; with the usual sexes and months alone it is one in some 4,000."""
    if not settings.DETECT_EU_IDS or not nir_ok(value):
        return None
    number = _COMPACT.sub("", value).upper()
    if value[:13].isdigit() and not (number[0] in "12" and number[3] in "01"):
        return None  # a rare sex or month: 13 digits in one run are then too often another number
    if number[:2] in ("34", "37") and luhn_ok(number):
        return None  # an American Express card: one in 97 has a key that fits
    return 0, len(value)


def nir_after_label(value: str) -> Optional[Tuple[int, int]]:
    if not settings.DETECT_EU_IDS:
        return None
    found = NIR_AFTER_LABEL.fullmatch(value)
    return None if found is None else found.span("number")


def nir_stand_in(original: str, seed: int) -> str:
    """A made-up number with nothing between its digits. Its month is 13 to 19, which no number has, and its
    key is wrong, so it is nobody's; with no key when the original has none."""
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    while True:
        number = (
            f"{rng.choice('12')}{rng.randrange(100):02d}{rng.randrange(13, 20)}{rng.randrange(1, 96):02d}"
            f"{rng.randrange(1, 1000):03d}{rng.randrange(1, 1000):03d}"
        )
        if len(re.sub("[^0-9ABab]", "", original)) != 13:
            number += f"{(nir_key(number) + rng.randrange(1, 97) - 1) % 97 + 1:02d}"
        if not luhn_ok(number):  # nor does it read as a card
            return number
