"""The numbers of passports and of national identity cards, after a word that says what they are.

The labels are those of English, German, French, Italian, Spanish, Dutch and Polish. The numbers of the six
countries have no shape that nothing else has, so none is looked for without a label, and no check digit is
asked for: a typo in a real number is still someone's number.

What the numbers look like. Germany: nine letters and digits, without vowels and some other letters
(Personalausweisgesetz section 2, Passverordnung and Personalausweisverordnung, annexes), for a temporary
document one letter and seven digits, and ten digits and a "D" on old cards. The Netherlands: two letters, six
letters or digits, one digit (Rijksdienst voor Identiteitsgegevens). Spain: three letters and six digits, on a
DNI card the support number (Ministry of Education, help page). For France (passport 12AB34567, card twelve
digits or nine letters and digits), Italy (YA1234567, CA12345AA) and Poland (AA1234567, ABC123456) we found no
official text; these are the forms in wide use.
"""

from __future__ import annotations

import random
import re
from typing import Callable, Optional, Tuple

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vat_numbers import _COMPACT, _LEFT, _NAME_LEFT, _RIGHT

# A bare "n" does not stand right behind the label: "perso" and "n" are not "person".
_NO = r"(?:(?:[ ._/-]{0,2}(?:no|nr|n[\u00b0\u00ba]|num(?:ber|mer|ero|\u00e9ro)?|n\u00famero|numer|#)|[ ._/-]{1,2}n)\.?(?![a-z]))"
_IDENTITY = r"identit(?:y|\u00e9|e|\u00e0|a['\u2019]?|\u00e4t)"

_PASSPORT = (
    r"(?:(?:reise)?pass(?:nummer|[ _-]?nr\.?|[ _-]nummer)|reisep(?:ass|a\u00df|\u00e4sse)(?:es)?|pass(?=[ ]?:)|"
    r"pass[ _-]?ports?|passeports?(?:[ ]biom\u00e9trique)?|passaport[oi]|pasaporte|paspoort(?:nummer|nr\.?)?|paszport(?:u|em|owy)?)" + _NO + "?"
)
_CARD = (
    r"(?:(?:national[ _-]?)?(?:id|identity|identification)[ _-]?card|national[ _]id|"
    r"(?:bundes)?(?:personal)?ausweis(?:nummer|[ _-]?nr\.?|[ _-]nummer)|(?:bundes)?personalausweis(?:es)?|bpa(?=[^a-z])|perso(?:nr\.?)?(?![a-z])|"
    r"carte[ _](?:nationale[ _])?(?:d['\u2019 _])?" + _IDENTITY + r"|cnie?|pi\u00e8ce d['\u2019]" + _IDENTITY + "|"
    r"cart[ae][ _](?:d['\u2019 _]|di )?" + _IDENTITY + r"(?:[ _]elettronica)?|c\.?i\.?e\.?(?![a-z])|c\.i\.|"
    r"(?:n\u00famero|n[\u00fau]m\.?|numero|n\.?[\u00b0\u00bao]\.?)(?:[ _]de)?[ _]soporte(?:[ _](?:del?[ _])?(?:dni|nie))?|soporte(?:[ _](?:del?[ _])?(?:dni|nie)|(?=[ ]?:))|support number|i[dx]esp|ci(?=[ ][a-z]{2}[0-9]{5})|"
    r"(?:identiteits|id)[ _-]?kaart(?:nummer|nr\.?)?|identiteitsbewijs|"
    r"dow[\u00f3o]d(?:u|em)?(?:[ _](?:osobist\w{1,4}|os\.)|(?=[ ]?:|[ ]nr))|dow\. os\.|(?:nr|numer|seria(?: i (?:nr|numer))?)[ _]dowodu(?:[ _]osobistego)?)" + _NO + "?"
)
_G = "[ ]?"
# In capitals or small letters: the forms with letters and digits in fixed places.
_FIXED = (
    f"[0-9]{{2}}{_G}[A-Z]{{2}}{_G}[0-9]{{5}}|[A-Z]{{2}}{_G}[0-9]{{5}}{_G}[A-Z]{{2}}|[A-Z]{{2}}{_G}[0-9]{{6,7}}|[A-Z]{{3}}{_G}[0-9]{{6}}|[A-Z]{_G}[0-9]{{7,8}}"
)
# In capitals only: nine letters and digits in any places, one digit at least, with the check digit and the "D"
# that follow them on a German card.
_MIXED = r"(?=[A-Z]{0,8}[0-9])[A-Z0-9]{9}(?:[ ]?[0-9]D?|[ ]?[0-9]?D)?|(?=[A-Z ]{0,10}[0-9])(?=[0-9 ]{0,10}[A-Z])(?:[A-Z0-9]{3}(?: [A-Z0-9]{3}){2}|[A-Z0-9]{4} [A-Z0-9]{5}|[A-Z0-9]{5} [A-Z0-9]{4})"
_IN_SMALL_LETTERS = "(?=(?:[a-z]{0,6}[0-9]){3})[a-z0-9]{9}"
_DIGITS = r"[0-9]{9}|[0-9]{12}|[0-9]{10}(?:[ ]?D)?|[0-9]{4} [0-9]{4} [0-9]{4}|[0-9]{3} [0-9]{3} [0-9]{3}"
_NUMBER = f"(?i:{_FIXED})|{_MIXED}|{_IN_SMALL_LETTERS}|{_DIGITS}"
# What may stand between: "(DE)", "of Ana is", "seria", a quote (a JSON key), ":", "=", "#" or "|".
# On the next line of a form: "Pasaporte", then "N\u00famero: XKQ219843".
_NEXT_LINE = (
    r"[ \t]*\r?\n[ \t]*(?i:(?:documentnummer|dokumentennummer|(?:seria i )?(?:numer|nr)|n\u00famero|num[e\u00e9]ro|nummer|number|n[\u00b0\u00bao]\.?)"
    r"(?:[ ](?:del?|du|dokumentu|of the))?(?:[ ]document[eo]?)?)[ ]?:[ ]?"
)
_BETWEEN = (
    r"(?:" + _NEXT_LINE + r"|[ ]?\((?i:serien-?nummer|n[\u00b0\u00bao]\.?|nr\.?|number)[ ]?:?[ ]?|"
    r"(?:[ ]?\([^()\n]{1,24}\))?(?i:(?:[ ](?!to |do )[^\W\d_]{1,12}){0,2}[ ](?:is|was|ist|lautet|war|est|\u00e8|\u00e9|es|to|:|seria|s\u00e9rie|serie|n[r\u00b0\u00bao]?\.?))?"
    r"(?:\\?[\"'])?[ \t]{0,3}(?:[:=#|\u2013,-][ \t]{0,3}){0,2}(?:\\?[\"'])?[ \t]{0,3}(?i:(?:nr|no|n[\u00b0\u00bao])\.?[ ]?)?)"
)


def _after_label(label: str) -> re.Pattern[str]:
    return re.compile(
        _LEFT + "(?i:(?:[a-z]{1,16}_){0,2}" + label + ")" + _BETWEEN + r"(?<![^\W\d_])" + f"(?P<number>{_NUMBER})" + _RIGHT
    )


PASSPORT_AFTER_LABEL = _after_label(_PASSPORT)
PASSPORT_PARTS = ("pass", "paspoort", "pasaporte", "paszport", "reisep")
PASSPORT_LABEL = r"(?:pass(?![a-z])|passp|passn|passeport|passaport|paspoort|pasaporte|paszport|reisep)"
PASSPORT_NAME = re.compile(_NAME_LEFT + _PASSPORT + "(?![a-z0-9])")
CARD_AFTER_LABEL = _after_label(_CARD)
CARD_PARTS = ("card", "national", "ausweis", "perso", "identit", "cni", "cie", "c.i", "soporte", "esp", "kaart", "dow", "bpa", "support number", "ci ")
CARD_LABEL = (
    r"(?:(?:id|identity|identification)[ _-]?card|national[ _]id|ausweis|perso(?:nr)?(?![a-z])|identit|cnie?(?![a-z])|c\.?i\.?e(?![a-z])|c\.i\.|"
    r"soporte|support number|i[dx]esp|id[ _-]?kaart|bpa(?![a-z])|ci (?=[a-z]{2}[0-9])|dow[\u00f3o]d)"
)
CARD_NAME = re.compile(_NAME_LEFT + _CARD + "(?![a-z0-9])")
DOCUMENT_NUMBER = re.compile(_LEFT + f"(?:{_NUMBER})" + _RIGHT)
_WITH_LETTERS = re.compile(f"(?i:{_FIXED})|(?=(?:[A-Z]{{0,8}}[0-9]){{2}})(?=[0-9]{{0,8}}[A-Z])[A-Z0-9]{{9}}[0-9]?D?|[0-9]{{10}}D")


def _finder(pattern: re.Pattern[str]) -> Callable[[str], Optional[Tuple[int, int]]]:
    """Where the number is in a match of `pattern`."""

    def find(value: str) -> Optional[Tuple[int, int]]:
        found = pattern.fullmatch(value) if settings.DETECT_ID_DOCUMENTS else None
        return None if found is None else found.span("number")

    return find


passport_after_label = _finder(PASSPORT_AFTER_LABEL)
card_after_label = _finder(CARD_AFTER_LABEL)


def looks_like_a_document(value: str) -> bool:
    """Whether `value`, a match of DOCUMENT_NUMBER a few words from its label, has letters and digits as such
    a number has. Digits alone are too often another number there."""
    return _WITH_LETTERS.fullmatch(value) is not None


_LETTERS = "CFGHJKLMNPRTVWXYZ"


def document_stand_in(original: str, seed: int) -> str:
    """Another number with a letter for each letter and a digit for each digit of `original`, with nothing
    between them. No country names a range that is never given out, so it can be the number of a real document."""
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    compact = _COMPACT.sub("", original) or "C01X00T47"
    while True:
        drawn = "".join(rng.choice("123456789") if one.isdigit() else rng.choice(_LETTERS) for one in compact)
        if drawn != compact.upper():
            return drawn
