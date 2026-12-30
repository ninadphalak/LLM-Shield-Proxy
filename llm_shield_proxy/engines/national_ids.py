"""The numbers that name a person in Italy (codice fiscale) and in Spain (DNI and NIE).

Each has two patterns, both read by `pii_engine`: the number anywhere in a text when its check letter is
right, and the number right after its label whatever the check letter is, so a mistyped one is replaced too.

Where the rules come from: the codice fiscale from the decree of the Italian Ministry of Finance of 23
December 1976, no. 13813 (the letters, the day plus 40 for a woman, the letters that replace digits when two
people would get the same code, and the check letter); the letter of a DNI and a NIE from the Spanish
Ministry of the Interior.
"""

from __future__ import annotations

import random
import re
from typing import Optional, Tuple

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vat_numbers import (
    _BETWEEN,
    _COMPACT,
    _DNI_LETTERS,
    _LEFT,
    _NAME_LEFT,
    _RIGHT,
    _es_person_check,
    luhn_ok,
)

# --- Codice fiscale: surname, name, year, month, day, town, check letter ("RSS MRA 85T10 A562 S") ---

# The letters that stand for 0 to 9 when two people would get one code. They are used from the last digit on,
# so the year, the first digits of the seven, is read as digits only.
_FOR_A_DIGIT = "LMNPQRSTUV"
_D = f"[0-9{_FOR_A_DIGIT}]"
_MONTHS = "ABCDEHLMPRST"
_CODE = f"[A-Z]{{3}} ?[A-Z]{{3}} ?[0-9]{{2}}[{_MONTHS}]{_D}{{2}} ?[A-Z]{_D}{{3}} ?[A-Z]"
CODICE_FISCALE = re.compile(_LEFT + f"(?i:{_CODE})" + _RIGHT)
# The number in a cell or a field that is named like one, and what names it.
CODICE_FISCALE_ANY = re.compile(_LEFT + r"(?i:[A-Z]{3} ?[A-Z]{3} ?[A-Z0-9]{5} ?[A-Z0-9]{4} ?[A-Z0-9]|[0-9]{11})" + _RIGHT)
CODICE_FISCALE_NAME = re.compile(_NAME_LEFT + r"(?:cod(?:ice|\.)?[ _-]?fisc(?:ale|\.)?|c\.?f\.?)(?![a-z0-9])")
CODICE_FISCALE_LABEL = r"(?:cod(?:ice|\.)?[ _-]?fisc|c\.?f(?![a-z])(?<!(?<!\\)[a-z]cf))"
# The year, the month and the day. It starts with a digit, so a scan skips ahead to one.
CODICE_FISCALE_GATE = re.compile(f"[0-9]{{2}}[{_MONTHS}{_MONTHS.lower()}][0-9{_FOR_A_DIGIT}{_FOR_A_DIGIT.lower()}]{{2}} ?[A-Za-z]")
CODICE_FISCALE_AFTER_LABEL = re.compile(
    _LEFT
    # "P. IVA e C.F." is one label, of a VAT number.
    + r"(?i:(?<!iva/)(?<!iva-)(?<!iva e )(?<!iva / )(?<!iva - )(?:[a-z]{1,16}_){0,2}(?:cod(?:ice|\.)?[ _-]?fisc(?:ale|\.)?|c\.?f\.?)(?:[ ](?:n\.?|nr\.?|no\.?|numero|del cliente))?"
    # A company has its eleven digits here.
    + _BETWEEN + r"(?P<number>[A-Z]{3} ?[A-Z]{3} ?[A-Z0-9]{5} ?[A-Z0-9]{4} ?[A-Z0-9]|[0-9]{11}))"
    + _RIGHT
)

# The value of a character in an odd place, for 0 to 9 and for A to Z (A has the value of 0, and so on to J).
_ODD = (1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23)


def _place_of(character: str) -> int:
    return int(character) if character.isdigit() else ord(character) - ord("A")


def codice_fiscale_letter(first_fifteen: str) -> str:
    """The check letter of a code, from its first fifteen characters in capitals."""
    total = sum(_place_of(one) if at % 2 else _ODD[_place_of(one)] for at, one in enumerate(first_fifteen))
    return chr(ord("A") + total % 26)


def codice_fiscale_ok(value: str) -> bool:
    """Whether `value` can be a code: a day of a month, and the check letter or a company's check digit."""
    code = _COMPACT.sub("", value).upper()
    if code.isdigit():
        return luhn_ok(code)
    day = code[9:11].translate(str.maketrans(_FOR_A_DIGIT, "0123456789"))
    return day.isdigit() and int(day) % 40 in range(1, 32) and int(day) < 72 and codice_fiscale_letter(code[:15]) == code[15]


def codice_fiscale(value: str) -> Optional[Tuple[int, int]]:
    """The whole of `value`, a match of CODICE_FISCALE, or None when it cannot be one."""
    return (0, len(value)) if settings.DETECT_EU_IDS and codice_fiscale_ok(value) else None


def codice_fiscale_after_label(value: str) -> Optional[Tuple[int, int]]:
    if not settings.DETECT_EU_IDS:
        return None
    found = CODICE_FISCALE_AFTER_LABEL.fullmatch(value)
    if found is None or not any(map(str.isdigit, found["number"])):
        return None
    return found.span("number")


def codice_fiscale_stand_in(original: str, seed: int) -> str:
    """A made-up code with no spaces and a wrong check letter, or eleven digits with a wrong check digit for
    the eleven of a company. Nobody has it: a right letter could make it the code of a real person."""
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    if re.fullmatch("[0-9]{11}", original):
        while luhn_ok(drawn := str(rng.randrange(10**10, 10**11))):
            pass
        return drawn
    letters = "".join(rng.choices("BCDFGLMNPRSTVZ", k=6))
    day = rng.randrange(1, 29) + rng.choice((0, 40))
    code = f"{letters}{rng.randrange(100):02d}{rng.choice(_MONTHS)}{day:02d}{rng.choice('ABCDEFGHIL')}{rng.randrange(1, 1000):03d}"
    return code + rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ".replace(codice_fiscale_letter(code), ""))


# --- DNI ("12345678Z", "12.345.678-Z") and NIE ("X1234567L") ---

DNI = re.compile(_LEFT + r"(?:[0-9]{8}-?|[0-9]{2}\.[0-9]{3}\.[0-9]{3}-?|[XYZ]-?[0-9]{7}-?)[A-HJ-NP-TV-Z]" + _RIGHT)
DNI_GATE = re.compile("[0-9]{3}-?[A-HJ-NP-TV-Z]")
DNI_AFTER_LABEL = re.compile(
    _LEFT
    + r"(?i:(?:[a-z]{1,16}_){0,2}(?:(?P<dni>d\.?n\.?i\.?|documento nacional de identidad)|n\.?i\.?[ef]\.?)"
    + r"(?:[/ ](?:nie|nif))?(?:[ _-]{0,2}(?:n[\u00ba\u00b0o]?\.?|n[u\u00fa]m(?:ero)?\.?|number))?"
    + _BETWEEN + r"(?P<number>(?:[0-9]{7,8}|[0-9]{1,2}\.[0-9]{3}\.[0-9]{3}|[XYZKLM][ -]?[0-9]{7})(?:-?[A-Z]|[ ](?-i:[A-Z]))?))"
    + _RIGHT
)
DNI_LABEL_PARTS = ("dni", "d.n.i", "nie", "n.i.e", "nif", "n.i.f", "documento nacional")
DNI_LABEL = r"(?:dni|d\.n\.i|nie|n\.i\.e|nif|n\.i\.f|documento nacional)(?![a-z])"
DNI_ANY = re.compile(
    _LEFT + r"(?i:(?:[0-9]{7,8}|[0-9]{1,2}\.[0-9]{3}\.[0-9]{3}|[XYZKLM][ -]?[0-9]{7})[ -]?[A-Z]|[0-9]{8}|[0-9]{2}\.[0-9]{3}\.[0-9]{3})" + _RIGHT
)
DNI_NAME = re.compile(_NAME_LEFT + r"(?:d\.?n\.?i\.?|n\.?i\.?[ef]\.?|documento[ _]nacional(?:[ _]de[ _]identidad)?)(?![a-z0-9])")


def dni_ok(value: str) -> bool:
    """Whether the letter of a DNI or NIE is right; False for one written with no letter."""
    number = _COMPACT.sub("", value).upper().zfill(9)
    return number[8].isalpha() and _es_person_check(number) == number[8]


def dni(value: str) -> Optional[Tuple[int, int]]:
    """The whole of `value`, a match of DNI, or None when its letter is wrong."""
    return (0, len(value)) if settings.DETECT_EU_IDS and dni_ok(value) else None


def dni_after_label(value: str) -> Optional[Tuple[int, int]]:
    if not settings.DETECT_EU_IDS:
        return None
    found = DNI_AFTER_LABEL.fullmatch(value)
    if found is None:
        return None
    start, end = found.span("number")
    number = _COMPACT.sub("", found["number"]).upper()
    if not number[-1].isalpha():
        # The digits alone are a DNI only after "DNI": a Portuguese NIF is digits too.
        return (start, end) if found["dni"] and number.isdigit() else None
    if value[end - 2] == " " and _es_person_check(number.zfill(9)) != number[-1]:
        end -= 2  # "DNI 12345678 A nombre de": a word, not the letter
    return start, end


def dni_stand_in(original: str, seed: int) -> str:
    """A made-up DNI or NIE, as the original is, with nothing between the characters and a wrong letter."""
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    compact = _COMPACT.sub("", original).upper()
    number = f"{rng.choice('XYZ')}{rng.randrange(10**7):07d}" if compact[:1].isalpha() else str(rng.randrange(10**7, 10**8))
    if compact.isdigit():
        return number  # written without its letter
    return number + rng.choice(_DNI_LETTERS.replace(_es_person_check(number), ""))
