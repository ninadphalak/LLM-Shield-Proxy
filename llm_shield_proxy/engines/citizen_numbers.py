"""The numbers that name a person in Germany (Steuer-ID), the Netherlands (BSN) and Poland (PESEL), and the
Polish tax number (NIP).

Digits alone, so none is looked for without the word that names it: one number of nine digits in eleven passes
the check of a BSN, and one of ten or eleven in ten or eleven that of the others. A number right after its
label is replaced with a wrong check digit too, so a mistyped one is found.

Where the rules come from: the Steuer-ID from ELSTER, the tax administration's own interface (eleven digits,
the last by ISO 7064 MOD 11,10; one digit comes two or three times in the first ten); the BSN from the
design document of the Dutch agency RvIG; the PESEL from the Polish regulation of 4 January 2012 and gov.pl.
A NIP is the Polish VAT number without its country code, so it is a VAT_NUMBER (see vat_numbers).
"""

from __future__ import annotations

import random
import re
from typing import Callable, Optional, Tuple

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vat_numbers import _BETWEEN, _COMPACT, _LEFT, _NAME_LEFT, _RIGHT, _weighted, mod_11_10

_NR = r"(?:[ _-]{0,2}(?:nr|numer|nummer|no|number)\.?)?"


def _after_label(label: str, number: str) -> re.Pattern[str]:
    return re.compile(_LEFT + r"(?i:(?:[a-z]{1,16}_){0,2}(?:" + label + ")" + _BETWEEN + f"(?P<number>{number}))" + _RIGHT)


def _anywhere(number: str) -> re.Pattern[str]:
    return re.compile(_LEFT + f"(?i:{number})" + _RIGHT)


def _name(label: str) -> re.Pattern[str]:
    return re.compile(_NAME_LEFT + "(?:" + label + ")(?![a-z0-9])")


def _finder(pattern: re.Pattern[str]) -> Callable[[str], Optional[Tuple[int, int]]]:
    """Where the number is in a match of `pattern`."""

    def find(value: str) -> Optional[Tuple[int, int]]:
        found = pattern.fullmatch(value) if settings.DETECT_EU_IDS else None
        return None if found is None else found.span("number")

    return find


# --- Steuer-ID, "65 929 970 489" ---

# "USt-IdNr." and "Umsatzsteuer-Identifikationsnummer" name a VAT number.
_DE = (
    r"steuer(?:liche)?[ _-]?id(?:ent(?:ifikation)?)?" + _NR + r"|steuer(?:liche)?[ _-]?identifikationsnummer|"
    r"(?<!ust-)(?<!ust )(?<!ust\.-)(?<!steuer-)(?<!steuer )(?:idnr\.?|identifikationsnummer)"
)
_DE_NUMBER = r"[0-9]{2}[ .]?[0-9]{3}[ .]?[0-9]{3}[ .]?[0-9]{3}"
DE_TAX_ID_AFTER_LABEL = _after_label(_DE, _DE_NUMBER)
DE_TAX_ID_PARTS = ("steuer", "idnr", "identifikationsnummer")
DE_TAX_ID_LABEL = r"(?:steuer(?:liche)?[ _-]?id|idnr|identifikationsnummer)"
DE_TAX_ID_NAME = _name(_DE)
DE_TAX_ID = _anywhere(_DE_NUMBER)
de_tax_id_after_label = _finder(DE_TAX_ID_AFTER_LABEL)


def de_tax_id_ok(value: str) -> bool:
    digits = _COMPACT.sub("", value)
    times = sorted(map(digits[:10].count, set(digits[:10])))
    return times in ([1] * 8 + [2], [1] * 7 + [3]) and mod_11_10(digits[:10]) == int(digits[10])


# --- BSN, "123456782" ---

_NL = r"bsn" + _NR + r"|burger[ _-]?service[ _-]?(?:nr|nummer)\.?|sofi[ _-]?(?:nr|nummer)\.?"
_NL_NUMBER = r"(?:[0-9]{3}[ .-]?[0-9]{3}[ .-]?[0-9]{3}|[0-9]{4}[ .][0-9]{2}[ .][0-9]{3}|[0-9]{8})"
BSN_AFTER_LABEL = _after_label(_NL, _NL_NUMBER)
BSN_PARTS = ("bsn", "burger", "sofi")
BSN_LABEL = r"(?:bsn(?<!(?<!\\)[a-z]bsn)(?![a-mo-z])|burger[ _-]?service|sofi[ _-]?n)"
BSN_NAME = _name(_NL)
BSN = _anywhere(_NL_NUMBER)
bsn_after_label = _finder(BSN_AFTER_LABEL)


def bsn_ok(value: str) -> bool:
    """One of eight digits has a 0 before them."""
    digits = _COMPACT.sub("", value).zfill(9)
    return (_weighted(digits, (9, 8, 7, 6, 5, 4, 3, 2)) - int(digits[8])) % 11 == 0


# --- PESEL, "44051401359" ---

_PL = r"pesel" + _NR
_PL_NUMBER = r"[0-9]{6}[ -]?[0-9]{5}"
PESEL_AFTER_LABEL = _after_label(_PL, _PL_NUMBER)
PESEL_PARTS = ("pesel",)
PESEL_LABEL = r"pesel(?<!(?<!\\)[a-z]pesel)"
PESEL_NAME = _name(_PL)
PESEL = _anywhere(_PL_NUMBER)
pesel_after_label = _finder(PESEL_AFTER_LABEL)


def _pesel_check(ten: str) -> int:
    return -_weighted(ten, (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)) % 10


def pesel_ok(value: str) -> bool:
    """The month has 20 added for a birth in the 2000s, and so on to 80 for the 1800s."""
    digits = _COMPACT.sub("", value)
    return 1 <= int(digits[2:4]) % 20 <= 12 and 1 <= int(digits[4:6]) <= 31 and _pesel_check(digits[:10]) == int(digits[10])


# --- NIP, "526-000-12-46" ---

_TAX = r"nip" + _NR + r"|(?:numer )?identyfikacji podatkowej"
_TAX_NUMBER = r"(?:PL[ ]?)?(?:[0-9]{3}[ -]?[0-9]{3}[ -]?[0-9]{2}[ -]?[0-9]{2}|[0-9]{3}[ -]?[0-9]{2}[ -]?[0-9]{2}[ -]?[0-9]{3})"
NIP_AFTER_LABEL = _after_label(_TAX, _TAX_NUMBER)
NIP_PARTS = ("nip", "identyfikacji podatkowej")
NIP_LABEL = r"(?:nip(?<!(?<!\\)[a-z]nip)(?![a-mo-z])|identyfikacji podatkowej)"
NIP_NAME = _name(_TAX)
NIP = _anywhere(_TAX_NUMBER)
nip_after_label = _finder(NIP_AFTER_LABEL)


# --- Stand-ins: nobody's number, since the check digit is wrong. No 0 first (01 is no number in JSON). ---


def _wrong(first: str, right: Callable[[str], bool], rng: random.Random) -> str:
    return next(number for last in rng.sample("0123456789", 10) if not right(number := first + last))


def de_tax_id_stand_in(original: str, seed: int) -> str:
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    digits = rng.sample("123456789", 9)
    digits.insert(rng.randrange(1, 9), rng.choice(digits))
    return _wrong("".join(digits), de_tax_id_ok, rng)


def bsn_stand_in(original: str, seed: int) -> str:
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    return _wrong(str(rng.randrange(10**7, 10**8)), bsn_ok, rng)


def pesel_stand_in(original: str, seed: int) -> str:
    """The month is 13 to 19 too, which no number has."""
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    first = f"{rng.randrange(20, 100)}{rng.randrange(13, 20)}{rng.randrange(1, 29):02d}{rng.randrange(10**4):04d}"
    return _wrong(first, lambda number: _pesel_check(number[:10]) == int(number[10]), rng)
