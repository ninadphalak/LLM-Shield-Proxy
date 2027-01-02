"""VAT identification numbers of Germany, France, Italy, Spain, the Netherlands and Poland.

Two patterns, both read by `pii_engine`:

- `VAT_WITH_COUNTRY_CODE`: the number with its country code ("DE111111125"), in the groups it is usually
  written in, anywhere in a text. The country code and the length are the shape. For Germany, Italy,
  Poland and France the check digit must be right too, since a part number can have the shape.
- `VAT_AFTER_LABEL`: a number right after a word that says what it is ("P. IVA 01234567897", "USt-IdNr.:
  DE 123 456 789"). The label is enough, so a number with a typo is replaced too. Without a country
  code the label has to name a number: "VAT 120450000" is an amount.

Where the rules come from: the shapes from the VIES structure list, as French customs publishes it, the
check digits of Germany, Italy, the Netherlands and Poland from the list that the Austrian Ministry of
Finance publishes ("Konstruktionsregeln", November 2020), the letter of a Spanish DNI or NIE from the
Spanish Ministry of the Interior. That list says that France and Spain do not publish the rules of their
VAT numbers. So the key of a French number and the last character of a Spanish company's number are not
checked. A French number holds a SIREN, whose ninth digit is a check digit (Insee), by the Luhn formula.
"""

from __future__ import annotations

import random
import re
from typing import Optional, Tuple

from llm_shield_proxy.core.config import settings

VAT_COUNTRIES = ("DE", "ES", "FR", "IT", "NL", "PL")

# The letter of a Spanish DNI or NIE, by the remainder of the number divided by 23.
_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
# The first letter of the number of a Spanish company or other entity (Orden EHA/451/2008).
_ES_ENTITY = "ABCDEFGHJNPQRSUVW"
# The two characters of a French key. The letters O and I are not used.
_FR_KEY = "[0-9A-HJ-NP-Z]{2}"

_GAP = "[ .-]?"
_LEFT = r"(?<![A-Za-z0-9_])"
_RIGHT = r"(?![A-Za-z0-9_])"
# The same before a name in lower case. The "n" of a JSON escape is no letter before it: "\\nvat".
_NAME_LEFT = r"(?<!(?<!\\)[a-z0-9])"
_THREES = r"[0-9]{3}([ .-]?)[0-9]{3}\%d[0-9]{3}"

VAT_WITH_COUNTRY_CODE = re.compile(
    _LEFT
    + "(?:"
    + f"DE{_GAP}{_THREES % 1}"
    + f"|FR{_GAP}{_FR_KEY}{_GAP}{_THREES % 2}"
    + f"|IT{_GAP}[0-9]{{11}}"
    + f"|ES{_GAP}(?:[0-9]{{8}}-?[A-Z]|[A-Z]-?[0-9]{{7}}-?[0-9A-Z])"
    + f"|NL{_GAP}(?:{_THREES % 3}|[0-9]{{4}}[ .][0-9]{{2}}[ .][0-9]{{3}}){_GAP}B{_GAP}[0-9]{{2}}"
    + f"|PL{_GAP}(?:[0-9]{{10}}|[0-9]{{3}}([ -])(?:[0-9]{{3}}\\4[0-9]{{2}}\\4[0-9]{{2}}|[0-9]{{2}}\\4[0-9]{{2}}\\4[0-9]{{3}}))"
    + ")"
    + _RIGHT
)
# What every number above starts with, without a look-around, so a scan skips ahead to it.
VAT_GATE = re.compile(f"(?:DE|IT|NL|PL){_GAP}[0-9]{{2}}|FR{_GAP}{_FR_KEY}{_GAP}[0-9]|ES{_GAP}[0-9A-Z]-?[0-9]{{3}}")

# "no.", "Nr", "number", "ID", "Reg.": the words that make "VAT" the name of a number.
_NUMBER_WORD = (
    r"(?:[ ._-]{0,2}(?:id(?:ent(?:ifi(?:cation|e|er|kations?|catie))?)?|(?:no|nr|num|n|n\u00ba|n\u00b0)\.?|number|numero|num\u00e9ro|n\u00famero|"
    r"numer|nummer|code|reg(?:istration)?\.?|intra(?:com(?:munautaire|unitario)?|-communautaire)?))"
)
# The first line of these names a number by itself, the last one only with such a word.
_NAMES_A_NUMBER = (
    r"(?:(?:vatin|(?:p(?:artita)?\.?[ _]?|cod(?:ice|\.)[ ])iva(?:[ ]?[/e-][ ]?c(?:od(?:ice|\.))?\.?[ ]?f(?:iscale)?\.?)?|"
    r"c\.?i\.?f\.?|n\.?i\.?f\.?(?:[ /-]iva)?|u(?:msatz)?st(?:euer)?\.?[ _-]?id(?:ent(?:ifikations)?)?|omzetbelastingnummer|"
    r"(?:n\u00b0|n\u00ba|no\.?|num[e\u00e9]ro)[ ](?:de[ ])?tva)" + _NUMBER_WORD + r"{0,2}|"
    r"(?:vat|tva|iva|btw|mwst|ust)" + _NUMBER_WORD + r"{1,3})"
)
_ONLY_A_TAX = r"(?:vat|tva|iva|btw|mwst|ust)"
_DIGITS = r"(?:[0-9]" + _GAP + r"){%d}[0-9]"
_ENTITY_NUMBER = f"[{_ES_ENTITY}]-?{_DIGITS % 6}-?[0-9A-J]"
_CODED = (
    f"DE{_GAP}{_DIGITS % 8}|FR{_GAP}{_FR_KEY}{_GAP}{_DIGITS % 8}|IT{_GAP}{_DIGITS % 10}"
    f"|ES{_GAP}(?:{_DIGITS % 7}-?[A-Z]|[A-Z]-?{_DIGITS % 6}-?[0-9A-Z])|NL{_GAP}{_DIGITS % 8}{_GAP}B{_GAP}[0-9]{{2}}|PL{_GAP}{_DIGITS % 9}"
)
# With no country code only an unbroken number, or one in threes: "VAT no. 123456789 12 pcs" ends at the 9.
_NOT_CODED = f"{_DIGITS % 8}{_GAP}B{_GAP}[0-9]{{2}}|{_ENTITY_NUMBER}|[0-9]{{11}}|[0-9]{{3}}(?:{_GAP}[0-9]{{3}}){{2}}"
# What may stand between the label and the number: a quote (a JSON key), ":", "=", "#", "|" or "is".
_BETWEEN = r"(?:\\?[\"'])?[ \t]{0,3}(?:(?:[:=#|-]|is|ist|est|es|\u00e8)[ \t]{0,3})?(?:\\?[\"'])?[ \t]{0,3}"
VAT_AFTER_LABEL = re.compile(
    _LEFT
    + r"(?i:(?:[a-z]{1,16}_){0,2}(?:" + _NAMES_A_NUMBER + _BETWEEN + f"(?P<named>{_CODED}|{_NOT_CODED})"
    + "|" + _ONLY_A_TAX + _BETWEEN + f"(?P<taxed>{_CODED})))"
    + _RIGHT
)
# A part of every label, in lower case. "private" and "just" hold none. The first line is what one of them
# holds at the least, for a test that is faster still.
VAT_LABEL_PARTS = ("vat", "tva", "iva", "btw", "mwst", "ust", "omzet", "umsatz", "cif", "c.i.f", "nif", "n.i.f")
VAT_LABEL = (
    r"(?:vat(?<!(?<!\\)[a-z]vat)|tva(?<!(?<!\\)[a-z]tva)|iva(?<!(?<!\\)[a-oq-z]iva)|btw|mwst|ust(?<!(?<!\\)[a-z]ust)|umsatz|omzet|c\.?i\.?f(?![a-z])|"
    r"n\.?i\.?f(?![a-z]))"
)
# The heading of a column, the name of a JSON field or a question that names such a number, and the number there.
VAT_NAME = re.compile(_NAME_LEFT + _NAMES_A_NUMBER + "(?![a-z0-9])")
# "NIF de Acme es B12345678": "es" is a word there, not the country.
VAT_ANY = re.compile(_LEFT + f"(?!(?:es|de) )(?i:{_CODED}|{_NOT_CODED})" + _RIGHT)

_COMPACT = re.compile("[^0-9A-Za-z]")


def luhn_ok(digits: str) -> bool:
    total = 0
    for index, character in enumerate(reversed(digits)):
        value = int(character) * (2 if index % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


def mod_11_10(digits: str) -> int:
    """The check digit after `digits` by ISO 7064 MOD 11,10 (Germany)."""
    product = 10
    for character in digits:
        total = (int(character) + product) % 10 or 10
        product = total * 2 % 11
    return (11 - product) % 10


def _weighted(digits: str, weights: Tuple[int, ...]) -> int:
    return sum(int(character) * weight for character, weight in zip(digits, weights))


def _nl_check_ok(number: str) -> bool:
    """`number`: nine digits, "B" and two digits. The older rule (mod 11 over the nine digits) or the one
    since 2020 (mod 97 over the whole number with its country code, a letter read as 10 to 35)."""
    if _weighted(number, (9, 8, 7, 6, 5, 4, 3, 2)) % 11 == int(number[8]):
        return True
    return int("".join(str(int(character, 36)) for character in f"NL{number}")) % 97 == 1


def _es_person_check(number: str) -> str:
    """The letter after the first eight characters of a DNI, a NIE or a K, L or M number."""
    first = {"X": "0", "Y": "1", "Z": "2"}.get(number[0], number[0] if number[0].isdigit() else "")
    return _DNI_LETTERS[int(first + number[1:8]) % 23]


def _es_entity_check(digits: str) -> int:
    """The control digit widely used for a Spanish entity's seven digits. Spain does not publish the rule,
    so no number is left out for it: a stand-in is made to fail it."""
    total = sum(int(digits[at]) if at % 2 else sum(divmod(2 * int(digits[at]), 10)) for at in range(7))
    return -total % 10


def check_ok(country: str, number: str) -> bool:
    """Whether `number`, in capitals, with no country code and nothing between its characters, can be a VAT
    number of `country` by the rules that are published (see the top of this file)."""
    if country == "DE":
        return number[0] != "0" and mod_11_10(number[:8]) == int(number[8])
    if country == "IT":
        return luhn_ok(number)
    if country == "PL":
        return _weighted(number, (6, 5, 7, 2, 3, 4, 5, 6, 7)) % 11 == int(number[9])
    if country == "FR":
        # Monaco has French numbers with "000" in place of the first digits of a SIREN.
        return luhn_ok(number[2:]) or number[2:5] == "000"
    if country == "ES":
        if number[0] in _ES_ENTITY:
            return number[8] in "0123456789ABCDEFGHIJ"
        if number[0] in "KLM":  # a person with neither a DNI nor a NIE
            return number[8].isalpha()
        return (number[0].isdigit() or number[0] in "XYZ") and _es_person_check(number) == number[8]
    return True  # NL: the "B" and the length are found in nothing else


def vat_with_country_code(value: str) -> Optional[Tuple[int, int]]:
    """The whole of `value`, a match of VAT_WITH_COUNTRY_CODE, or None when its check digit is wrong."""
    if not settings.DETECT_VAT_NUMBERS:
        return None
    number = _COMPACT.sub("", value)
    return (0, len(value)) if check_ok(number[:2], number[2:]) else None


def vat_after_label(value: str) -> Optional[Tuple[int, int]]:
    """Where the number is in `value`, a match of VAT_AFTER_LABEL."""
    if not settings.DETECT_VAT_NUMBERS:
        return None
    found = VAT_AFTER_LABEL.fullmatch(value)
    return None if found is None else found.span("named" if found.group("named") else "taxed")


def _with_a_wrong_check(country: str, number: str, rng: random.Random) -> str:
    """`number`, its last check characters changed so that no rule for them holds."""
    if country == "NL":
        while _nl_check_ok(number):
            number = f"{number[:8]}{rng.randrange(10)}B{rng.randrange(2, 99):02d}"
        return number
    if country == "ES" and number[0] in _ES_ENTITY:
        control = (_es_entity_check(number[1:8]) + rng.randrange(1, 10)) % 10
        return number[:8] + ("JABCDEFGHI"[control] if number[8].isalpha() else str(control))
    if country == "ES":
        return number[:8] + rng.choice(_DNI_LETTERS.replace(_es_person_check(number), ""))
    return next(changed for last in rng.sample("0123456789", 10) if not check_ok(country, changed := number[:-1] + last))


def _parts(value: str) -> Tuple[str, str, str]:
    """The country code of a VAT number as it is written ("" for none), its country and the rest of it."""
    compact = _COMPACT.sub("", value).upper()
    if compact[:2] in VAT_COUNTRIES:
        return compact[:2], compact[:2], compact[2:]
    if compact[9:10] == "B":
        return "", "NL", compact
    return "", "ES" if compact[:1].isalpha() else {9: "DE", 10: "PL", 11: "IT"}.get(len(compact), ""), compact


def vat_check_ok(value: str) -> bool:
    """check_ok for a match of VAT_ANY. Eleven digits with no country code are read as an Italian number, ten
    as a Polish and nine as a German one."""
    _written, country, number = _parts(value)
    return check_ok(country, number)


def vat_stand_in(original: str, seed: int) -> str:
    """A made-up number of the same country and kind, with no spaces and a wrong check digit; a German one
    when `original` is no VAT number of the six countries (a custom pattern can have the name of this type).

    A right check digit could make it the number of a real company or person: none of the six countries
    names a range that is never given out. A number written without its country code gets none.
    """
    written, country, number = _parts(original)
    shape = {
        "DE": "[0-9]{9}", "ES": "[0-9A-Z][0-9]{7}[0-9A-Z]", "FR": f"{_FR_KEY}[0-9]{{9}}",
        "IT": "[0-9]{11}", "NL": "[0-9]{9}B[0-9]{2}", "PL": "[0-9]{10}",
    }.get(country)
    found = re.fullmatch(f"({shape})[0-9]*", number) if shape else None  # digits taken in after it are left out
    if found is None:
        return vat_stand_in("DE100000000", seed)
    number = found[1]
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    drawn = []
    for at, character in enumerate(number):
        if character.isdigit():
            # No 0 first (01 is no number in JSON), nor at the start of a SIREN (that is a number of Monaco).
            drawn.append(rng.choice("123456789" if at == 0 or (country == "FR" and at == 2) else "0123456789"))
        elif country == "FR":
            drawn.append(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ"))
        elif at == 0 and character in _ES_ENTITY:
            drawn.append(rng.choice(_ES_ENTITY))
        else:
            drawn.append(character)  # "B" of a Dutch number, "X" of a NIE; the last letter is changed below
    return written + _with_a_wrong_check(country, "".join(drawn), rng)
