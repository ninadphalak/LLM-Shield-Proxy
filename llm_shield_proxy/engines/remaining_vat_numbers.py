"""VAT identification numbers of the 21 EU member states that `vat_numbers` does not cover.

Two patterns, both read by `pii_engine`, as there: the number with its country code anywhere in a text when
its check digit is right ("ATU10223006"), and a number right after a word that says what it is, whatever its
check digit ("CVR-nr. 88146328", "\u0391\u03a6\u039c 094259216", "VAT no. SE556188840401").

Where the rules come from: the shapes from the VIES structure list, as French customs publishes it. The check
digits of Austria, Belgium, Denmark, Estonia, Finland, Hungary, Ireland, Lithuania, Luxembourg, Portugal,
Slovakia, Slovenia and Sweden from the list that the Austrian Ministry of Finance publishes
("Konstruktionsregeln", November 2020). The Croatian number is the OIB, whose rule is in its own regulation
(Narodne novine 1/2009: ISO 7064 MOD 11,10). For Bulgaria, Cyprus, the Czech Republic, Greece, Latvia, Malta
and Romania that list gives no rule, and we found no official text that does. The rules here are those in wide
use. They decide only about a number that no word names: a real number that they refuse is still found after a
label.
"""

from __future__ import annotations

import random
import re
from typing import Callable, Dict, Optional, Tuple

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vat_numbers import (
    _COMPACT,
    _GAP,
    _LEFT,
    _NAME_LEFT,
    _NAMES_A_NUMBER,
    _ONLY_A_TAX,
    _RIGHT,
    _weighted,
    luhn_ok,
    mod_11_10,
    vat_stand_in,
)
from llm_shield_proxy.engines.vat_numbers import check_ok as _check_of_the_six

# --- The check digits. Each function gets the number in capitals, with no country code and no separator. ---


def _at(number: str) -> bool:
    digits = number[1:]
    total = sum(int(d) if at % 2 == 0 else sum(divmod(2 * int(d), 10)) for at, d in enumerate(digits[:7]))
    return (96 - total) % 10 == int(digits[7])


def _be(number: str) -> bool:
    return number[0] in "01" and 97 - int(number[:8]) % 97 == int(number[8:])


def _bg(number: str) -> bool:
    if len(number) == 9:
        rest = _weighted(number, (1, 2, 3, 4, 5, 6, 7, 8)) % 11
        if rest == 10:
            rest = _weighted(number, (3, 4, 5, 6, 7, 8, 9, 10)) % 11 % 10
        return rest == int(number[8])
    # Ten digits: a person's number (it starts with a birth date), a foreigner's, and any other holder's.
    last = int(number[9])
    dated = 1 <= int(number[2:4]) % 20 <= 12 and int(number[2:4]) < 53 and 1 <= int(number[4:6]) <= 31
    return (
        (dated and _weighted(number, (2, 4, 8, 5, 10, 9, 7, 3, 6)) % 11 % 10 == last)
        or _weighted(number, (21, 19, 17, 13, 11, 9, 7, 3, 1)) % 10 == last
        or (11 - _weighted(number, (4, 3, 2, 7, 6, 5, 4, 3, 2)) % 11) % 11 == last
    )


_CY_ODD = (1, 0, 5, 7, 9, 13, 15, 17, 19, 21)


def _cy(number: str) -> bool:
    total = sum(int(d) if at % 2 else _CY_ODD[int(d)] for at, d in enumerate(number[:8]))
    return number[:2] != "12" and chr(ord("A") + total % 26) == number[8]


def _cz(number: str) -> bool:
    if len(number) == 8:
        rest = (11 - _weighted(number, (8, 7, 6, 5, 4, 3, 2)) % 11) % 11
        return number[0] != "9" and (rest or 1) % 10 == int(number[7])
    if len(number) == 9 and number[0] == "6":
        rest = _weighted(number[1:], (8, 7, 6, 5, 4, 3, 2)) % 11
        return (8 - (10 - rest) % 11) % 10 == int(number[8])
    # A person's birth number: the month has 50 added for a woman, and 20 more when a day ran out of numbers.
    # Those of nine digits, with no check digit, were given until 1953.
    month, day = int(number[2:4]) % 50, int(number[4:6])
    dated = (1 <= month <= 12 or 21 <= month <= 32) and 1 <= day <= 31
    return dated and (int(number[:2]) < 54 if len(number) == 9 else int(number[:9]) % 11 % 10 == int(number[9]))


def _dk(number: str) -> bool:
    return number[0] != "0" and _weighted(number, (2, 7, 6, 5, 4, 3, 2, 1)) % 11 == 0


def _ee(number: str) -> bool:
    return _weighted(number, (3, 7, 1, 3, 7, 1, 3, 7, 1)) % 10 == 0


def _el(number: str) -> bool:
    return number != "0" * 9 and _weighted(number, (256, 128, 64, 32, 16, 8, 4, 2)) % 11 % 10 == int(number[8])


def _fi(number: str) -> bool:
    return _weighted(number, (7, 9, 10, 5, 8, 4, 2, 1)) % 11 == 0


def _hr(number: str) -> bool:
    return mod_11_10(number[:10]) == int(number[10])


def _hu(number: str) -> bool:
    return _weighted(number, (9, 7, 3, 1, 9, 7, 3, 1)) % 10 == 0


_IE_LETTERS = "WABCDEFGHIJKLMNOPQRSTUV"


def _ie(number: str) -> bool:
    digits, extra = number[:7], number[8:]
    if not digits.isdigit():  # the old form, "8Z49289F"
        digits, extra = "0" + number[2:7] + number[0], ""
    total = _weighted(digits, (8, 7, 6, 5, 4, 3, 2))
    if extra:
        total += 9 * _IE_LETTERS.index(extra) if extra in _IE_LETTERS else 0
    return _IE_LETTERS[total % 23] == number[7]


def _lt(number: str) -> bool:
    body = number[:-1]
    if body[-1] != "1":
        return False
    rest = sum((1 + at % 9) * int(d) for at, d in enumerate(body)) % 11
    if rest == 10:
        rest = sum((1 + (at + 2) % 9) * int(d) for at, d in enumerate(body)) % 11
    return rest % 10 == int(number[-1])


def _lu(number: str) -> bool:
    return int(number[:6]) % 89 == int(number[6:])


def _lv(number: str) -> bool:
    if number[0] > "3":  # a company
        return _weighted(number, (9, 1, 4, 8, 3, 10, 2, 5, 7, 6, 1)) % 11 == 3
    if number[:2] == "32":  # a personal code given since 2017 holds no date and no check digit
        return True
    dated = 1 <= int(number[:2]) <= 31 and 1 <= int(number[2:4]) <= 12
    return dated and (1 + _weighted(number, (10, 5, 8, 4, 2, 1, 6, 3, 7, 9))) % 11 % 10 == int(number[10])


def _mt(number: str) -> bool:
    return number[0] != "0" and _weighted(number, (3, 4, 6, 7, 8, 9, 10, 1)) % 37 == 0


def _pt(number: str) -> bool:
    return number[0] != "0" and (11 - _weighted(number, (9, 8, 7, 6, 5, 4, 3, 2)) % 11) % 11 % 10 == int(number[8])


def _ro(number: str) -> bool:
    return number[0] != "0" and 10 * _weighted(number[:-1].zfill(9), (7, 5, 3, 2, 1, 7, 5, 3, 2)) % 11 % 10 == int(number[-1])


def _se(number: str) -> bool:
    return 1 <= int(number[10:]) <= 94 and luhn_ok(number[:10])


def _si(number: str) -> bool:
    rest = 11 - _weighted(number, (8, 7, 6, 5, 4, 3, 2)) % 11
    return number[0] != "0" and rest != 11 and rest % 10 == int(number[7])


def _sk(number: str) -> bool:
    return number[0] != "0" and number[2] in "234789" and int(number) % 11 == 0


_CHECKS: Dict[str, Callable[[str], bool]] = {
    "AT": _at, "BE": _be, "BG": _bg, "CY": _cy, "CZ": _cz, "DK": _dk, "EE": _ee, "EL": _el, "FI": _fi, "GR": _el,
    "HR": _hr, "HU": _hu, "IE": _ie, "LT": _lt, "LU": _lu, "LV": _lv, "MT": _mt, "PT": _pt, "RO": _ro, "SE": _se,
    "SI": _si, "SK": _sk,
}  # fmt: skip
OTHER_VAT_COUNTRIES = tuple(_CHECKS)
# The number after the country code, with nothing between its characters. Greece writes "EL", and some "GR".
_SHAPES = {
    "AT": "U[0-9]{8}", "BE": "[01][0-9]{9}", "BG": "[0-9]{9,10}", "CY": "[0-9]{8}[A-Z]", "CZ": "[0-9]{8,10}", "DK": "[0-9]{8}",
    "EE": "[0-9]{9}", "EL": "[0-9]{9}", "FI": "[0-9]{8}", "GR": "[0-9]{9}", "HR": "[0-9]{11}", "HU": "[0-9]{8}",
    "IE": "(?:[0-9]{7}[A-W][A-IW]?|[0-9][A-Z][0-9]{5}[A-W])", "LT": "(?:[0-9]{12}|[0-9]{9})", "LU": "[0-9]{8}", "LV": "[0-9]{11}",
    "MT": "[0-9]{8}", "PT": "[0-9]{9}", "RO": "[0-9]{2,10}", "SE": "[0-9]{12}", "SI": "[0-9]{8}", "SK": "[0-9]{10}",
}  # fmt: skip
_COMPACT_SHAPES = {country: re.compile(shape) for country, shape in _SHAPES.items()}

# --- The number with its country code, in the groups it is usually written in. ---

_THREES = "[0-9]{3}(?:[ .][0-9]{3}){2}|[0-9]{9}"
_FOURS = "[0-9]{4}[ -]?[0-9]{4}"
OTHER_VAT_WITH_COUNTRY_CODE = re.compile(
    _LEFT
    + "(?:"
    + f"AT{_GAP}U{_GAP}(?:[0-9]{{8}}|[0-9]{{4}} [0-9]{{4}}|[0-9]{{3}} [0-9]{{2}} [0-9]{{3}}|[0-9]{{2}} [0-9]{{3}} [0-9]{{3}})"
    + f"|BE{_GAP}[01][0-9]{{3}}([ .]?)[0-9]{{3}}\\1[0-9]{{3}}"
    + f"|BG{_GAP}[0-9]{{9,10}}|CZ{_GAP}[0-9]{{8,10}}"
    + f"|(?:HR|LV){_GAP}[0-9]{{11}}"
    + f"|CY{_GAP}[0-9]{{8}} ?[A-Z]"
    + f"|(?:DK|LU){_GAP}(?:[0-9]{{8}}|[0-9]{{2}}(?: [0-9]{{2}}){{3}})"
    + f"|(?:EE|EL|GR|PT){_GAP}(?:{_THREES})"
    + f"|(?:FI|HU|LU|MT|SI){_GAP}(?:{_FOURS}|[0-9]{{2}} [0-9]{{3}} [0-9]{{3}})"
    + f"|FI{_GAP}[0-9]{{7}}-[0-9]"
    + f"|IE{_GAP}(?:[0-9]{{7}} ?[A-W][A-IW]?|[0-9][A-Z][0-9]{{5}}[A-W])"
    + f"|LT{_GAP}(?:[0-9]{{12}}|{_THREES})"
    + f"|RO{_GAP}[1-9][0-9]{{5,9}}"
    + f"|SE{_GAP}[0-9]{{6}}[ -]?[0-9]{{4}}[ -]?[0-9]{{2}}"
    + f"|SK{_GAP}(?:[0-9]{{10}}|[0-9]{{4}} [0-9]{{3}} [0-9]{{3}})"
    + ")"
    + _RIGHT
)
# What every number above starts with, without a look-around, so a scan skips ahead to it.
OTHER_VAT_GATE = re.compile(
    f"(?:A(?=T{_GAP}U)T{_GAP}U|B[EG]|C[YZ]|DK|E[EL]|FI|GR|H[RU]|IE|L[TUV]|MT|PT|RO|S[EIK]){_GAP}[0-9][0-9A-Z]"
)

# --- The number after a word that says what it is, or named by a heading, a field or a question. ---

_NO = r"(?:[ ._/-]{0,2}(?:nr|no|n\u00b0|num(?:mer|ero|ber|\u00e9ro)?|numurs|nro|\u043d\u043e\u043c\u0435\u0440|broj|number)\.?)"
# In lower case where a word says it: OIB, CVR, AFM and DIC are read in capitals or small letters all the same.
_NAMES = (
    r"(?:ondernemings(?:nummer|nr\.?)|unternehmensnummer|(?:num[e\u00e9]ro|n[\u00b0o]\.?)[ ](?:d')entreprise|(?:kbo|bce)" + _NO + r"|"  # Belgium
    r"(?:(?:\u0438\u043d|\u0438\u0434\.?(?:[ ]?(?:no|\u043d\u043e\u043c\u0435\u0440)\.?)?|\u0438\u0434\u0435\u043d\u0442\u0438\u0444\u0438\u043a\u0430\u0446\u0438\u043e\u043d[\u0430-\u044f]{2,5}[ ]\u043d\u043e\u043c\u0435\u0440)[ ]\u043f\u043e[ ]\u0437?\u0434\u0434\u0441|\u0434\u0434\u0441" + _NO + r"|\u0435\u0438\u043a|\u0431\u0443\u043b\u0441\u0442\u0430\u0442)" + _NO + r"?|"  # Bulgaria
    r"oib" + _NO + r"?|pdv[ _-]?(?:id(?:[ ]?broj)?|broj)|"  # Croatia
    r"i[\u010dc][ ]?dph|da[\u0148n]ov\u00e9[ ]identifika\u010dn\u00ed[ ]\u010d\u00edslo|da\u0148ov\u00e9[ ]identifika\u010dn\u00e9[ ]\u010d\u00edslo|di\u010d|dic(?=\\?\"?[ ]?:)|"  # the Czech Republic and Slovakia
    r"cvr" + _NO + r"?|moms(?:reg(?:istrerings)?)?\.?[ -]?(?:nr|num(?:mer|ret))\.?|"  # Denmark and Sweden
    r"kmkr" + _NO + r"?|k\u00e4ibemaksu(?:kohustuslase[ ])?number|kmk?[ ](?:reg\.?[ ])?nr\.?|"  # Estonia
    r"alv[ -]?(?:nro|numero|tunniste|tunnus)\.?|y-?tunnus|fo-nummer|"  # Finland
    r"\u03b1\.?[ ]?\u03c6\.?[ ]?\u03bc\.?|a\.?f\.?m\.?(?=\\?\"?[ ]?:)|"  # Greece
    r"ad[\u00f3o]sz[\u00e1a]m[a-z]{0,2}|"  # Hungary
    r"pvn[ ]?maks\u0101t\u0101ja[ ]numurs|(?:pvn[ ]?(?:maks\u0101t\u0101ja[ ])?)?re\u0123(?:istr\u0101cijas)?\.?[ ]?(?:nr|numurs)\.?|pvn[ ]?(?:nr|numurs)\.?|nodok\u013cu[ ]maks\u0101t\u0101ja[ ]numurs|pvm[ ](?:mok\u0117tojo[ ])?kod\w{1,2}|pvm[ ]mok\.[ ]kod\w{1,2}|"  # Latvia and Lithuania
    r"nipc|(?:n\.?[\u00bao]\.?[ ](?:de[ ])?)?contribuinte(?:[ ]n\.?[\u00bao]\.?)?|n[\u00fau]mero[ ]de[ ]identifica[\u00e7c][\u00e3a]o[ ]fiscal|"
    r"t\.?i\.?c\.?|v\.a\.t\.?" + _NO + r"|(?:numru|numero)[ ]tal-vat|n[o\u00b0]_tva|(?:n[\u00b0o]\.?|num\u00e9ro)[ ]d'identification[ ]tva|"  # Cyprus, Malta, Luxembourg  # Portugal
    r"(?:id(?:entifikacijska)?(?:[ ](?:\u0161t\.?|\u0161tevilka))?[ ]za|id)[ ]ddv|dav\u010dna(?:[ ](?:\u0161t\.?|\u0161tevilka)|(?=[ ]je[ ])))"  # Slovenia
)
# Romania's number has two to ten digits. "Cui" is "which" in Italian, "di cui 12500 euro".
_RO_NAMES = r"(?:c\.u\.i\.?|cod(?:ul)?[ _](?:de[ ]identificare[ ]fiscal[a\u0103]|fiscal|tva|unic[ ]de[ ][i\u00ee]nregistrare)|cod[ ]de[ ][i\u00ee]nregistrare[ ]fiscal[a\u0103])"
_TAXES = r"(?:" + _ONLY_A_TAX[3:-1] + r"|\u0434\u0434\u0441|\u03c6\u03c0\u03b1|dph|pdv|alv|moms|kmkr|k\u00e4ibemaks|\u00e1fa|pvn|pvm|ddv)"
_AUSTRIAN = r"uid" + _NO + "?"


def _digits(count: str) -> str:
    return f"[0-9](?:{_GAP}[0-9]){{{count}}}"


_CODED = (
    f"AT{_GAP}U{_GAP}{_digits('7')}|(?:BE|SK){_GAP}{_digits('9')}|(?:BG|CZ){_GAP}{_digits('7,9')}|(?:HR|LV){_GAP}{_digits('10')}"
    f"|CY{_GAP}{_digits('7')}{_GAP}[A-Z]|(?:DK|FI|HU|LU|MT|SI){_GAP}{_digits('7')}|(?:EE|EL|GR|PT){_GAP}{_digits('8')}"
    f"|IE{_GAP}(?:{_digits('6')}{_GAP}[A-W][A-IW]?|[0-9][A-Z+*][0-9]{{5}}[A-W])|LT{_GAP}(?:{_digits('11')}|{_digits('8')})"
    f"|RO{_GAP}[0-9]{{2,10}}|SE{_GAP}{_digits('11')}"
)
# With no country code: a letter in its place, or groups that an amount does not have.
_LETTERED = "U ?[0-9]{8}|[0-9]{7} ?[A-W][A-IW]?|[0-9]{8}[ -]?[A-Z]|[01][0-9]{3}[.][0-9]{3}[.][0-9]{3}|[0-9]{8}-[0-9]-[0-9]{2}"
_PAIRS = "[0-9]{2}(?: [0-9]{2}){3}|[0-9]{4}[ -][0-9]{4}"
_NUMBER = (
    _LETTERED + "|[0-9]{7}-[0-9]|[0-9]{8,12}|[0-9]{3}(?: [0-9]{3}){2}|" + _PAIRS + "|[0-9]{2,4} [0-9]{3} [0-9]{3}|[01][0-9]{3} [0-9]{3} [0-9]{3}"
)
# What may stand between the label and the number: "of Acme is", a quote (a JSON key), ":", "=", "#" or "|".
_IS = (
    r"is|ist|est|c'est le|huwa|e|\u00e9|\u00e8|\u00e4r|er|on|je|ir|yra|este|jest|\u0435|\u03b5\u03af\u03bd\u03b1\u03b9"
)
_BETWEEN = (
    r"\)?(?:(?:[ ][^\W\d_]{1,12}){0,2}[ ](?:" + _IS + r"))?(?:\\?[\"'])?[ \t]{0,3}(?:[:=#|\u2013-][ \t]{0,3})?(?:\\?[\"'])?[ \t]{0,3}"
)
_NOT_IN_A_WORD = r"(?<![\u0080-\u00a9\u00c0-\u052f])"
OTHER_VAT_AFTER_LABEL = re.compile(
    _LEFT
    + _NOT_IN_A_WORD
    + r"(?i:(?:[a-z]{1,16}_){0,2}(?:"
    # Letters with digits right after them can be a part number, so only two labels are read like that.
    + f"{_NAMES}{_BETWEEN}(?P<named>{_CODED}|(?<![^\\W\\d_])(?:{_NUMBER})|(?<=cvr)[0-9]{{8}}|(?<=oib)[0-9]{{11}})"
    + f"|(?:{_RO_NAMES}|(?-i:CUI)|cui(?=\\\\?[\"']?[ ]?[:=])){_BETWEEN}(?P<romanian>{_CODED}|(?<![^\\W\\d_])[0-9]{{5,10}})"
    + f"|cui{_BETWEEN}(?P<cui>{_CODED})"
    + f"|{_NAMES_A_NUMBER}{_BETWEEN}(?P<general>{_CODED}|(?<![^\\W\\d_])(?:{_LETTERED}|{_PAIRS}|[0-9]{{8}}|[0-9]{{10}}|[0-9]{{12}}))"
    + f"|{_TAXES}{_BETWEEN}(?P<taxed>{_CODED}|(?<![^\\W\\d_])(?:{_LETTERED}))"
    + f"|{_AUSTRIAN}{_BETWEEN}(?:-> ?)?(?P<austrian>{_CODED}|U ?[0-9]{{8}})))"
    + _RIGHT
)
# A part of every label, in lower case.
OTHER_VAT_LABEL_PARTS = (
    "vat", "tva", "iva", "btw", "mwst", "ust", "omzet", "umsatz", "cif", "c.i.f", "nif", "n.i.f", "uid", "ondernemings",
    "unternehmensn", "entreprise", "kbo", "bce", "\u0434\u0434\u0441", "\u0435\u0438\u043a", "\u0431\u0443\u043b\u0441\u0442\u0430\u0442", "oib", "pdv", "dph",
    "di\u010d", "dic", "cvr", "moms", "kmkr", "k\u00e4ibemaks", "alv", "tunnus", "fo-nummer", "\u03b1\u03c6\u03bc", "\u03b1.", "\u03c6\u03c0\u03b1", "a.f.m", "afm", "ad\u00f3sz\u00e1m", "adoszam", "re\u0123", "nodok\u013cu maks", "km reg", "kmk ", "ov\u00e9 identif", "t.i.c", "tic", "v.a.t", "\u043f\u043e \u0434\u0434\u0441", "\u00e1fa",
    "pvn", "pvm", "nipc", "contribuinte", "o fiscal", "cui", "c.u.i", "cod", "ddv", "dav\u010dna",
)  # fmt: skip
# The start of a label, in lower case.
OTHER_VAT_LABEL = _NAME_LEFT + _NOT_IN_A_WORD + (
    r"(?:vat|tva|iva|btw|mwst|ust|umsatz|omzet|c\.?i\.?f(?![a-z])|n\.?i\.?f(?![a-z])|uid(?![a-z])|ondernemings|unternehmensn|"
    r"(?:kbo|bce)(?![a-z])|\u0434\u0434\u0441|\u0438\u043d \u043f\u043e|\u0435\u0438\u043a|\u0431\u0443\u043b\u0441\u0442\u0430\u0442|oib(?![a-z])|pdv|i[\u010dc] ?dph|dph|"
    r"di[\u010dc](?![a-z])|cvr|moms|kmkr|k\u00e4ibemaks|alv(?![a-z])|y-?tunnus|fo-nummer|re\u0123|nodok\u013cu maks|kmk? |da[\u0148n]ov\u00e9 identif|t\.?i\.?c(?![a-z])|v\.a\.t|n[o\u00b0]_tva|\u0438\u0434\.|\u0438\u0434\u0435\u043d\u0442\u0438\u0444|\u03b1\.? ?\u03c6\.? ?\u03bc|\u03c6\u03c0\u03b1|a\.?f\.?m(?![a-z])|"
    r"ad[\u00f3o]sz|\u00e1fa|pvn|pvm|nipc|contribuinte|n[\u00fau]mero de id|c\.?u\.?i(?![a-z])|cod(?:ul)?[ _](?:fiscal|tva|unic|de)|ddv|"
    r"dav\u010dna|n[u\u00b0o\u00e9]?[\u00e9a-z]{0,5}\.? d'entreprise)"
)
# The heading of a column, the name of a JSON field or a question that names such a number, and the number there.
OTHER_VAT_NAME = re.compile(
    _NAME_LEFT + _NOT_IN_A_WORD + f"(?:{_NAMES}|{_RO_NAMES}|uid[ _-]nr\\.?|{_NAMES_A_NUMBER}|(?:dic|a\\.?f\\.?m\\.?)(?![ ]?[a-z])|(?<![a-z] )cui(?![ ]?[a-z]))" + r"(?![a-z0-9])"
)
OTHER_VAT_ANY = re.compile(_LEFT + f"(?i:{_CODED}|{_NUMBER})" + _RIGHT)


def other_vat_with_country_code(value: str) -> Optional[Tuple[int, int]]:
    """The whole of `value`, a match of OTHER_VAT_WITH_COUNTRY_CODE, or None when its check digit is wrong."""
    if not (settings.DETECT_VAT_NUMBERS and settings.DETECT_OTHER_EU_VAT_NUMBERS):
        return None
    number = _COMPACT.sub("", value)
    return (0, len(value)) if _CHECKS[number[:2]](number[2:]) else None


def other_vat_after_label(value: str) -> Optional[Tuple[int, int]]:
    """Where the number is in `value`, a match of OTHER_VAT_AFTER_LABEL."""
    if not (settings.DETECT_VAT_NUMBERS and settings.DETECT_OTHER_EU_VAT_NUMBERS):
        return None
    found = OTHER_VAT_AFTER_LABEL.fullmatch(value)
    if found is None:
        return None
    return next(found.span(name) for name, number in found.groupdict().items() if number)


def _parts(value: str) -> Tuple[str, str]:
    """The country code of a number of these states as it is written ("" for none), and the rest of it."""
    compact = _COMPACT.sub("", value).upper()
    shape = _COMPACT_SHAPES.get(compact[:2])
    return (compact[:2], compact[2:]) if shape is not None and shape.fullmatch(compact[2:]) else ("", compact)


def other_vat_check_ok(value: str) -> bool:
    """Whether the check digit of `value`, a match of OTHER_VAT_ANY, is right. Digits alone say no country, and
    one of the rules for their length holds by chance too often, so they are not enough."""
    country, number = _parts(value)
    if country:
        return _CHECKS[country](number)
    return any(_COMPACT_SHAPES[country].fullmatch(number) and _CHECKS[country](number) for country in ("AT", "IE", "CY"))


def _is_a_number_somewhere(number: str) -> bool:
    """Whether some state's rule holds for `number`, which has no country code."""
    if any(shape.fullmatch(number) and _CHECKS[country](number) for country, shape in _COMPACT_SHAPES.items()):
        return True
    return number.isdigit() and any(len(number) == size and _check_of_the_six(country, number) for country, size in (("DE", 9), ("PL", 10), ("IT", 11)))


def eu_vat_stand_in(original: str, seed: int) -> str:
    """A made-up VAT number of the same country and kind as `original`, with no spaces and a check digit that
    no rule accepts, so it is nobody's number. One of the six countries is made by `vat_numbers`.

    The letters stay where they say the kind ("ATU"); the check letter of an Irish or a Cypriot number is
    drawn. A number with no country code gets none."""
    country, number = _parts(original)
    if not country and not re.fullmatch("(?:U[0-9]{8}|[0-9]{7}[A-W][A-IW]?|[0-9]{8}[A-Z]|[0-9]{5,12})", number):
        return vat_stand_in(original, seed)
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    # A short Romanian number could stand in the reply by chance and be restored there.
    number += "0" * (7 - len(number))
    while True:
        drawn = "".join(rng.choice("0123456789") if one.isdigit() else one for one in number)
        if number[-1].isalpha():
            at = 7 if country == "IE" or len(number) != 9 or number[7].isalpha() else 8
            drawn = drawn[:at] + rng.choice("ABCDEFGHIJKLMNOPQRSTUV") + drawn[at + 1 :]
        if country == "SE":
            drawn = drawn[:10] + "01"
        if country == "BE":
            drawn = rng.choice("01") + drawn[1:]
        elif drawn[0] == "0":
            continue  # 01 is no number in JSON
        if not (_CHECKS[country](drawn) if country else _is_a_number_somewhere(drawn)):
            return country + drawn
