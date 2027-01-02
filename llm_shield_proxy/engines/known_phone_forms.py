"""Phone numbers of Germany, France, Italy, Spain, the Netherlands and Poland, written the national way.

A number with "+" and its country code is found by the patterns of `pii_engine`. Without them two things tell
a phone number apart:

- `NATIONAL_PHONE`: its groups, for the few forms that hardly any other number has ("06 12 34 56 78",
  "612 34 56 78", "(030) 901820", "0151 23456789", "06-12345678"). Found anywhere, but not right after a word
  that says it is something else ("Order", "Seriennummer"), and not in a longer row of numbers.
- `phones_near_a_word`: a word near it, on the same line, over its column or in the question it answers
  ("Cellulare 347 1234567", "tel. 601 234 567"). Those groups are also the ones of amounts and of codes.

The lengths and first digits come from the numbering plans: Bundesnetzagentur (at most 13 digits, 015 to 017
for mobiles), Arcep (ten digits), AGCOM (0 and at most 11 digits, mobiles 3 and 9 or 10 digits), the Spanish
ministry (nine digits, 6 to 9 first), ACM (ten digits) and the Polish regulation of 2024 (nine digits).
"""

from __future__ import annotations

import re
from typing import Callable, Iterator, Optional, Tuple

from llm_shield_proxy.core.config import settings

_LEFT = r"(?<![A-Za-z0-9_])"
_RIGHT = r"(?![A-Za-z0-9_])"
# A row of numbers goes on beside it ("12 612 34 56 78 90", "612 34 56 78,5"), or a unit makes it an amount.
_NO_ROW_BEFORE = r"(?<![0-9][ .:/-])(?<![0-9.,][+-])(?<!--)"  # nor in "--14-130-75-75-c", a font
_NO_ROW_AFTER = (
    r"(?!,[0-9]{1,2}(?![0-9]))(?![ .:-]?[0-9](?![0-9]?(?:h|:[0-9]{2}|[ ]?Uhr)))(?!/[1-9])(?!-[A-Za-z])"  # but "24h/24", "9 Uhr"
    r"(?![ ]?(?:%|\u20ac|\$|\u00a3|(?i:eur|euros?|usd|pln|z\u0142|kg|km|m2|m3|kwh|mm|cm|ms)(?![A-Za-z])))"
)
_PAIR = "[0-9]{2}"

NATIONAL_PHONE = re.compile(
    _LEFT
    + _NO_ROW_BEFORE
    + "(?:"
    + f"0[1-9]([ ./-]){_PAIR}\\1{_PAIR}\\1{_PAIR}\\1{_PAIR}"  # France; the Netherlands write a mobile so too
    + f"|(?:[67][0-9]{{2}}|[89][1-8][0-9])([ .-]){_PAIR}\\2{_PAIR}\\2{_PAIR}"  # Spain, "612 34 56 78"
    + f"|(?:9[1-8]|\\(?(?:1[2-8]|2[2-9]|3[2-4]|4[1-468]|5[24-9]|6[1-35789]|7[14-7]|8[1-79]|9[145])\\)?)(?:([ .-])[0-9]{{3}}\\3{_PAIR}\\3{_PAIR}| [0-9]{{3}}-{_PAIR}-{_PAIR})"  # Madrid, Poland
    + f"|0[1-9][0-9][ -][0-9]{{3}} {_PAIR} {_PAIR}|0[1-9][0-9]{{1,3}}(?: {_PAIR}){{3,4}}"  # "020 627 82 33", "089 49 75 62 29"
    + r"|\(0[1-9][0-9]{0,4}\)[ ]?[0-9]{2,8}(?:[ /-][0-9]{1,5}){0,4}"  # an area code in brackets
    + r"|01[567][0-9]{1,2}[ ]?[ /-][ ]?(?:[0-9]{7,8}|[0-9]{3,4}[ ][0-9]{2,4}(?:[ ][0-9]{2,4})?)"  # a German mobile
    + r"|06[ ]?-[ ]?(?:[0-9]{8}|[0-9]{4}[ ][0-9]{4}|[0-9]{2}(?:[ ][0-9]{2}){3})|06 [0-9]{4} ?[0-9]{4}"  # a Dutch mobile
    + ")"
    + _RIGHT
    + _NO_ROW_AFTER
)
# What every one of them holds, for a scan that is faster.
NATIONAL_PHONE_GATE = re.compile(r"[0-9][ ]?[ ./)-][ ]?[0-9]{2,8}")
_AN_AREA_IN_BRACKETS = re.compile(r"\(0")
# The words before a number that say it is another kind of number.
_NO_PHONE = re.compile(
    r"(?i)(?:order|invoice|serial|tracking|ticket|article|item|part|batch|lot|ref(?:erence)?|version|isbn|ean|draw|lottery|"
    r"bestell|rechnung|serien|artikel|auftrag|kunden|z\u00e4hler|vorgang|lotto|ziehung|"
    r"commande|facture|s\u00e9rie|colis|article|dossier|tirage|loto|euromillions?|"
    r"ordine|fattura|matricola|articolo|pratica|estrazione|"
    r"pedido|factura|serie|art\u00edculo|expediente|sorteo|bestelling|factuur|trekking|"
    r"zam\u00f3wieni|faktur|seryjn|przesy\u0142k|losowani)[^0-9\n]{0,40}\Z"
)

# Words of these languages that name a phone, next to those of _PHONE_WORDS in pii_engine.
_L = "a-z\u00e0-\u00f6\u00f8-\u024f"
MORE_PHONE_WORDS = re.compile(
    r"(?i)(?<![" + _L + r"])(?:"
    r"(?:handy|mobil|mobilfunk|telefon|ruf|durchwahl|festnetz|r\u00fcckruf|service|hotline)[ -]?(?:nr|nummer|n)\.?|durchwahl|hotline|"
    r"m\u00f3v\.|doorkies(?:nummer|nr\.?)|num[e\u00e9]ro de (?:t[e\u00e9]l|portable|mobile|fixe)[a-z\u00e9]*|(?:mon|son|ton|votre|t\u00e9l\.?) portable|port\.(?= ?:)|"
    r"(?:telefono|numero) (?:fisso|cellulare)|cell\.|"
    r"(?:tel(?:[e\u00e9]f)?|tlfn?|tfno?|tlfs?|t[f]n)\.?|(?:tel[e\u00e9]fono )?(?:fijo|m\u00f3vil) ?:|"
    r"mobiele?(?: ?(?:nr|nummer))?|telefoonnr|06-nummer|"
    r"kom(?:\.|:|\u00f3rk[aieo\u0119\u0105]\w{0,2}|\u00f3rkow\w{1,3})|telef\w{0,8}|(?:nr|numer) (?:tel|kom)\w*|"
    r"whatsapp\w{1,3}|infolini\w{1,2}|centralita|n\u00famero de contacto"
    r")(?![" + _L + r"])"
)
MORE_PHONE_WORD_PARTS = r"m\u00f3v|nummer|telef|tlf|tfn|kom(?:\.|:|\u00f3)|portable|port\.|hotline|durchwahl|mobiel|fijo|m\u00f3vil|rufnr|numer tel|numer kom|infolini|centralita|de contacto"

# Words that go with a phone number but with other numbers too ("erreichen", "bel", "joindre"). They count for
# a number that starts with 0, or in groups that an amount does not have.
_CALL_WORDS = re.compile(
    r"(?i)(?<![" + _L + r"])(?:"
    r"(?:an)?rufen?|anruf|(?:rufst|ruft|r\u00fcckruf)|erreich(?:bar|en|t|st)|zentrale|festnetz|telefax|"
    r"(?:r?appel(?:er|ez|le|les)|joindre|joignable|joint)|fixe|portable|num[e\u00e9]ro|"
    r"(?:ri)?chiam(?:are|a|i|ami|ate|atemi|arci|arlo|arla)|recapito|contatt[aoi]\w{0,4}|fisso|centralino|numero|"
    r"ll[a\u00e1]m(?:ar|a|e|ame|ad|adme|arme|arnos|enos)|llama\w{0,3}|ll\u00e1m\w{1,4}|n\u00famero|fijo|centralita|extensi\u00f3n|"
    r"bel(?:len|t)?|gebeld|terugbellen|bereikbaar|bereiken|nummer|toestel|vaste? ?lijn|"
    r"(?:za|od|prze)?dzwo[n\u0144]\w{0,4}|dzwoni\w{0,3}|numer|centrala|sekretariat|infolinia|wewn\.?|"
    r"w\u00e4hlen|composez|calls?|text|reach|ring|phone|signal|telegram|threema|sms|contact"
    r")(?![" + _L + r"])"
    r"|(?:\A|[\n|;,\u00b7\u2022][ ]?)[TMPFtmf][.:]{0,2}[ ]\Z"  # the letters of a signature: "T 030 901820 | M 0151 ..."
    r"|(?:/|-->|->|\u2192)[ ]?\Z"
)

# "Call me on" right before the number: this goes with an amount in no other way, so any groups will do.
_CALL_ME_ON = re.compile(
    r"(?i)(?<![" + _L + r"])(?:"
    r"(?:ll[a\u00e1]m(?!adas)\w{1,6}|(?:za|od|prze)?dzwo[n\u0144]\w{0,4}|kontakt\w{0,2}|chiam\w{1,5}|bel(?:len)?|appel\w{1,3}|w\u00e4hl\w{1,2}|composez|call)"
    r"(?:[ ][^\W\d_]{1,12}){0,3},?|(?:nowy|m\u00f3j|mi|mio|mijn|meine?|mon) (?:nowy |nuevo |nuovo |neue |nouveau )?(?:nume?r|numm?ero|n\u00famero|num\u00e9ro|nummer)(?: es| to| \u00e8| is| ist| est)?|"
    r"pod(?: nr\.?| numerem)?|T\.)[ ]?:?[ ]?\Z"
)

# --- With a word near it ---

_NEAR_A_WORD = re.compile(
    _LEFT
    + "(?<![0-9][./:-])"
    + "(?:"
    # A 0 first: Germany, France, Italy's landlines, the Netherlands. The end can be an extension, "-0". No date.
    + r"(?P<trunk>(?!0[1-9][./-][0-9]{2}[./-][0-9]{2,4}(?![0-9]))"
    + r"\(?0[1-9][0-9]{0,4}\)?[ ]?[ ./-]?[ ]?[0-9]{2,8}(?:[ .-][0-9]{2,5}){0,4}(?:[ ]?-[ ]?[0-9]{1,4})?)"
    # Spain and Poland: nine digits. Italy's mobiles: 3 and nine or ten digits.
    + r"|(?P<pairs>[3-9][0-9]{2}([ .-])[0-9]{2}\3[0-9]{2}\3[0-9]{2,3}|\(?[1-9][0-9]\)?([ .-])[0-9]{3}[ .-][0-9]{2}\4?-?[0-9]{2}|\(?[3-9][0-9]{2}\)?[ .-][0-9]{6,7}"
    + r"|\(?[1-9][0-9]\)?[ ]?[0-9]{7}|\(?[1-9][0-9]\)?[ ][0-9]{3}[ ][0-9]{4}|3[0-9]{2}/[0-9]{3}[ .]?[0-9]{3,4}|3[0-9]{8,9})"
    + r"|(?P<threes>(?:1[2-8]|[2-9][0-9])[0-9]([ .-])[0-9]{3}\6[0-9]{3,4}|[4-9][0-9]{8})"
    + ")"
    + _RIGHT
)
_ROW_BEFORE = re.compile(r"[0-9][ .:/-]\Z|[0-9.,][+-]\Z")
_ROW_AFTER = re.compile("(?!" + _NO_ROW_AFTER + ")")
_LAST_GROUP = re.compile(r"[^0-9]{1,4}[0-9]{1,8}\Z")
_CONTEXT_BEFORE, _CONTEXT_AFTER = 48, 24
# "\\nTel." in JSON text: the n is no letter of the word.
ESCAPED_SPACE = re.compile(r"(?<!\\)\\[nrt]")


def _digit_count(text: str) -> int:
    return sum(map(str.isdigit, text))


def national_phone(value: str) -> Optional[Tuple[int, int]]:
    """The whole of `value`, a match of NATIONAL_PHONE, or None when its length is wrong or its pairs are
    numbers in rising order up to 50, as drawn in a lottery or counted."""
    if not settings.DETECT_NATIONAL_PHONES:
        return None
    if _AN_AREA_IN_BRACKETS.match(value) and not 8 <= _digit_count(value) <= 13:
        return None
    if value[0] == "0" and len(value) == 14:
        pairs = [value[at : at + 2] for at in range(0, 14, 3)]
        if pairs == sorted(set(pairs)) and pairs[-1] <= "50":
            return None
    return 0, len(value)


def says_another_kind(text: str, start: int) -> bool:
    """Whether the words right before text[start:], a match of NATIONAL_PHONE, name another kind of number."""
    return _NO_PHONE.search(text[max(0, start - 60) : start].rpartition("\n")[2]) is not None


def phones_near_a_word(text: str, says_phone: Callable[[int, int], bool]) -> Iterator[Tuple[int, int, str, str]]:
    """The national numbers of `text` that a word gives away. `says_phone`: whether a word that names a phone
    is near a place, over it or in the question before it."""
    if not settings.DETECT_NATIONAL_PHONES:
        return
    for match in _NEAR_A_WORD.finditer(text):
        start, end = match.span()
        if match["trunk"] is not None:
            while _digit_count(text[start:end]) > 13 and (last := _LAST_GROUP.search(text, start, end)) is not None:
                end = last.start()  # the next number, or an hour
            if not (8 if text[start] == "(" else 9) <= _digit_count(text[start:end]) <= 13:
                continue
        elif _ROW_BEFORE.search(text, max(0, start - 2), start) or _ROW_AFTER.match(text, end):
            continue
        before = ESCAPED_SPACE.sub("\n", text[max(0, start - _CONTEXT_BEFORE) : start]).rpartition("\n")[2]
        if says_phone(start, end) or _CALL_ME_ON.search(before) is not None:
            yield start, end, "PHONE", text[start:end]
        elif match["threes"] is None and (match["pairs"] is None or not match["pairs"].isdigit()):
            after = text[end : end + _CONTEXT_AFTER].partition("\n")[0]
            if _NO_PHONE.search(before) is None and (_CALL_WORDS.search(before) or _CALL_WORDS.search(after)):
                yield start, end, "PHONE", text[start:end]
