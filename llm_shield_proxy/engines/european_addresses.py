"""Postal addresses as they are written in Germany, France, Italy, Spain, the Netherlands and Poland.

An address has no fixed shape, so one is read from a word that names a street and a house number beside it:
"Lindenstraße 12", "Keizersgracht 123", "12 rue de la Paix", "Via Roma 12", "Calle Mayor, 12", "ul. Lipowa 12". A
floor or a flat, and a postcode with its town, go with it when they follow. A street with no such word ("Am
Hang 2") is read only where something else says that it is one: a postcode and a town right after it, a
label ("Adresse:"), the heading of its column or the name of its JSON field.

A word that is often something else counts less: "Platz 3" is a rank, "Bundesstraße 176" a road, "via Bluetooth 5"
no street. Those need a name that reads as a street's, or a postcode.

The text is searched for the words in lower case, and only the few characters around one are read further, so
a scan takes time that grows with the text.
"""

from __future__ import annotations

import bisect
import contextvars
import random
import re
from contextlib import contextmanager
from typing import Any, Callable, Iterator, List, Optional, Tuple

from llm_shield_proxy.core.config import settings

Place = Tuple[int, int]
_A_DIGIT = re.compile(r"\d")

# --- Parts -------------------------------------------------------------------------------------------------

_CAPITALS = "A-Z" + "".join(chr(code) for code in range(0xC0, 0x250) if chr(code).isupper())
_LETTER = r"[^\W\d_]"
_SMALLS = "a-z" + "".join(chr(code) for code in range(0xDF, 0x250) if chr(code).islower())
# A capitalised word: "Paix", "Saint-Michel", "l'Étang", "St.", "XX".
_NAME = rf"(?:[dDlL]['\u2019])?[{_CAPITALS}]{_LETTER}{{0,30}}(?:['\u2019-]{_LETTER}{{1,30}}){{0,4}}\.?"
# A line break, also as JSON text writes it.
_BREAK = r"(?:\r?\n|\\r\\n|\\n)[ \t]{0,8}"
_BREAKS = re.compile(_BREAK)
_NO_WORD_AFTER = r"(?![\w])"
# What a number counts, measures or times when it is no house number.
_MEASURE = (
    r"(?![.:]\d|,\d{1,2}(?![\d-]))(?![ ]?[%\u20ac$\u00a3])(?![ ]?(?i:km|m(?!\.? ?\d)|cm|mm|kg|qm|m\u00b2|h|uhr|eur|euros?|z\u0142|mio|millionen|prozent|"
    r"st\u00fcck|personen|meter|kilometer|jahren?|tagen?|wochen|minuten|stunden|mal|ore|metri|persone|anni|minuti|giorni|volte|"
    r"d\u00edas|horas|personas|metros|a\u00f1os|minutos|veces|uur|jaar|dagen|weken|keer|os\u00f3b|metr\u00f3w|godzin\w*|minut|dni|lat|"
    r"heures?|m\u00e8tres?|personnes|ans|jours|minutes|fois|days|hours|people|years|times|percent)(?!\w))"
)
_HOUSE = (
    r"\d{1,4}(?:[ ]?(?i:bis|ter|quater)(?!\w)|[A-Za-z](?!\w)|[ ](?:[B-H]|hs)(?![\w.'\u2019]))?"
    r"(?:[ ]?[-\u2013/+][ ]?(?:\d{1,4}[A-Za-z]?|[A-Za-z])(?!\w))?" + _NO_WORD_AFTER + _MEASURE
)
# "nº 12", "n. 12", "nr 12", "numero 12"
_NUMBER_WORD = r"(?:(?i:n\.?[ ]?[\u00ba\u00b0o]\.?|nr?\.|nr|n\u00fam\.?|numero|n\u00famero|nummer|civico)[ ]?)"
# A year is a house number only with a postcode after it: "die Sanierung der Hauptstraße 2024".
_YEAR = re.compile(r"(?:19|20)\d{2}(?!\d)")

# A floor, a flat, a staircase, a building.
_UNIT = (
    r"(?:(?:[ ]?,?[ ]|,|[ ]?" + _BREAK + r")(?:"
    r"(?i:b\u00e2t(?:iment|\.)?|appt?\.?|appartement|appartamento|apartment|apt\.?|esc(?:alier|alera|\.)|\u00e9tage|porte|int(?:erno|\.)|scala|sc\.|piano|"
    r"palazzina|piso|puerta|pta\.?|portal|planta|bloque|whg\.?|wohnung|etage|stiege|top|lok(?:al|\.)?|kl\.|m\.|mieszkania|m(?=[ ]\d)|toestel|"
    r"unit|kamer|flat|suite)[ ]?[\w\u00ba\u00aa]{1,6}"
    r"|(?:BP|CS|B\.P\.)[ ]?\d{1,5}(?!\d)|\d{1,2}(?:n|r|t|\u00e8)[ ]\d{1,2}a(?!\w)|\d{1,2}\.?[\u00ba\u00aa\u00b0oa][ ]?(?:[A-Z]" + _NO_WORD_AFTER + r"|(?i:izq(?:uierda|da)?\.?|izda\.?|dcha\.?|derecha|centro|int\.?|ext\.?)" + _NO_WORD_AFTER + r")?"
    r"|(?i:\d{1,2}(?:er|e|\u00e8me|\u00e8)[ ]\u00e9tage|\d{1,2}\.[ ]?(?:og|stock|etage|obergeschoss)(?:[ ](?:links|rechts|mitte))?|"
    r"hinterhaus|vorderhaus|erdgeschoss|eg|bajo(?:[ ][a-z])?|rez-de-chauss\u00e9e|parter)" + _NO_WORD_AFTER + r"))"
)

# --- A postcode and its town --------------------------------------------------------------------------------

_BEFORE_A_TOWN = (
    r"(?i:bad|san|santa|santo|sankt|st\.|saint|sainte|le|la|les|los|las|el|den|de|het|a|o|nowy|nowa|nowe|zielona|jelenia|bia\u0142a|"
    r"stary|stara|ostr\u00f3w|reggio|castel|villa|puerto|ciudad|monte|palma|alcal\u00e1|santiago)"
)
_IN_A_TOWN = (
    r"(?:am|an der|in der|im|ob der|vor der|a\.|sur|sous|l\u00e8s|en|di|del|della|sul|de|de la|de los|aan|aan de|aan den|op|bij|nad)"
)
_AT_THE_END = r"(?=[ \t]*(?:[\r\n,;()\"'|<\\\u00b7]|\Z|\.(?:\s|\Z)))"
_TOWN = (
    rf"(?:['\u2019][st][ -]{{1,2}})?(?:{_BEFORE_A_TOWN}[ ])?[{_CAPITALS}]{_LETTER}{{1,30}}(?:['\u2019/-]{_LETTER}{{1,30}}){{0,4}}"
    rf"(?:[ ]{_IN_A_TOWN}[ ](?:la[ ]|los[ ])?[{_CAPITALS}]{_LETTER}{{0,30}}(?:-{_LETTER}{{1,30}})?|"
    rf"(?:[ ](?!(?i:cedex))[{_CAPITALS}]{_LETTER}{{1,30}}){{1,2}}{_AT_THE_END})?"
    r"(?:[ ](?i:cedex)(?:[ ]\d{1,2}(?!\d))?|[ ]\([A-Z][\w ]{1,20}\)|[ ][A-Z]{2}" + _NO_WORD_AFTER + r")?"
)
_COUNTRY = r"(?:(?:DE?|FR?|IT?|ES?|NL|PL|AT?|CH|BE?|L)[- ])?"
# "3723 bg bilthoven", but not "1084 na koniec"
_NO_SHORT_WORD = (
    r"(?!(?:in|en|na|do|de|la|le|te|is|et|on|di|da|al|el|es|un|er|im|am|an|zu|od|za|ze|we|to|of|op|om|ja|so|se|si|no|ne|ma|mi|ci|ed|ad|"
    r"su|au|du|ce|je|il|ou|we|km|cm|mm|kg|st|nr|ml|gb|mb)[ ])"
)
_POSTCODE_AND_TOWN = (
    _COUNTRY + rf"(?:[1-9]\d{{3}}[ ]?[A-Z]{{2}}(?:[ ]{{0,2}}{_TOWN}|{_NO_WORD_AFTER})|(?:(?:\d{{2}}-\d{{3}}|\d{{5}})[ ]{{0,2}}|[1-9]\d{{3}}[ ]{{1,2}}){_TOWN}"
    rf"|(?:\d{{2}}-\d{{3}}|\d{{5}})(?:{_AT_THE_END}|[ ]{_LETTER}{{3,30}})|[1-9]\d{{3}}[ ]?{_NO_SHORT_WORD}[a-z]{{2}}[ ]{_LETTER}{{3,30}})"
)
_BEFORE_A_POSTCODE = r"(?:[ ]?,?[ ](?:in|\u00e0|a|en|te|w)[ ]|[ ]?,[ ]?(?:" + _BREAK + r")?|[ ]{0,2}(?:" + _BREAK + r")|[ ]?[-\u2013\u2014]{1,2}[ ]?|[ ][|\u00b7\u2022][ ]|[ ]{1,2})"
_REST = re.compile(rf"(?P<unit>{_UNIT}{{1,3}})?(?P<town>{_BEFORE_A_POSTCODE}{_POSTCODE_AND_TOWN})?")


def _whole(text: str, start: int, number: int, end: int) -> Optional[Place]:
    """The address whose street and house number are text[start:end], with what follows, or None when the
    house number at `number` is a year and nothing says otherwise."""
    rest = _REST.match(text, end)
    if rest is not None and rest.end() > end:
        return start, rest.end()
    return None if _YEAR.match(text, number) else (start, end)


def _has_town(text: str, end: int) -> bool:
    rest = _REST.match(text, end)
    return rest is not None and rest["town"] is not None


def _free(text: str, start: int) -> bool:
    """Whether a word or a number can start at `start`: also right after a line break of JSON text."""
    before = text[start - 1] if start else " "
    if not (before.isalnum() or before == "_"):
        return True
    return before in "nrt" and text[max(0, start - 2) : start - 1] == "\\"


# --- Germany and the Netherlands: the street ends in what it is, and the number follows -----------------------

_TYPE_THEN_NUMBER = re.compile(
    r"(?:(?P<type>stra(?:\u00df|ss)e|str\.|str|allee|gasse|chaussee|platz|weg|damm|ufer|ring|promenade|hof|markt|stieg|stiege|twiete|kamp|"
    r"graben|straat|laan|gracht|plein|kade|singel|steeg|dreef|boulevard)[ ]{1,2}|(?P<close>stra(?:\u00df|ss)e|str\.|allee|damm|straat|gracht))"
    r"(?:nr\.?[ ]?)?(?=\d)"
)
_DE_HOUSE = re.compile(r"\d{1,4}[ ][a-h](?!\w)(?![.'\u2019]\w)|" + _HOUSE)
_NL_HOUSE = re.compile(_HOUSE + r"(?:[ -](?:[A-H]|I{1,3}|IV|hs|huis|bis|\d{1,3})(?!\w))?")
_DUTCH = frozenset({"straat", "laan", "gracht", "plein", "kade", "singel", "steeg", "dreef", "boulevard"})
# In lower case too, as people type: no other word ends so.
_ANY_CASE = frozenset({"stra\u00dfe", "strasse", "str.", "straat", "gracht"})
# Types that are other words with a capital: "Engineering 3", "Käufer 3", "Platz 3". As a word of its own, one
# needs a name in -er before it ("Tempelhofer Ufer 12").
_OFTEN_ANOTHER_WORD = frozenset({"ring", "ufer", "platz", "weg", "damm", "promenade", "markt", "stieg", "kamp", "graben"})
_NEVER_ALONE = _DUTCH | {"hof", "stiege", "twiete"}
_RING = re.compile(
    r"(?:hansa|nord|s\u00fcd|ost|west|stadt|altstadt|innenstadt|innen|au\u00dfen|markt|wall|sachsen|kaiser|hohenzollern|hohenstaufen|"
    r"habsburger|barbarossa|rhein|schiller|goethe|mozart|beethoven|linden|rosen|birken|eichen|kolping|zuid|noord|oost|centrum)ring"
)
_DUTCH_TOWN = re.compile(r"[1-9]\d{3}[ ]?[A-Za-z]{2}(?![a-z])")
_NO_STREETS = re.compile(
    r"(?:bundes|land(?:es)?|kreis|staats|fern|pr\u00e4fektur|schnell|einbahn|wasser|milch|daten|seiten|neben|fertigungs|produktions|"
    r"sack|umgehungs|zufahrts|verbindungs|durchgangs|verkehrs)(?:stra(?:\u00df|ss)e|str\.?|gasse)|"
    r"(?:arbeits|park|stell|sitz|spiel|tabellen|camping|zelt|speicher|listen|start|liege|flug|sport|bau|lager|steh|schlaf|"
    r"ausbildungs|studien|test|fenster|gang|kita|betreuungs|podest|spitzen|rang|welt|golf|tennis|fu\u00dfball|dreh|rast|wohn|ruhe|"
    r"steck|abstell|kindergarten|therapie|praktikums|medaillen|pflege|abstiegs|aufstiegs|\w*spiel|\w*park)platz|"
    r"(?:rad|geh|fu\u00df|feld|rechts|l\u00f6sungs|um|aus|heim|r\u00fcck|brems|schul|anfahrts|hin|liefer|dienst|verbreitungs|wander|"
    r"transport|vertriebs|b\u00fcrger|snel|rijks|onder|auto|spoor|half|fahr|holz|not|flucht|w\u00e4hrend|water|\w*wander|\w*rad)weg|"
    r"(?:seiden|lern|test|bau)stra(?:\u00df|ss)e|(?:productie|test|was)straat|(?:\w*bahn|fried|innen|hinter|schul|bau|gast|\w*gerichts|gerechts|guts|bauern|"
    r"kirch|kerk|vor|voor|reiter|pferde|recycling|wertstoff|wirtschafts|betriebs|burg|im|stein|bischof)hof|"
    r"(?!(?:alt|neu|fisch|heu|korn|holz|vieh|ross|ro\u00df|pferde|haupt|butter|eier|salz|kohl|vis|gras|boter|kaas|vee|varkens|groen|graan|"
    r"nieuw|beesten|hout|kalver|koe|paarden)markt)\w*markt|(?:an|auf|ab|um|ein|aus|\w+ein|\w+aus|\w+auf|\w+ab|\w+an|\w+um)stieg|"
    r"(?:sch\u00fctzen|strassen|stra\u00dfen|graben|wasser|burg)graben|"
    r"stau\w*damm|(?:de|ar|blok|brig|cas|bal)kade|\w*[\u00e4a]ufer|wasserstra(?:\u00df|ss)e"
)
_NO_NAMES = frozenset(
    "der die das den dem des ein eine einer eines einem einen diese dieser diesem diesen jede jeder jeden welche welcher auf in im an "
    "am zur zum von vom bei und oder unsere unserer ihre ihrer seine seiner meine meiner deine deiner keine keiner erster zweiter "
    "dritter vierter letzter weiter immer guter bester n\u00e4chster freier unter \u00fcber hinter aber f\u00fcr mit nach nur auch noch wieder meter kilometer modell "
    "de het een deze die dit op van bij aan uit naar".split()
)
_BEFORE_A_STREET = frozenset(
    "alte alter altes alten neue neuer neues neuen obere oberer unteres untere unterer kleine kleiner gro\u00dfe gro\u00dfer grosse hintere "
    "vordere \u00e4u\u00dfere innere lange langer kurze kurzer hohe hoher mittlere mittlerer sankt st. dr. prof. "
    "eerste tweede derde vierde nieuwe oude korte grote prins prinses koning koningin burgemeester burg. professor dokter pastoor "
    "pater sint graaf admiraal generaal willem jan johan karel laan 1e 2e 3e".split()
)
_IN_A_DUTCH_NAME = frozenset("de den der van het 't ten ter la".split())
_WORD_BEFORE = re.compile(r"([^\s,;:()\"|\\]{1,40})[ ]\Z")


def _word_before(text: str, start: int) -> Tuple[str, int]:
    found = _WORD_BEFORE.search(text, max(0, start - 42), start)
    if found is None or not _free(text, found.start(1)):
        return "", start
    word, at = found[1], found.start(1)
    if at and text[at - 1] == "\\" and word[0] in "nrt" and (word[1:2].isupper() or word[1:2] in tuple("+->*")):
        word, at = word[1:], at + 1  # the "n" of a line break in JSON text or in source code
    bare = word.lstrip("+->*")  # of a patch, a quote or a list
    return bare, at + len(word) - len(bare)


def _street_with_its_type_last(text: str, lowered: str, at: int, end: int, kind: str, town: str) -> int:
    """Where the street starts whose type is text[at:end], or -1 when it is none. `town`: the postcode and the town
    after its number, or ""."""
    dutch = kind in _DUTCH or _DUTCH_TOWN.search(town) is not None
    start = at
    while start and at - start < 60 and (text[start - 1].isalpha() or text[start - 1] in "-.'\u2019"):
        start -= 1
    if start and text[start - 1] == "\\" and text[start] in "nrt" and (text[start + 1 : start + 2].isupper() or text[start + 1 : start + 2] == "-"):
        start += 1
    while start < at and text[start] in "-.'\u2019":
        start += 1
    if not _free(text, start):
        return -1
    if start == at:  # a word of its own: "Berliner Straße", "Tempelhofer Ufer"
        word, first = _word_before(text, start)
        lower = word.lower()
        named = word[:1].isupper() and lower not in _NO_NAMES and word[-1:].isalpha()
        if kind in _DUTCH and text[at].isupper() and word in ("Oude", "Nieuwe", "Lange", "Korte", "Grote", "Kleine"):
            return first
        if kind in _NEVER_ALONE or not (named or (kind in _ANY_CASE and lower.endswith("er") and lower not in _NO_NAMES)):
            return -1
        if kind in ("str", "str.") and text[at] != "S":
            return -1  # "na str. 1", a page
        if kind in _OFTEN_ANOTHER_WORD and not (lower.endswith("er") and text[at].isupper()):
            return -1
        if kind in ("allee", "gasse", "chaussee") and not lower.endswith(("e", "er", "en", "es")):
            return -1
        if lower.endswith("er") and (more := _word_before(text, first))[0].lower() in _BEFORE_A_STREET:
            return more[1]
        return first
    if at - start < 2 or not (text[start].isupper() or town or (kind in _ANY_CASE and at - start > 2)):
        return -1
    if kind in ("str", "str.") and not text[at - 1].isalpha() and text[at - 1] != "-":
        return -1
    if text[at - 1] != "-" and _NO_STREETS.fullmatch(lowered, start, end) is not None:
        return -1
    if kind == "ring" and text[at - 1] != "-" and not town and _RING.fullmatch(lowered, start, end) is None:
        return -1
    if text[at - 1] == "-" and not text[at].isupper():
        return -1
    # "Alte Jakobstraße", "Jan van Voorbeeldstraat"
    first = start
    for _ in range(4):
        word, before = _word_before(text, first)
        lower = word.lower()
        if not word or not (lower in _BEFORE_A_STREET and word[0] == word[0].upper()):
            if not dutch or lower not in _IN_A_DUTCH_NAME:
                # "de woning Nicolaas Beetsstraat": a capital inside a Dutch sentence starts a name
                if dutch and word[:1].isupper() and word.isalpha() and _begins_a_name(text, before):
                    first = before
                break
            # "Burgemeester de Vriesplein", but "in de Kerkstraat"
            if word[0].islower():
                name, before = _name_before(text, before)
                if not name:
                    break
        first = before
    return first


def _name_before(text: str, start: int) -> Tuple[str, int]:
    """The capitalised word before `start`, past the small words of a Dutch name, or "" when there is none."""
    word = ""
    for _ in range(3):
        word, start = _word_before(text, start)
        if word.lower() not in _IN_A_DUTCH_NAME or word[:1].isupper():
            break
    if not word[:1].isupper() or not (word.lower() in _IN_A_DUTCH_NAME or word.lower() in _BEFORE_A_STREET or (word.isalpha() and len(word) > 2)):
        return "", start
    return word, start


def _begins_a_name(text: str, start: int) -> bool:
    """Whether the capital at `start` starts a name and no sentence: the word before is in lower case, or it is the
    first of its line."""
    return text[start - 1 : start] in ("", "\n") or _word_before(text, start)[0].islower()


_TYPE_FIRST = re.compile(
    rf"(?<!\w)(?:Stra(?:\u00df|ss)e|STRA(?:\u1e9e|SS)E|Allee|Platz|Laan)[ ](?i:de[rs]|am|an de[rn]|zum|zur|van|van de[rn]?|'t)[ ]"
    rf"(?:\d{{1,2}}\.[ ])?{_NAME}(?:[ ](?:(?:de[rs]|und|en|van)[ ])?{_NAME}){{0,3}}[ ]{{1,2}}(?P<house>{_HOUSE})"
)


def _german_and_dutch(text: str, lowered: str) -> Iterator[Place]:
    for found in _TYPE_THEN_NUMBER.finditer(lowered):
        group = "type" if found["type"] else "close"
        kind, number = found[group], found.end()
        house = (_NL_HOUSE if kind in _DUTCH else _DE_HOUSE).match(text, number)
        if house is None:
            continue
        rest = _REST.match(text, house.end())
        town = (rest["town"] if rest is not None else None) or ""
        end = found.end(group)
        start = _street_with_its_type_last(text, lowered, found.start(), end, kind, town)
        if start < 0:
            continue
        place = _whole(text, start, number, house.end())
        if place is not None:
            yield place
    for found in _TYPE_FIRST.finditer(text):  # "Straße des 17. Juni 112", "Laan van Meerzicht 55"
        place = _whole(text, found.start(), found.start("house"), found.end())
        if place is not None:
            yield place


# --- France: the number, the type, the name -------------------------------------------------------------------

_FR_ANY_CASE = r"rue|r\.?|avenue|av\.?|boulevard|bd\.?|bld\.?|blvd\.?|impasse"
_FR_TYPES = (
    r"all\u00e9e|quai|chemin|ruelle|faubourg|fbg\.?|esplanade|sentier|venelle|sente|place|pl\.|square|route|rte\.?|passage|parvis|promenade|"
    r"mail|mont\u00e9e|lieu-dit|lieudit|hameau|rond-point"
)
# Also a lesson, a run, a town: only with a postcode.
_FR_WITH_A_POSTCODE = r"cours|villa|cit\u00e9|r\u00e9sidence|lotissement|c\u00f4te|clos|domaine"
_FR_ANCHOR = re.compile(
    r"\d(?:[ ]?(?:bis|ter|quater)|[a-d])?,?[ ]{1,2}(?:(?P<grand>(?:grand(?:e|'|\u2019)?|petite|vieille)[ -]?rue)|(?P<any>" + _FR_ANY_CASE + r")|(?P<type>"
    + _FR_TYPES + r")|(?P<weak>" + _FR_WITH_A_POSTCODE + r"))(?:(?=[ ,\r\n\\\"]|\Z)|(?<=\.))"
)
_FR_SMALL = r"(?:(?i:de la|de l['\u2019]|du|des|de|d['\u2019]|la|le|les|l['\u2019]|\u00e0 la|\u00e0|au|aux|en|sur|sous)[ ]?)"
_FR_DATE = r"\d{1,2}(?:er)?[ ](?i:janvier|f\u00e9vrier|mars|avril|mai|juin|juillet|ao\u00fbt|septembre|octobre|novembre|d\u00e9cembre)(?:[ ]\d{4}(?!\d))?"
_FR_MORE = rf"(?:[ ](?:(?:de la|de l['\u2019]|du|des|de|d['\u2019]|la|le|les|l['\u2019]|et|en|sur)[ ]?){{0,2}}{_NAME}){{0,4}}"
_FR_NAME = re.compile(rf"[ ]{{0,2}}{_FR_SMALL}{{0,2}}(?:{_FR_DATE}|{_NAME}{_FR_MORE})")
_FR_LOWER_NAME = re.compile(rf"[ ]{_FR_SMALL}{{1,2}}(?!(?:qui|que|est|et|ou|dans|avec|pour|par|m\u00eame|plus|ville|village|quartier)\b){_LETTER}{{3,20}}(?:-{_LETTER}{{2,20}}){{0,3}}")
_FR_ALL_LOWER = re.compile(rf"[ ]{_LETTER}[^\W\d_'\u2019-]{{1,20}}(?:[ '\u2019-]{_LETTER}{{1,20}}){{0,5}}")
_FR_NUMBER = re.compile(r"\d{1,4}(?:[ ]?(?i:bis|ter|quater)(?!\w)|[ ]?[A-D](?!\w)|[a-d](?!\w))?(?:[ ]?[-/][ ]?\d{1,4})?")
_FR_FROM = re.compile(r"[1-9]\d{0,3}[ ]?[-/][ ]?\Z")


def _french(text: str, lowered: str) -> Iterator[Place]:
    past = 0
    for found in _FR_ANCHOR.finditer(lowered):
        start = found.start()
        while start > past and lowered[start - 1].isdigit():
            start -= 1
        # "12-14 rue": from the first number.
        before = _FR_FROM.search(text, max(past, start - 7), start)
        if before is not None and _free(text, before.start()):
            start = before.start()
        if not _free(text, start) or text[max(0, start - 1) : start] in ("-", "/", ".", "#", "$") or start < past:
            continue
        number = _FR_NUMBER.match(text, start)
        if number is None:
            continue
        end = found.end()
        name = _FR_NAME.match(text, end) or (_FR_LOWER_NAME.match(text, end) if found["any"] else None)
        if name is None and found["any"]:  # "33 rue victor hugo, 37000 tours"
            name = _FR_ALL_LOWER.match(text, end)
            if name is not None and not _has_town(text, name.end()):
                name = None
        if name is None and not found["grand"]:
            continue
        if name is not None:
            end = name.end() - (text[name.end() - 1] == "." and name.end() - name.start() > 6)
        if found["weak"] and not _has_town(text, end):
            continue
        if found["any"] in ("r", "r.") and not (_has_town(text, end) or text[max(0, start - 4) : start].rstrip(" ").endswith((",", ":", "("))):
            continue  # "1885 r." is a year in Polish
        if text.startswith((" J.", " J-", " JC"), found.end()) or text.startswith(("J.", "J-", "JC"), found.end()):
            continue  # "493 av. J.-C.", before Christ
        place = _whole(text, start, start, end)
        if place is not None:
            past = place[1]
            yield place


# --- Italy, Spain and Poland: the type, the name, the number -----------------------------------------------------

_IT_SURE = r"viale|v\.le|piazzetta|piazza|p\.?zza|piazzale|p\.le|vicolo|lungomare|lungarno|lungotevere|contrada|c\.so|l\.go"
# "via email", "corso di Python 3": the name has to read as a street's.
_IT_ELSE = r"via|circonvallazione|alzaia|v\.|vico|cascina|masseria|corso|largo|strada|borgo|salita|traversa|frazione|localit\u00e0|loc\."
_ES_SURE = (
    r"calle|alameda|costanilla|plazuela|r\u00faa|c/|c\.|avenida|avda\.?|plaza|pza\.?|plza\.?|paseo|p\u00ba|traves\u00eda|glorieta|callej\u00f3n|rambla|carrer|passeig|pla\u00e7a|avinguda"
)
_ES_ELSE = r"av\.|camino|corredera|vial|ca\u00f1ada|pasadizo|ronda|carretera|ctra\.?|pasaje|cuesta|urbanizaci\u00f3n|urb\.|barrio"
_PL_SURE = r"ul\.|ulic[a\u0119y\u0105]|al\.|alei|alej[a\u0119i\u0105eo]|alejach|plac|placu|skwer|bulwar"
_PL_ELSE = r"pl\.|os\.|osiedl[eua]|rynek|rondo"
_TYPE_THEN_NAME = re.compile(
    rf"(?<!\w)(?:(?P<it>{_IT_SURE})|(?P<it_else>{_IT_ELSE})|(?P<es>{_ES_SURE})|(?P<es_else>{_ES_ELSE})|"
    rf"(?P<pl>{_PL_SURE})|(?P<pl_else>{_PL_ELSE}))(?<![a-z\u00e0-\u017e](?=\w))(?=[ ]?[^\n;:=<>{{}}\[\]|]{{1,70}}?(?:\d|s/n|snc))"
)
_ROMAN = r"[IVX]{1,5}"
_IT_SMALL = r"(?:(?i:della|delle|dello|dell['\u2019]|del|dei|degli|di|da|de|al|alla|alle|san|santa|santo|sant['\u2019]|s\.)[ ]?)"
_IT_NAME = rf"{_IT_SMALL}{{0,2}}(?:(?:{_ROMAN}|\d{{1,2}})[ ])?{_NAME}(?:[ ](?:(?i:della|delle|dell['\u2019]|del|dei|degli|di|da|de|e)[ ]?)?{_NAME}){{0,4}}"
_ES_SMALL = r"(?:(?i:d['\u2019]en|do|da|dos|de la|de las|de los|de l['\u2019]|del|de|d['\u2019]|la|las|los|el)[ ]?)"
_ES_STREET = re.compile(r"(?i:(?<!\w)(?:de|del|do|da|dos|la|las|los|el)[ ]|d['\u2019]en)")
_ES_NAME = (
    rf"{_ES_SMALL}{{0,2}}(?:\d{{1,2}}[ ]de[ ]{_LETTER}{{4,10}}|{_NAME}(?:[ ](?:(?:de la|de las|de los|del|de|y|i|la)[ ])?{_NAME}){{0,4}})"
)
_PL_SMALL = r"(?:(?i:gen\.|ks\.|\u015bw\.|dr\.?|prof\.|p\u0142k\.|mjr\.|kard\.|bp\.|im\.|in\u017c\.|marsz\.|[a-z]\.)[ ]?)"
_PL_NAME = rf"{_PL_SMALL}{{0,2}}(?:(?:\d{{1,2}}(?:-?go)?[ ])?{_NAME}(?:[ ](?:i[ ])?(?:{_NAME}|{_ROMAN})){{0,4}}|{_LETTER}{{3,20}}(?:[ ]{_LETTER}{{3,20}})?)"
_LOWER_NAME = rf"[{_SMALLS}]{{2,20}}(?:[ '\u2019][{_SMALLS}]{{2,20}}){{0,4}}"
_BEFORE_A_NUMBER = r"(?P<comma>,)?[ ]{1,2}(?P<word>" + _NUMBER_WORD + r")?|(?P<slash>[ ]?/[ ]?)(?=\d)|(?P<close>)(?=\d)"
_NAME_THEN_NUMBER = {
    "it": re.compile(rf"[ ]{{0,2}}(?P<name>{_IT_NAME}|{_LOWER_NAME})(?:{_BEFORE_A_NUMBER})(?P<house>{_HOUSE}|snc(?!\w))"),
    "es": re.compile(rf"[ ]{{0,2}}(?P<name>{_ES_NAME}|{_LOWER_NAME})(?:{_BEFORE_A_NUMBER})(?P<house>{_HOUSE}|s/n(?!\w))"),
    "pl": re.compile(rf"[ ]{{0,2}}(?P<name>{_PL_NAME})(?:{_BEFORE_A_NUMBER})(?P<house>{_HOUSE})"),
}
_IT_STREET = re.compile(
    r"(?<!\w)(?:(?i:della|delle|dello|del|dei|degli|di|da|de|al|alla|alle|san|santa|santo)[ ]|(?i:dell|sant)['\u2019]|(?i:gen|ing|dott|don|card|mons|cap|col|prof|dr|on|fratelli|f\.lli)\.?[ ](?=[A-Z])|(?:[IVX]{1,5}|\d{1,2})[ ](?i:gennaio|febbraio|marzo|aprile|maggio|giugno|luglio|agosto|settembre|ottobre|novembre|dicembre))"
)
# Names of many Italian streets that do not end in -a, -i or -o, and words that do and are none.
_IT_NAMES = frozenset("dante firenze trieste udine varese kennedy europa stazione pace leone monte marche salerno mille cavour ovest est nord sud".split())
# Read in lower case too: "via roma 12".
_IT_FAMOUS = frozenset(
    "roma garibaldi mazzini cavour verdi dante marconi matteotti manzoni leopardi gramsci milano torino napoli venezia trieste volta "
    "galilei colombo carducci pascoli rossini puccini vittorio veneto trento bologna firenze genova palermo".split()
)
_NO_IT_NAMES = frozenset(
    "java kafka alexa lambda okta jira asana cisco oslo tokyo toronto chicago gemma llama cassandra media data beta alpha delta gamma "
    "sigma omega studio video audio radio demo repo memo python wifi wi-fi mail api cli http ansible terra nokia toyota nvidia samba "
    "camera extra ultra pro duo trio info metro foto auto moto giga mega kilo tesla corona moderna pizza opera quota schema formula "
    "lingua laurea storia economia inglese aggiornamento formazione yoga cucina teoria anno mezzo carta statale provinciale".split()
)
_NO_NAMES_AFTER = re.compile(r"(?i:hotel|suite|statale|provinciale|nacional|comarcal|auton\u00f3mica)\b")


_PL_MONTH = re.compile(r"[ ](?i:stycznia|lutego|marca|kwietnia|maja|czerwca|lipca|sierpnia|wrze\u015bnia|pa\u017adziernika|listopada|grudnia)(?!\w)")


def _reads_as_italian(name: str, found: "re.Match[str]") -> bool:
    last = name.split()[-1].lower().strip(".")
    if name.islower():
        return name in _IT_FAMOUS
    if last in _NO_IT_NAMES or (name.isupper() and len(name) < 4):
        return False
    if _IT_STREET.search(name) or found["word"]:
        return True
    return last in _IT_NAMES or (len(last) > 3 and last[-1] in "aio\u00e0\u00ec\u00f2\u00f9")


def _name_in_the_middle(text: str, lowered: str) -> Iterator[Place]:
    for found in _TYPE_THEN_NAME.finditer(lowered):
        group = str(found.lastgroup)
        country, sure = group[:2], not group.endswith("_else")
        start, end = found.start(), found.end()
        kind = found[0]
        if kind == "c." and text[start] != "C":
            continue
        if kind == "al." and lowered.endswith("et ", 0, start):
            continue
        rest = _NAME_THEN_NUMBER[country].match(text, end)
        if rest is None or (rest["slash"] and country != "pl"):
            continue
        name = rest["name"]
        if _NO_NAMES_AFTER.match(name) or not (kind[-1] in "./" or text[end : end + 1] == " "):
            continue
        after = rest.end()
        if rest["close"] is not None and not (kind == "c/" or _has_town(text, after)):
            continue
        if kind == "v." and text[start] != "V":
            continue
        if country == "pl" and _PL_MONTH.match(text, after):
            continue  # "ulica Konstytucji 3 Maja" has no house number
        if country == "pl" and not name[0].isdigit() and name.islower() and kind != "ul.":
            sure = False
        elif country != "pl" and name.islower():  # "calle colon 33, 46004 valencia"
            if not _has_town(text, after) and not (country == "it" and name in _IT_FAMOUS and kind == "via"):
                continue
        if kind in ("c.", "c/"):
            sure = kind == "c/" and len(name) > 2
        if not sure and not _has_town(text, after):
            if country == "it" and kind in ("strada", "borgo", "salita", "traversa") and not (rest["comma"] or _IT_STREET.search(name)):
                continue
            if country == "it" and not _reads_as_italian(name, rest):
                continue
            if country == "es" and not (rest["comma"] or rest["word"] or _ES_STREET.search(name) or kind == "corredera"):
                continue
            if country == "pl" and name.isascii() and "/" not in rest["house"] and not name.endswith(("ego", "iej", "ki")):
                continue
        place = _whole(text, start, rest.start("house"), after)
        if place is not None:
            yield place


# --- A street that only its surroundings name ---------------------------------------------------------------------

_SMALL = (
    r"(?:der|die|das|den|dem|des|zum|zur|im|am|an|auf|in|alten|neuen|hohen|kleinen|gro\u00dfen|langen|de|la|le|les|du|del|della|delle|dei|"
    r"degli|dell['\u2019]|di|da|los|las|el|van|het|'t|ten|ter|op|y|e|i|et|sur|sous|lo|na|pod|nad)"
)
_ANY_NAME = rf"(?:\d{{1,2}}(?:\.|-?go)?[ ](?=[{_CAPITALS}]{_LETTER}{{3}})|['\u2019][ts][ -])?{_NAME}(?:[ ](?:{_SMALL}[ ]){{0,2}}{_NAME}|[ ]{_SMALL}(?=[ ]{_NAME})){{0,4}}"
_ANY_STREET = rf"(?:{_ANY_NAME},?[ ]{{1,2}}{_NUMBER_WORD}?(?P<after>{_HOUSE})|(?P<before>{_HOUSE}),?[ ]{{1,2}}(?:{_FR_SMALL}{{0,2}}|{_LETTER}{{3,12}}[ ]{_FR_SMALL}{{0,2}}){_ANY_NAME})"
_TOWN_ANCHOR = re.compile(
    rf"(?<![\w.,/-]){_COUNTRY}(?:(?:\d{{2}}-\d{{3}}|\d{{5}})[ ]{{1,2}}(?P<town>{_TOWN})|[1-9]\d{{3}}[ ]?[A-Z]{{2}}[ ]{{1,2}}{_TOWN})"
)
_STREET_BEFORE_A_TOWN = re.compile(rf"(?<![\w]){_ANY_STREET}(?:{_UNIT}){{0,3}}{_BEFORE_A_POSTCODE}\Z")
# A capitalised word with a number that is something else, in the six languages and in English.
_NO_PLACES = re.compile(
    r"(?i:(?<!\w)(?:im|in|en|nel|w|the|see|siehe|vedi|ver|zie|patrz|voir|und|and)?[ ]?(?:jahre?|kapitel|abschnitt|artikel|absatz|seite|tabelle|abbildung|abb\.|"
    r"filiale|punkt|teil|band|phase|stufe|version|chapitre|section|article|page|tableau|figure|partie|tome|niveau|capitolo|sezione|"
    r"articolo|pagina|tabella|figura|parte|fase|livello|cap\u00edtulo|secci\u00f3n|art\u00edculo|p\u00e1gina|tabla|nivel|hoofdstuk|bladzijde|tabel|figuur|"
    r"deel|rozdzia\u0142|strona|artyku\u0142|tabela|rysunek|cz\u0119\u015b\u0107|chapter|table|part|step|level|type|line|port|server|host|node|slot|"
    r"room|rfc|http|ipv[46]|windows|python|java|linux|office|section|appendix|test|case|issue|ticket|block|sector|register|byte|bit|offset|"
    r"nr|no|num|number|nummer|id|bestellung|rechnung|auftrag|order|invoice|commande|facture|ordine|fattura|pedido|factura|"
    r"zam\u00f3wienie|faktura|konto|telefon|tel\.?|fax|january|february|march|april|may|june|july|august|september|october|november|december|"
    r"januar|februar|m\u00e4rz|mai|juni|juli|oktober|dezember)(?!\w))"
)
_NO_TOWNS = re.compile(
    r"(?i:euro?s?|mitarbeiter\w*|besucher\w*|personen|einwohner\w*|st\u00fcck|kilometer|meter|zuschauer\w*|menschen|dollar\w*|franken|mark|"
    r"tonnen|exemplare\w*|teilnehmer\w*|mitglieder\w*|soldaten|kunden|users?|requests?|ports?|items?|rows?|bytes?|tokens?|people|"
    r"visitors?|employees|usd|pln|gbp|chf|hz|kb|mb|gb|uhr)(?!\w)"
)


def _before_a_town(text: str, known: List[Place]) -> Iterator[Place]:
    """The addresses that a postcode and a town give away, but for those that are `known`, in order: a street that its
    own word gives away starts where that word says ("Bitte an Lindenstraße 12, 10115 Berlin")."""
    for found in _TOWN_ANCHOR.finditer(text):
        if found["town"] is not None and _NO_TOWNS.match(found["town"]):
            continue
        at = found.start()
        index = bisect.bisect_left(known, (at + 1, 0)) - 1
        floor = max(0, at - 100, known[index][1] if index >= 0 else 0)
        if floor >= at or _A_DIGIT.search(text, floor, at) is None:
            continue
        street = _STREET_BEFORE_A_TOWN.search(text, floor, at)
        if street is None or not _is_a_place(street[0]):
            continue
        house = "after" if street["after"] else "before"
        if _YEAR.match(text, street.start(house)):
            continue
        yield street.start(), found.end()


def _is_a_place(value: str) -> bool:
    return _NO_PLACES.match(value) is None


_FIELD_WORD = (
    r"(?:adresse|anschrift|adressen|address|adres|adresu|indirizzo|direcci[o\u00f3]n|domicilio|domicile|residenza|stra(?:\u00df|ss)e|strasse|"
    r"street|straat|ulica|calle|rue|via|zamieszkania)"
)
_FIELD_NAME = re.compile(
    rf"(?i:[\w -]{{0,24}}?(?:(?<![^\W_])|(?<=[a-z](?=[A-Z]))|(?<=liefer)|(?<=wohn)|(?<=rechnungs)|(?<=post)|(?<=privat)|(?<=heim)|(?<=firmen)|(?<=woon)|(?<=bezorg)|(?<=huis)){_FIELD_WORD}"
    r"(?:[ _-]?(?:1|2|line[ _]?1?|zeile|und hausnummer|/ ?hausnummer|und nr\.?|e numero|y n\u00famero|postale?|de livraison|"
    r"de facturation|di residenza|di spedizione|postal|de env\u00edo|korespondencyjny|dostawy|i numer))?)[ ]?"
)
_NO_ADDRESS_FIELD = re.compile(r"(?i)(?:ip|mac|mail|web|bitcoin|btc|eth|wallet|contract|memory|bus|base|host|bind|listen|server|remote|peer|client|url)[ _.-]?add?ress|via\Z")
_LABEL = re.compile(
    r"(?:adresse|anschrift|address|adres|indirizzo|direcci[o\u00f3]n|domicilio|domicile|residenza|stra(?:\u00df|ss)e|street|straat|ulica|zamieszkania)"
    r"[\w ]{0,20}(?:\\?[\"'])?[ ]?[:=][ ]{0,3}(?:\\?[\"'])?(?=[\w])"
)
_LABELED = re.compile(_ANY_STREET)
_AFTER_LABELED = re.compile(rf"[ ]*(?:[\r\n,;.()\"'\\|]|\Z)|[ ][{_CAPITALS}]")


def _after_a_label(text: str, lowered: str) -> Iterator[Place]:
    for label in _LABEL.finditer(lowered):
        if _NO_ADDRESS_FIELD.search(lowered, max(0, label.start() - 10), label.end()):
            continue
        value = _LABELED.match(text, label.end())
        if value is None or not _is_a_place(value[0]):
            continue
        rest = _REST.match(text, value.end())
        end = rest.end() if rest is not None else value.end()
        if _AFTER_LABELED.match(text, end) or _has_town(text, value.end()):
            yield value.start(), end


# The address that a whole value is, the value of a field or a cell that is named like one.
def _named(value: str) -> Optional[Place]:
    start = len(value) - len(value.lstrip(" \t\"'"))
    end = len(value.rstrip(" \t\r\"'"))
    if not 4 <= end - start <= 160:
        return None
    value = value[:end]
    found = _LABELED.match(value, start)
    if found is None or not _is_a_place(found[0]):
        return None
    rest = _REST.match(value, found.end())
    return (start, end) if (rest.end() if rest is not None else found.end()) == end else None


# The name of the JSON field whose string value is scanned, when it names an address.
_FIELD: contextvars.ContextVar[bool] = contextvars.ContextVar("address_field", default=False)


def _names_an_address(name: str) -> bool:
    return len(name) <= 60 and _FIELD_NAME.fullmatch(name) is not None and _NO_ADDRESS_FIELD.search(name) is None


@contextmanager
def address_field(label: Any) -> Iterator[None]:
    """Scan the string value of a JSON field named `label`: "Am Hang 2" is an address in "adresse"."""
    if _FIELD.get() or not isinstance(label, str) or not _names_an_address(label):
        yield
        return
    reset = _FIELD.set(True)
    try:
        yield
    finally:
        _FIELD.reset(reset)


def in_an_address_field() -> bool:
    return _FIELD.get()


_MAX_ROW_CHARS = 2_000
_CELL = {joint: re.compile(rf'[ ]*"(?:[^"]|"")*"[ ]*(?={re.escape(joint)}|\Z)|[^{re.escape(joint)}]*') for joint in "\t|,;"}
_HEADING = re.compile(r"(?:adresse|anschrift|address|adres|indirizzo|direcci|domicil|residenza|stra(?:\u00df|ss)e|street|straat|ulica|calle|rue|via)")


def _cells(line: str, joint: str) -> List[Place]:
    found = [cell.span() for cell in _CELL[joint].finditer(line)]
    # An empty match right after a cell is the end of that cell, not a cell of its own.
    return [cell for at, cell in enumerate(found) if not at or cell[0] > found[at - 1][1]]


def _under_a_heading(text: str, lowered: str) -> Iterator[Place]:
    """The cells of a CSV, tab-separated or Markdown table whose column is headed like an address."""
    done = 0
    for word in _HEADING.finditer(lowered):
        if word.start() < done:
            continue
        first = text.rfind("\n", done, word.start()) + 1 or done
        last = text.find("\n", word.start())
        if last < 0:
            return
        done = last + 1
        line = text[first:last].rstrip("\r")
        joint = next((mark for mark in "\t|" if mark in line), "") or max(",;", key=line.count)
        if joint not in line or len(line) > _MAX_ROW_CHARS:
            continue
        heading = _cells(line, joint)
        columns = [at for at, (start, end) in enumerate(heading) if _names_an_address(line[start:end].strip(' "'))]
        while columns and done < len(text):
            end = text.find("\n", done)
            end = len(text) if end < 0 else end
            row = text[done:end].rstrip("\r")
            if len(row) > _MAX_ROW_CHARS:
                break
            if row.strip(" -+:=|"):  # not the line under a heading
                cells = _cells(row, joint)
                if len(cells) != len(heading):
                    break
                for at in columns:
                    place = _named(row[slice(*cells[at])])
                    if place is not None:
                        yield done + cells[at][0] + place[0], done + cells[at][0] + place[1]
            done = end + 1


# "die Praxis Am Hang 2": the small word has a capital inside a sentence, so it starts a name. At the start of one it
# says nothing ("Im Kapitel 3"). "na Wolskiej 194": a street in the form that Polish gives it after "na".
_PHRASE = re.compile(
    rf"(?<=[a-z\u00df-\u00ff,][ ])(?:(?:Am|Im|Zum|Zur|Beim|(?:An|Auf|In|Unter|Hinter|Vor) de[rnm]|(?:Achter|Aan|Bij|Op) de|Op het|Op 't)"
    rf"[ ](?:{_LETTER}{{2,12}}[ ])?{_NAME}|Plein[ ]1[89]\d\d)[ ]{{1,2}}(?P<german>{_HOUSE})|"
    rf"(?<!\w)(?:na|przy)[ ](?P<polish>[{_CAPITALS}]{_LETTER}{{2,20}}(?:ej|ego|icza|\u00f3w)[ ]{{1,2}}{_HOUSE})"
)


def _phrases(text: str, _lowered: str) -> Iterator[Place]:
    for found in _PHRASE.finditer(text):
        group = "polish" if found["polish"] else "german"
        start = found.start("polish") if found["polish"] else found.start()
        number = found.end() - len(found[0].split()[-1]) if found["polish"] else found.start("german")
        if group == "german" and _NO_PLACES.search(text, start, number):
            continue
        place = _whole(text, start, number, found.end())
        if place is not None:
            yield place


# --- All of them -----------------------------------------------------------------------------------------------------


def _lower(text: str) -> str:
    """`text` in lower case, each character in its place (one capital has two in lower case)."""
    lowered = text.lower()
    return lowered if len(lowered) == len(text) else "".join(one if len(one.lower()) != 1 else one.lower() for one in text)


_READERS: Tuple[Tuple[Tuple[str, ...], Callable[[str, str], Iterator[Place]]], ...] = (
    (("str", "allee", "gasse", "chaussee", "platz", "weg", "damm", "ufer", "ring", "promenade", "hof", "markt", "stieg", "twiete", "kamp", "graben", "laan", "gracht", "plein", "kade",
      "singel", "steeg", "dreef", "boulevard"), _german_and_dutch),
    ((" ",), _french),
    ((" ", "/"), _name_in_the_middle),
    ((" ",), _phrases),
    (("adres", "address", "anschrift", "indirizzo", "direcci", "domicil", "residenza", "stra", "street", "ulica", "zamieszkania"),
     _after_a_label),
    (("adres", "anschrift", "address", "indirizzo", "direcci", "domicil", "residenza", "stra", "street", "ulica", "calle", "rue", "via"),
     _under_a_heading),
)


def wanted(text: str) -> bool:
    """Whether the setting is on and `text` can hold an address."""
    return settings.DETECT_POSTAL_ADDRESSES and settings.DETECT_EUROPEAN_ADDRESSES and _A_DIGIT.search(text) is not None


def find(text: str) -> List[Place]:
    """Start and end of each address in `text`, in order, none over another."""
    if not wanted(text):
        return []
    lowered = _lower(text)
    places = [place for parts, read in _READERS if any(part in lowered for part in parts) for place in read(text, lowered)]
    places += _before_a_town(text, sorted(places))
    if _FIELD.get() and (whole := _named(text)) is not None:
        places.append(whole)
    found: List[Place] = []
    for start, end in sorted(places):
        if found and start < found[-1][1]:
            found[-1] = (found[-1][0], max(found[-1][1], end))
        else:
            found.append((start, end))
    return found


def lines(text: str, start: int, end: int) -> Iterator[Place]:
    """The part of the address text[start:end] on each of its lines. Each is a value of its own: a model that
    writes the address into a file writes the line break as "\\n", or starts the next line with the "+" of a patch,
    and a stand-in with a line break in it was not found there."""
    for line in [*_BREAKS.finditer(text, start, end), None]:
        stop = end if line is None else line.start()
        last = len(text[start:stop].rstrip(" ,")) + start
        if last > start:
            yield start, last
        if line is not None:
            start = line.end()


_A_FLAT = re.compile(rf"{_UNIT}|[ ](?i:apt|unit|suite|ste|floor|fl|bldg|room|rm)?\.?[ ]?#?[ ]?\w{{1,6}}")


def is_a_flat(line: str) -> bool:
    """Whether a line of an address has only the flat, the floor or the building."""
    return _A_FLAT.fullmatch(" " + line) is not None


# --- Stand-ins ---------------------------------------------------------------------------------------------------------

# Streets named after trees and birds, and large towns: they say nothing about the address they stand for. ASCII only,
# so that a stand-in reads the same in JSON that escapes other letters.
_STREETS = {
    "de": ("{}weg {{}}", "Ahorn Amsel Astern Birken Buchen Dahlien Drossel Erlen Eschen Fichten Finken Flieder Ginster Holunder "
           "Kiefern Linden Meisen Nelken Schlehen Staren Tannen Tulpen Ulmen Weiden Zeisig"),
    "fr": ("{{}} rue des {}", "Acacias Alouettes Bouleaux Cerisiers Charmes Fauvettes Glycines Hirondelles Iris Jonquilles Lilas "
           "Merles Mimosas Noisetiers Ormes Peupliers Platanes Pommiers Sapins Saules Tilleuls Violettes"),
    "it": ("Via dei {} {{}}", "Castagni Cedri Ciliegi Cipressi Faggi Frassini Gelsi Larici Lecci Mandorli Meli Mirti "
           "Noci Peri Pini Rovi Pioppi Platani Salici Tigli"),
    "es": ("Calle del {} {{}}", "Abedul Almendro Cedro Cerezo Enebro Fresno Laurel Limonero Naranjo Nogal Olivo Olmo Pino Roble "
           "Sauce Tejo Tilo Granado Manzano Ciruelo"),
    "nl": ("{}laan {{}}", "Berken Beuken Dennen Eiken Elzen Esdoorn Essen Hulst Iepen Kastanje Liguster Linden Lijster Meidoorn "
           "Merel Populieren Sparren Vinken Wilgen Zwaluw"),
    "pl": ("ul. {} {{}}", "Akacjowa Brzozowa Bukowa Grabowa Jagodowa Jaworowa Jesionowa Kasztanowa Klonowa Kwiatowa Lipowa Makowa "
           "Malinowa Modrzewiowa Olchowa Sosnowa Topolowa Wierzbowa Wrzosowa"),
}
_TOWNS = {
    "de": "Hamburg Bremen Hannover Leipzig Dresden Stuttgart Mannheim Kassel Augsburg Bonn",
    "fr": "Lyon Nantes Bordeaux Lille Rennes Dijon Angers Limoges Metz Reims",
    "it": "Torino Genova Bologna Firenze Verona Padova Parma Modena Bari Perugia",
    "es": "Valencia Sevilla Zaragoza Bilbao Murcia Granada Valladolid Burgos Salamanca Toledo",
    "nl": "Utrecht Eindhoven Groningen Breda Arnhem Haarlem Enschede Zwolle Leiden Delft",
    "pl": "Warszawa Lublin Katowice Szczecin Bydgoszcz Radom Opole Kielce Olsztyn Gdynia",
}
_ENDS_IN_A_TOWN = re.compile(
    rf"(?P<between>{_BEFORE_A_POSTCODE}){_COUNTRY}(?P<postcode>\d{{2}}-\d{{3}}|[1-9]\d{{3}}[ ]?[A-Za-z]{{2}}(?![a-z])|\d{{4,5}})[ ]{{0,2}}(?P<town>\D*)"
    r"(?:\d{1,2})?\Z"
)
# A line with only a postcode and a town says its country by its form, or by the town or the words of its name.
_ONLY_A_TOWN = re.compile(
    rf"{_COUNTRY}(?P<postcode>\d{{2}}-\d{{3}}|[1-9]\d{{3}}[ ]?[A-Za-z]{{2}}(?![a-z])|\d{{4,5}})(?P<space>[ ]{{0,2}})(?P<town>\D*)(?:\d{{1,2}})?\Z"
)
_ONLY_A_US_TOWN = re.compile(r"[A-Z][A-Za-z .'-]{1,40}(?P<comma>,?)[ ]{1,2}[A-Z]{2}(?P<space>[ ]{1,2})?(?P<zip>(?(space)\d{5}(?:-\d{4})?))\Z")
_US_TOWNS = (
    "Columbus OH,Denver CO,Tucson AZ,Omaha NE,Tulsa OK,Boise ID,Madison WI,Tampa FL,Raleigh NC,Portland OR,Memphis TN,Albany NY,Mobile AL,"
    "Topeka KS,Helena MT"
)
_TOWNS_OF = {
    "fr": re.compile(r"(?:paris|marseille|lyon|toulouse|nice|nantes|montpellier|strasbourg|bordeaux|lille|rennes|reims|toulon|grenoble|dijon|"
                     r"angers|n\u00eemes|tours|metz|brest|rouen|nancy|orl\u00e9ans|caen|le|la|les|saint|sainte)(?![^\W_])|.*(?:cedex|[ -](?:sur|en|l\u00e8s)[ -])"),
    "it": re.compile(r"(?:roma|milano|napoli|torino|palermo|genova|bologna|firenze|bari|catania|venezia|verona|messina|padova|trieste|brescia|"
                     r"parma|modena|reggio|perugia|livorno|rimini|bergamo)(?![^\W_])"),
    "es": re.compile(r"(?:madrid|barcelona|valencia|sevilla|zaragoza|m\u00e1laga|murcia|palma|bilbao|alicante|c\u00f3rdoba|valladolid|vigo|"
                     r"gij\u00f3n|granada|el|los|las|san|santa|santiago)(?![^\W_])"),
}
_US_FORM = re.compile(r"(?i:p\.?[ ]?o\.?[ ]?box|post[ ]office)|.*(?:[ ][A-Z]{2}[ ]{1,2}\d{5}(?:-\d{4})?|,[ ][A-Z]{2})\Z", re.DOTALL)
_DUTCH_TYPE = re.compile(r"(?:straat|laan|gracht|plein|kade|singel|steeg|dreef|boulevard)(?!\w)")


def _country(street: str, postcode: str) -> str:
    lowered = _lower(street)
    if lowered[:1].isdigit():
        return "fr" if _FR_ANCHOR.search(lowered) is not None or postcode else ""
    typed = _TYPE_THEN_NAME.match(lowered)
    if typed is not None:
        return str(typed.lastgroup)[:2]
    if "-" in postcode:
        return "pl"
    return "nl" if postcode[-1:].isalpha() or _DUTCH_TYPE.search(lowered) is not None else "de"


def stand_in(original: str, seed: int) -> Optional[str]:
    """Another address of the same country, with a postcode and a town when `original` has them, and what stands
    between the two as it is there: a line break stays one. None for an address in the US form."""
    if (us_town := _ONLY_A_US_TOWN.match(original)) is not None:
        rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
        words = set(re.findall(r"\w+", original.casefold()))
        town, state = rng.choice([one.split() for one in _US_TOWNS.split(",") if not words & set(one.casefold().split())])
        code = "".join(rng.choice("123456789") if character.isdigit() else character for character in us_town["zip"])
        return f"{town}{us_town['comma']} {state}{us_town['space'] or ''}{code}"
    if _US_FORM.match(original) is not None:
        return None
    if (alone := _ONLY_A_TOWN.match(original)) is not None:
        name = alone["town"].lower()
        country = "pl" if "-" in alone["postcode"] else "nl" if alone["postcode"][-1:].isalpha() else ""
        country = country or next((one for one, towns in _TOWNS_OF.items() if towns.match(name)), "de")
        rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
        return _town(rng, country, alone["postcode"], alone["space"] if name.strip() else None, original.casefold())
    end = _ENDS_IN_A_TOWN.search(original)
    street = original[: end.start()] if end is not None else original
    postcode = end["postcode"] if end is not None else ""
    country = _country(street, postcode)
    if not country:
        return None
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    known = original.casefold()
    form, names = _STREETS[country]
    name = rng.choice([one for one in names.split() if one.casefold() not in known])
    house = str(rng.randrange(1, 200))
    while house in re.findall(r"\d+", street):
        house = str(rng.randrange(1, 200))
    made = form.format(name).format(house)
    if end is None:
        return made
    return made + end["between"] + _town(rng, country, postcode, " " if end["town"].strip() else None, known)


def _town(rng: random.Random, country: str, postcode: str, space: Optional[str], known: str) -> str:
    """Another postcode of the form of `postcode`, and with `space` another town after it."""
    digits = "".join(rng.choice("123456789" if character.isdigit() else character) for character in postcode)
    others = [letter for letter in "ABCDEGHJKLMNPRSTVWXZ" if letter not in postcode.upper()]
    digits = re.sub("[A-Za-z]", lambda _: rng.choice(others), digits)
    town = rng.choice([one for one in _TOWNS[country].split() if one.casefold() not in known])
    return digits if space is None else f"{digits}{space}{town}"
