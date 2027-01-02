"""The same value in another layout.

A model writes a value as the page needs it. "415-555-0132" becomes `tel:+14155550132` in a link and
"(415) 555-0132" beside it, an IBAN gets or loses its groups of four, an e-mail address is written in
capitals or as "name%40example.com", a git hash with its first seven characters. The model does that with a stand-in too, and a stand-in that is not
recognised is somebody else's number in the caller's text.

`OtherLayouts` holds pairs of values, (from, to). In a text it finds each "from" by all of its digits or
letters, whatever stands between them, and writes the "to" in the layout that it found: the separators and
the brackets stay where they are. A value that only contains or resembles a "from" is not found. The vault
uses it both ways: to put the caller's values back, and to give a value that the caller sends in a second
layout the stand-in it has, in that layout.
"""

from __future__ import annotations

import bisect
import re
import unicodedata
from itertools import islice
from typing import Callable, Dict, Iterator, List, Mapping, NamedTuple, Optional, Set, Tuple
from urllib.parse import quote

# What can stand between two digits of a number: blanks, hyphens, points, slashes and brackets.
_BETWEEN = r"[ \u00a0\u202f\u2010\u2011\u2013.\-/()]{0,3}"
_MIN_DIGITS = 7
# A number shorter than this is found only where no other number stands beside it.
_LONG_ENOUGH = 10
_MAX_DIGITS = 24
_NUMBER = re.compile(rf"[0-9](?:{_BETWEEN}[0-9]){{{_MIN_DIGITS - 1},}}")
_NUMBER_AT_THE_END = re.compile(rf"[0-9](?:{_BETWEEN}[0-9]){{0,40}}{_BETWEEN}\Z")
_IS_NUMBER = re.compile(r"\+?[0-9(][0-9 \u00a0\u202f\u2010\u2011\u2013.\-/()_:]*")
_IP_ADDRESS = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}")
# An account or a VAT number: two letters for the country first. And the types that have one.
_TYPES_WITH_LETTERS = ("IBAN", "VAT_NUMBER")
_WITH_LETTERS = re.compile(r"[A-Za-z]{2}[ .\-]?[0-9A-Za-z](?:[ \u00a0.\-]?[0-9A-Za-z]){6,40}")
_NOT_IN_IT = re.compile(r"[ \u00a0.\-]")
_STARTS_WITH_LETTERS = re.compile(r"(?<![0-9A-Za-z_])[A-Za-z]{2}(?=[ .\-]?[0-9A-Za-z])")
_NEXT = re.compile(r"[ \u00a0.\-]?([0-9A-Za-z])")
# An e-mail address, with its "@" written as in a URL, and a backslash before a sign as in a pattern.
_AT = re.compile(r"@|%40")
_BACKSLASHES = re.compile(r"\\{0,16}\Z")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]{1,100}@[A-Za-z0-9.\-]{1,100}\.[A-Za-z]{2,}")
_LOCAL = re.compile(r"[A-Za-z0-9._%+\-\\]{1,100}\Z")
_DOMAIN = re.compile(r"[A-Za-z0-9.\-\\]{1,120}")
_EMAIL_AT_THE_END = re.compile(r"[A-Za-z0-9._%+\-\\]{0,100}(?:@[A-Za-z0-9.\-\\]{0,120})?\Z")
_ESCAPED_SIGN = re.compile(r"\\{1,16}(?=[.@+\-])")
# A hash that is hex digits, and the first of them: git shows seven or more.
_HASH = re.compile(r"[0-9a-f]{32,64}")
_SHORT_HASH = re.compile(r"[0-9a-f]{7,63}")
_WORD_IN_EMAIL = re.compile(r"(?<![0-9A-Za-z_])(?=[0-9A-Za-z_])|(?<=%[0-9A-Fa-f]{2})")

# Country codes (ITU-T E.164).
COUNTRY_CODE = re.compile(
    r"[17]|2[07]|3[0-469]|4[013-9]|5[1-8]|6[0-6]|8[1246]|9[0-58]|(?:2[1-69]|3[578]|42|5[09]|6[7-9]|8[0578]|9[679])[0-9]"
)
# Those whose numbers get a 0 in front inside the country.
_ZERO_AT_HOME = frozenset(
    "20 27 31 32 33 40 41 43 44 46 49 51 54 58 60 61 62 63 64 66 81 82 84 90 91 92 93 94 95 98 212 213 234 254 255 256 "
    "353 355 358 359 380 381 385 386 387 389 421 880 886 961 962 964 966 971 972 977 994 995 998".split()
)
_US_NUMBER = re.compile(r"[2-9][0-9]{2}[2-9][0-9]{6}")

# How a phone number is written without its extension, and how many digits its country code has with "00" (vault._phone_form).
PhoneForm = Callable[[str], Optional[Tuple[str, int]]]


class Found(NamedTuple):
    start: int
    end: int
    source: str  # the "from" that it is
    written: str  # the "to", in the layout of the text


class _Number(NamedTuple):
    source: str
    target: str  # the digits to write
    national: bool = False  # only right after a country code


class _Sorted:
    """Keys, and whether a text is the start of one."""

    def __init__(self) -> None:
        self.keys: List[str] = []
        self._new: List[str] = []

    def add(self, key: str) -> None:
        self._new.append(key)

    def has_start(self, text: str) -> bool:
        at = self._place(text)
        return at < len(self.keys) and self.keys[at].startswith(text)

    def only_one(self, text: str) -> Optional[str]:
        """The key that is longer than `text` and starts with it, when there is one and no other."""
        at = self._place(text)
        found = [key for key in self.keys[at : at + 2] if key.startswith(text)]
        return found[0] if len(found) == 1 and found[0] != text else None

    def _place(self, text: str) -> int:
        if len(self._new) < 20:
            for key in self._new:
                bisect.insort(self.keys, key)
        else:
            self.keys = sorted([*self.keys, *self._new])
        self._new = []
        return bisect.bisect_left(self.keys, text)


def _digits(text: str) -> str:
    return re.sub(r"[^0-9]", "", text)


def _is_word_char(character: str, side: int = 0) -> bool:
    """Whether a value cannot stand next to this character. `side` is the end of it that touches the value:
    -1 before the value, 0 after it. "" at an end of the text."""
    touching = unicodedata.normalize("NFKC", character)[side:][:1]
    return touching.isascii() and (touching.isalnum() or touching == "_")


EscapeEndsAt = Callable[[str, int], bool]


class ShortHashes:
    """Hashes, and where a text has the first characters of one. Those of two hashes are not found."""

    def __init__(self, escape_ends_at: EscapeEndsAt) -> None:
        self._escape_ends_at = escape_ends_at
        self._hashes: Set[str] = set()
        self._sorted = _Sorted()

    def __bool__(self) -> bool:
        return bool(self._hashes)

    def add(self, value: str) -> None:
        if value not in self._hashes:
            self._hashes.add(value)
            self._sorted.add(value)

    def whole(self, short: str) -> Optional[str]:
        return self._sorted.only_one(short) if _SHORT_HASH.fullmatch(short) else None

    def find(self, text: str, first: int = 0) -> Iterator[Tuple[int, int, str]]:
        """(start, end, the whole hash) of each, in order."""
        for run in _SHORT_HASH.finditer(text, first) if self._hashes else ():
            start, end = run.span()
            if _is_word_char(text[end : end + 1]):
                continue
            if _is_word_char(text[start - 1 : start], -1) and not self._escape_ends_at(text, start):
                continue
            if whole := self._sorted.only_one(run[0]):
                yield start, end, whole


def is_hash(value: str) -> bool:
    return _HASH.fullmatch(value) is not None


class OtherLayouts:
    """Pairs of values. Not safe for threads: the vault has a lock."""

    def __init__(self, phone_form: PhoneForm, escape_ends_at: EscapeEndsAt, to_stand_ins: bool = False) -> None:
        self._phone_form = phone_form
        self._escape_ends_at = escape_ends_at
        self._to_stand_ins = to_stand_ins
        self._pairs: Optional[Dict[str, str]] = None
        self._read = 0
        self._clear()

    def _clear(self) -> None:
        self._read = 0
        # By the digits of the "from". None for digits that stand for two values.
        self._numbers: Dict[str, Optional[_Number]] = {}
        self._lengths: List[int] = []  # of those digits, longest first
        self._with_letters: Dict[str, Tuple[str, str]] = {}
        self._emails: Dict[str, Tuple[str, str]] = {}
        self._domains: Set[str] = set()
        self._hashes: Dict[str, str] = {}
        self._short_hashes = ShortHashes(self._escape_ends_at)
        self._starts = {"number": _Sorted(), "letters": _Sorted(), "email": _Sorted()}

    def read(self, pairs: Dict[str, str], types: Mapping[str, str]) -> "OtherLayouts":
        """Holds `pairs`, which only grows. `types` has the type of each "from" or "to" that is a stand-in."""
        if pairs is not self._pairs or len(pairs) < self._read:
            self._clear()
            self._pairs = pairs
        if len(pairs) > self._read:
            # A dict keeps its order: the new ones are last.
            for source, target in reversed(list(islice(reversed(pairs.items()), len(pairs) - self._read))):
                self._add(source, target, types.get(source) or types.get(target) or "")
            self._read = len(pairs)
        return self

    def __bool__(self) -> bool:
        return bool(self._numbers or self._with_letters or self._emails or self._hashes)

    def _add(self, source: str, target: str, entity_type: str) -> None:
        if source[:1] == "[":
            return
        source_form, target_form = (re.sub(r"\A(?:\\(?:[bfnrt]|u[0-9A-Fa-f]{4}))+", "", value) for value in (source, target))
        if is_hash(source):
            if is_hash(target) and len(source) == len(target):
                self._hashes[source] = target
                self._short_hashes.add(source)
        elif _EMAIL.fullmatch(source_form):
            if _EMAIL.fullmatch(target_form):
                self._emails.setdefault(source_form.lower(), (source, target_form))
                self._starts["email"].add(source_form.lower())
                self._domains.add(source_form.lower().rpartition("@")[2])
        elif entity_type in _TYPES_WITH_LETTERS and _WITH_LETTERS.fullmatch(source_form):
            key, letters = (_NOT_IN_IT.sub("", value).upper() for value in (source_form, target_form))
            if len(letters) >= len(key):
                self._with_letters.setdefault(key, (source, target_form))
                self._starts["letters"].add(key)
        elif source_form[:1] in "+(0123456789" and not _IP_ADDRESS.fullmatch(source_form):
            self._add_number(source, source_form, target_form, entity_type)

    def _add_number(self, source: str, source_form: str, target_form: str, entity_type: str) -> None:
        phones = [self._phone_form(form) for form in (source_form, target_form)] if entity_type == "PHONE" else [None, None]
        source_form, target_form = (phone[0] if phone else form for phone, form in zip(phones, (source_form, target_form)))
        if not _IS_NUMBER.fullmatch(source_form) or not _IS_NUMBER.fullmatch(target_form):
            return
        digits, real = _digits(source_form), _digits(target_form)
        if not _MIN_DIGITS <= len(digits) <= _MAX_DIGITS or (len(digits) != len(real) and entity_type != "CREDIT_CARD"):
            return

        def key(written: str, target: str, national: bool = False) -> None:
            number = _Number(source, target, national)
            held = self._numbers.get(written, number)
            same = held is not None and held.target == target
            self._numbers[written] = (number if held is None or not same else held) if same else None
            self._starts["number"].add(written)
            if len(written) not in self._lengths:
                self._lengths = sorted([*self._lengths, len(written)], reverse=True)

        key(digits, real)
        if phones[0] is None or phones[1] is None:
            return
        code, real_code = phones[0][1], phones[1][1]
        if code and real_code:
            zeros = 2 if source_form[0] != "+" and digits[:2] == "00" else 0
            country, real_country = digits[zeros:code], real[zeros:real_code]
            number, real_number = digits[code:], real[real_code:]
            if number[:1] == "0" == real_number[:1]:  # "+44 (0)20 ..."
                number, real_number = number[1:], real_number[1:]
            if len(number) < _MIN_DIGITS:
                return
            # A made-up number keeps the 0 that the caller wrote, whatever its country.
            zero = "0" if self._to_stand_ins or real_country in _ZERO_AT_HOME else ""
            for before, real_before in (
                (country, real_country),
                ("00" + country, "00" + real_country),
                (country + "0", real_country + "0"),
                ("0", zero),
                ("", ""),
            ):
                if before + number != digits:
                    key(before + number, real_before + real_number)
        elif not code and not real_code:
            if _US_NUMBER.fullmatch(digits) and _US_NUMBER.fullmatch(real):
                key("1" + digits, "1" + real)
                key("001" + digits, "001" + real)
            elif digits[0] == "0" == real[0] and len(digits) > _MIN_DIGITS:
                key(digits[1:], real[1:], True)

    # --- finding them -----------------------------------------------------------------------------

    def find(self, text: str, first: int = 0) -> List[Found]:
        """The values in `text` that start at `first` or after it, in order, none over another."""
        begin = max(0, first - 16)  # a country code can stand before `first`
        found = [
            *(self._find_numbers(text, begin) if self._numbers else ()),
            *(self._find_with_letters(text, begin) if self._with_letters else ()),
            *(self._find_emails(text, begin) if self._emails else ()),
            *(Found(at, end, whole, self._hashes[whole][: end - at]) for at, end, whole in self._short_hashes.find(text, first)),
        ]
        kept: List[Found] = []
        for one in sorted(found, key=lambda each: (each.start, -each.end)):
            if one.start >= first and (not kept or one.start >= kept[-1].end):
                kept.append(one)
        return kept

    def found(self, written: str, spelled: Callable[[str], str] = str) -> Optional[Found]:
        """The value that `find` found as `written`. `spelled` gives the value as the text spells it."""
        if sign := re.search(r"\\{0,16}(?:@|%40)", written):
            pair = self._emails.get(_plain_email(written))
            return Found(0, len(written), pair[0], _email_in_layout(written, sign[0], spelled(pair[1]))) if pair else None
        if written not in self._numbers and (whole := self._short_hashes.whole(written)):
            return Found(0, len(written), whole, self._hashes[whole][: len(written)])
        if written[:1].isalpha():
            pair = self._with_letters.get(_NOT_IN_IT.sub("", written).upper())
            return Found(0, len(written), pair[0], _letters_in_layout(written, pair[1])) if pair else None
        number = self._numbers.get(_digits(written))
        return Found(0, len(written), number.source, _in_layout(written, number.target)) if number else None

    def whole(self, text: str) -> Optional[Found]:
        """The value that `text` is, in another layout."""
        text_form = re.sub(r"\A(?:\\(?:[bfnrt]|u[0-9A-Fa-f]{4}))+", "", text)
        found = self.find(text_form)
        if len(found) != 1 or found[0].source == text:
            return None
        before, after = text_form[: found[0].start], text_form[found[0].end :]
        if before not in ("", "+", "(", "+(") or after:
            return None
        return found[0]._replace(written=before + found[0].written)

    def _find_numbers(self, text: str, begin: int) -> Iterator[Found]:
        for run in _NUMBER.finditer(text, begin):
            at = [index for index in range(run.start(), run.end()) if text[index] in "0123456789"]
            digits = "".join([text[index] for index in at])
            count = len(at)
            code = self._country_code(text, run.start(), digits)
            done = 0
            for start in range(count - _MIN_DIGITS + 1):
                in_a_group = start and at[start - 1] + 1 == at[start]
                if start < done or (in_a_group and start != code):
                    continue
                for length in self._lengths:
                    end = start + length
                    if end > count or (end < count and at[end - 1] + 1 == at[end]):
                        continue
                    number = self._numbers.get(digits[start:end])
                    if number is None or not self._stands_alone(text, at, start, end, code, number):
                        continue
                    written = _in_layout(text[at[start] : at[end - 1] + 1], number.target)
                    yield Found(at[start], at[end - 1] + 1, number.source, written)
                    done = end
                    break

    @staticmethod
    def _country_code(text: str, start: int, digits: str) -> int:
        """How many digits of the number at `start` are its country code, with "00"."""
        zeros = 0 if text[start - 1 : start] == "+" else 2 if digits[:2] == "00" else None
        code = COUNTRY_CODE.match(digits, zeros) if zeros is not None else None
        return code.end() if code else 0

    def _stands_alone(self, text: str, at: List[int], start: int, end: int, code: int, number: _Number) -> bool:
        """Whether the digits from `start` to `end` of those at `at` are a number of their own."""
        long_enough = end - start >= _LONG_ENOUGH
        if start and start == code:
            pass
        elif number.national:
            return False
        elif start:
            if not long_enough or " " not in text[at[start - 1] + 1 : at[start]]:
                return False
        elif _is_word_char(text[at[0] - 1 : at[0]], -1) and not self._escape_ends_at(text, at[0]):
            return False
        if end < len(at):
            return long_enough and " " in text[at[end - 1] + 1 : at[end]]
        return not _is_word_char(text[at[-1] + 1 : at[-1] + 2])

    def _find_with_letters(self, text: str, begin: int) -> Iterator[Found]:
        starts = self._starts["letters"]
        for two in _STARTS_WITH_LETTERS.finditer(text, begin):
            key, end = two[0].upper(), two.end()
            while starts.has_start(key):
                after = text[end : end + 1]
                if key in self._with_letters and not _is_word_char(after):
                    source, target = self._with_letters[key]
                    yield Found(two.start(), end, source, _letters_in_layout(text[two.start() : end], target))
                    break
                following = _NEXT.match(text, end)
                if following is None:
                    break
                key, end = key + following[1].upper(), following.end()

    def _find_emails(self, text: str, begin: int) -> Iterator[Found]:
        for sign in _AT.finditer(text, begin):
            before = _BACKSLASHES.search(text, max(begin, sign.start() - 16), sign.start())
            at = before.start() if before else sign.start()
            local = _LOCAL.search(text, max(begin, at - 100), at)
            domain = _DOMAIN.match(text, sign.end())
            if local is None or domain is None:
                continue
            ends = [sign.end() + part.end() for part in re.finditer(r"[0-9A-Za-z](?![0-9A-Za-z_])", domain[0])]
            ends = [
                end for end in ends if _plain_email(text[sign.end() : end]) in self._domains and not _is_word_char(text[end : end + 1])
            ]
            if not ends:
                continue
            starts = [local.start() + part.start() for part in _WORD_IN_EMAIL.finditer(local[0])]
            held = next(
                (
                    (start, end, pair)
                    for start in starts
                    if start < at and (start > local.start() or not _is_word_char(text[start - 1 : start], -1) or self._escape_ends_at(text, start))
                    for end in reversed(ends)
                    if (pair := self._emails.get(_plain_email(text[start:end])))
                ),
                None,
            )
            if held:
                start, end, (source, target) = held
                yield Found(start, end, source, _email_in_layout(text[start:end], text[at : sign.end()], target))

    # --- a stream ---------------------------------------------------------------------------------

    def hold(self, text: str) -> int:
        """Characters at the end of `text` that may be a value whose rest has not arrived, or one that
        what comes next could make a part of something longer."""
        tail = text[-240:]
        holds = [0]
        if self._numbers and (run := _NUMBER_AT_THE_END.search(tail[-96:])):
            offset = len(tail) - len(tail[-96:])
            at = [index for index in range(run.start() + offset, len(tail)) if tail[index] in "0123456789"]
            digits = "".join([tail[index] for index in at])
            code = self._country_code(tail, at[0], digits)
            # A country code is held with what follows it: the rest could not be read without it.
            plus = tail[at[0] - 1 : at[0]] == "+"
            opens = plus or digits == "0" or digits[:2] == "00"
            if opens and (len(digits) <= code or (not code and len(digits) <= 4)):
                holds.append(len(tail) - at[0] + plus)
            for start in range(max(0, len(at) - _MAX_DIGITS), len(at)):
                if (not start or at[start - 1] + 1 != at[start] or start == code) and self._starts["number"].has_start(digits[start:]):
                    holds.append(len(tail) - at[0] + plus if code and start <= code else len(tail) - at[start])
                    break
        elif self._numbers and tail[-1:] == "+":
            holds.append(1)
        if self._with_letters:
            end = tail.rstrip(" \u00a0.-")
            for start in re.finditer(r"(?<![0-9A-Za-z_])(?=[0-9A-Za-z])", tail[-96:]):
                at_start = start.start() + len(tail) - len(tail[-96:])
                if len(end) >= len(tail) - 1 and self._starts["letters"].has_start(_NOT_IN_IT.sub("", tail[at_start:]).upper()):
                    holds.append(len(tail) - at_start)
                    break
        if self._emails and (written := _EMAIL_AT_THE_END.search(tail)):
            for start in _WORD_IN_EMAIL.finditer(written[0]):
                rest = re.sub(r"(?:\\{1,16}|%4?)\Z", "", written[0][start.start() :])
                if rest and self._starts["email"].has_start(_plain_email(rest)):
                    holds.append(len(written[0]) - start.start())
                    break
        return max(holds)


def _in_layout(written: str, digits: str) -> str:
    """`digits` with the separators that `written` has."""
    count = len(_digits(written))
    if len(digits) == count - 1 and written[0] == "0":  # a country whose numbers have no 0 in front
        written = written[1:].lstrip(" \u00a0\u202f\u2010\u2011\u2013.-/()")
    elif len(digits) != count:  # a card: made-up ones can be shorter
        separator = re.search(r"[^0-9]", written)
        groups = [digits[:4], digits[4:10], digits[10:]] if len(digits) == 15 else re.findall("[0-9]{1,4}", digits)
        return separator[0].join(groups) if separator else digits
    left = iter(digits)
    return re.sub(r"[0-9]", lambda _: next(left), written)


def _letters_in_layout(written: str, target: str) -> str:
    """`target` with the separators of `written`, and in small letters where that has no capital."""
    compact = _NOT_IN_IT.sub("", target)
    compact = compact.lower() if written.lower() == written else compact.upper()
    left = iter(compact)
    start = "".join([next(left) if character.isalnum() else character for character in written])
    after = "".join(left)
    return start + (" " + after if after and start != _NOT_IN_IT.sub("", start) else after)


def _plain_email(written: str) -> str:
    return _ESCAPED_SIGN.sub("", written.replace("%40", "@")).lower()


def _email_in_layout(written: str, sign: str, target: str) -> str:
    """`target` in the capitals and with the signs of `written`, whose "@" is `sign`."""
    plain = _ESCAPED_SIGN.sub("", written.replace("%40", "@"))
    if plain.upper() == plain != plain.lower():
        target = target.upper()
    elif plain[:1].isupper() and plain[1:] == plain[1:].lower():
        target = target[:1].upper() + target[1:]
    local, _, domain = target.rpartition("@")
    if sign.endswith("%40"):
        return quote(local, safe="") + sign + domain
    if escape := re.search(r"(\\{1,16})[.]", written):
        slashes = escape[1]
        local, domain = (re.sub(r"[.+]", lambda found: slashes + found[0], part) for part in (local, domain))
    return local + sign + domain
