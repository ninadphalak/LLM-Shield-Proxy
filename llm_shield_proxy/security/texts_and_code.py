"""Whether what stands after the name of a secret is a text for people or code, and not the secret.

A language file has `"new_password": "New password"`, a sign-up page `'password' => 'required|min:8'` and
`'password' => Hash::make($request->password)`. Read as secrets, a model can't translate the one or change the
other. A password can be several plain words too, so nothing is left alone for having a space in it. There has
to be a sign that it is no secret:

- it has the word for password in it, in some language, next to other words ("Passwort zur\u00fccksetzen"); for a
  key or a token the word for that ("API token");
- its neighbours are texts: most entries around it are, and none of them, or next to none, is a setting;
- it is a long sentence, with a capital at its start and a full stop, or says what a form says of a field ("is too
  short", "This field is required");
- it is code: a cast, a method of a class, a list of rules for a form.

In doubt it stays a secret. The name of an environment variable ("DB_PASSWORD=") has a secret after it, never a
text."""

from __future__ import annotations

import bisect
import itertools
import re
from typing import Iterable, List, Optional, Tuple

from llm_shield_proxy.engines.confusables import CONFUSABLE_TO_ASCII

Span = Tuple[int, int]
_LOOK_ALIKES = str.maketrans(CONFUSABLE_TO_ASCII)

# The word for a password, or its stem, as people see it in an app. Each one is long or rare enough to be no part of
# another word.
_PASSWORD_STEMS = (
    "password passwd passphrase passcode passwort kennwort passord adgangskod kodeord l\u00f6senord salasana salas\u00f5na wachtwoord "
    "wagwoord contrase\u00f1a contrasenya contrasinal senha palavra-passe parola \u015fifre has\u0142 heslo hesla geslo lozink jelsz slapta\u017eod "
    "parol pasahitz fjal\u00ebkalim lykilor\u00f0 cyfrinair pasfhoc facal-faire contrasign sandi \u043f\u0430\u0440\u043e\u043b \u043b\u043e\u0437\u0438\u043d\u043a \u043d\u0443\u0443\u0446 \u049b\u04b1\u043f\u0438\u044f\u0441\u04e9\u0437 \u03ba\u03c9\u03b4\u03b9\u03ba "
    "\u03c3\u03c5\u03bd\u03b8\u03b7\u03bc\u03b1\u03c4 \u05e1\u05d9\u05e1\u05de \u0645\u0631\u0648\u0631 \u06af\u0630\u0631\u0648\u0627\u0698\u0647 \u067e\u0627\u0633\u0648\u0631\u062f \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u09aa\u09be\u09b8\u0993\u09df\u09be\u09b0\u09cd\u09a1 \u09aa\u09be\u09b8\u0993\u09af\u09bc\u09be\u09b0\u09cd\u09a1 \u0b95\u0b9f\u0bb5\u0bc1\u0b9a\u0bcd\u0b9a\u0bca\u0bb2 \u0c2a\u0c3e\u0c38\u0c4d\u200c\u0c35\u0c30\u0c4d\u0c21 \u0db8\u0dd4\u0dbb\u0db4\u0daf "
    "\u0563\u0561\u0572\u057f\u0576\u0561\u0562\u0561\u057c \u10de\u10d0\u10e0\u10dd\u10da \u30d1\u30b9\u30ef\u30fc\u30c9 \u6697\u8a3c\u756a\u53f7 \u5bc6\u7801 \u5bc6\u78bc \u53e3\u4ee4 \ube44\ubc00\ubc88\ud638 \uc554\ud638 \ud328\uc2a4\uc6cc\ub4dc \u0e23\u0e2b\u0e31\u0e2a\u0e1c\u0e48\u0e32\u0e19 \u1796\u17b6\u1780\u17d2\u1799\u179f\u1798\u17d2\u1784\u17b6\u178f\u17cb \u179b\u17c1\u1781\u179f\u1798\u17d2\u1784\u17b6\u178f\u17cb"
).split()
_PASSWORD_PHRASES = ("\u03ba\u03c9\u03b4\u03b9\u03ba", "mot de passe", "mots de passe", "palabra de paso", "m\u1eadt kh\u1ea9u", "kata sandi", "kata laluan", "\u0ea5\u0eb0\u0eab\u0eb1\u0e94\u0e9c\u0ec8\u0eb2\u0e99", "\u101e\u1005\u1000\u102c\u1038\u101d\u103e\u1000\u103a", "\u1005\u1000\u102c\u1038\u101d\u103e\u1000\u103a", "pass phrase", "phrase secr\u00e8te", "\u0e19\u0e38\u0e17\u0e32\u0e48\u0e07\u0e2a\u0e39\u0e48", "\u0643\u0644\u0645\u0629 \u0627\u0644\u0633\u0631", "\u0631\u0645\u0632 \u0639\u0628\u0648\u0631")
# For a key, a token or a secret. The ones of letters of our alphabet are short, so they have to be a whole word.
_KEY_STEMS = (
    "schl\u00fcssel geheimnis \u043a\u043b\u044e\u0447 \u0442\u043e\u043a\u0435\u043d \u0441\u0435\u043a\u0440\u0435\u0442 \u043a\u043b\u0443\u0447 \u043a\u0459\u0443\u0447 \u03ba\u03bb\u03b5\u03b9\u03b4 \u03bc\u03c5\u03c3\u03c4\u03b9\u03ba \u05de\u05e4\u05ea\u05d7 \u05d0\u05e1\u05d9\u05de\u05d5\u05df \u05d8\u05d5\u05e7\u05df \u0645\u0641\u062a\u0627\u062d \u0631\u0645\u0632 \u06a9\u0644\u06cc\u062f \u062a\u0648\u06a9\u0646 \u0915\u0941\u0902\u091c\u0940 \u091f\u094b\u0915\u0928 "
    "\u30ad\u30fc \u30c8\u30fc\u30af\u30f3 \u30b7\u30fc\u30af\u30ec\u30c3\u30c8 \u79d8\u5bc6 \u5bc6\u94a5 \u5bc6\u9470 \u91d1\u9470 \u91d1\u94a5 \u4ee4\u724c \u6b0a\u6756 \ud1a0\ud070 \ube44\ubc00 \uc2dc\ud06c\ub9bf \u0e04\u0e35\u0e22\u0e4c \u0e42\u0e17\u0e40\u0e04\u0e47\u0e19"
).split()
_KEY_WORDS = frozenset(
    "key keys token tokens secret secrets jeton jetons cl\u00e9 cl\u00e9s clave claves llave chiave chiavi chave chaves sleutel sleutels nyckel nyckeln "
    "n\u00f8kkel n\u00f8kkelen n\u00f8gle n\u00f8glen avain avaimen klucz klucza kl\u00ed\u010d kl\u00ed\u010de k\u013e\u00fa\u010d klju\u010d klju\u010da kulcs raktas rakt\u0105 atsl\u0113ga v\u00f5ti anahtar anahtar\u0131 kh\u00f3a kunci "
    "cheie cheia geheim segreto secreto segredo hemlighet hemmelighet hemmelighed tajn\u00fd tajomstvo tajemstv\u00ed sekret titok gizli rahasia tokeni tokena "
    "tokenu tokent tokenia token-ul tokenul tokens' ficha schlussel geheimschl\u00fcssel".split()
)


def _and_as_folded(stems: Iterable[str]) -> Tuple[str, ...]:
    """`stems`, also as the engine reads them when it takes letters for the Latin ones they look like
    ("\u041f\u0430\u0440\u043e\u043b\u044c" with a Latin "apo" in it)."""
    forms = [form for stem in stems for form in (stem, stem.capitalize(), stem.upper())]
    return tuple(dict.fromkeys(form.lower() for one in forms for form in (one, one.translate(_LOOK_ALIKES))))


# As written in an interface, one word alone: "Kennwort", "Jeton".
_ONE_WORD = frozenset(_and_as_folded({*_KEY_WORDS, *_PASSWORD_STEMS, *_KEY_STEMS, "parole", "parool", "parolni", "has\u0142o", "jelsz\u00f3", "slapta\u017eodis"}))
_PASSWORD_STEMS, _PASSWORD_PHRASES, _KEY_STEMS = map(_and_as_folded, (_PASSWORD_STEMS, _PASSWORD_PHRASES, _KEY_STEMS))

_TAG = re.compile(r"</?[a-zA-Z][^<>]{0,200}>")
# What a program fills in: "{name}", "%{count}", ":attribute", "%s", "%1$s", "{{ x }}", "$t(x)".
_FILLED_IN = re.compile(r"\{\{?[^{}]{0,80}\}?\}|%\{[^{}]{0,80}\}|%(?:\d\$)?[sd@]|(?<![\w:]):[a-z_]{2,40}\b|&[a-z]{2,8};")
_AROUND_A_WORD = ".,:;!?\u2026()[]\"'\u00ab\u00bb\u201e\u201c\u201d\u2018\u2019\u00bf\u00a1\u3002\u3001\uff1f\uff01\uff1a\u060c\u061f\u0964-\u2013\u2014/`*\u200e\u200f\u202b\u202c"
_NO_WORD = re.compile(r"[@#$%^&*_+=|~<>\\{}]")
# The number in a text of Chinese or Japanese ("at least 8 characters"), between two letters of it.
_FEW_DIGITS = re.compile(r"(?<=[^\x00-\x7f])\d{1,3}(?=[^\x00-\x7f])")
_LETTER = re.compile(r"[^\W\d_]")
_END_OF_A_SENTENCE = (".", "?", "!", ":", "\u2026", "\u3002", "\u0964", "\uff1f")


def _words(value: str) -> Optional[List[str]]:
    """The words of `value` in lower case, or None when one of them is no word ("Summer2024", "a#b")."""
    plain = _FILLED_IN.sub(" ", _TAG.sub(" ", value)) if any(sign in value for sign in "<{%:&") else value
    if _written_without_spaces(plain):
        plain = _FEW_DIGITS.sub(" ", plain)
    words = []
    for part in plain.replace("\\n", " ").replace("\\'", "'").replace('\\"', '"').split():
        word = part.strip(_AROUND_A_WORD)
        if not word:
            continue
        if word.isdigit():
            if len(word) > 3:
                return None
        elif any(character.isdigit() for character in word) or _NO_WORD.search(word) is not None:
            return None
        elif "/" in word and "." in word:
            return None  # "os.environ/MY KEY"
        words.append(word.lower())
    return words


_ESCAPED = re.compile(r"\\{1,2}u([0-9a-fA-F]{4})")


def _decoded(value: str) -> str:
    """`value` with the letters that JSON and Java write as an escape: "Ti\\u1ebfng Anh"."""
    return _ESCAPED.sub(lambda escape: chr(int(escape[1], 16)), value) if "\\u" in value else value


# Chinese, Japanese, Thai, Lao, Burmese and Khmer: a text has no spaces between its words.
_NO_SPACES = re.compile("[\u3040-\u30ff\u3400-\u9fff\u0e00-\u0eff\u1000-\u109f\u1780-\u17ff]")


def _written_without_spaces(value: str) -> bool:
    return _NO_SPACES.search(value) is not None


_SMALL_WORDS = frozenset("the a an of for to is are your you this that with must not no or and be if in on by from as at it can".split())


def _names_a_secret(value: str, words: List[str], kind: str) -> bool:
    """Whether the word for a password, or for a key, stands in `value` next to other words."""
    lowered = value.lower()
    if kind == "PASSWORD":
        named = [word for word in words if any(stem in word for stem in _PASSWORD_STEMS)]
        phrase = any(phrase in lowered for phrase in _PASSWORD_PHRASES)
    else:
        named = [word for word in words if word in _KEY_WORDS or word.startswith(("token", "secret")) or any(stem in word for stem in (*_KEY_STEMS, *_PASSWORD_STEMS))]
        phrase = any(phrase in lowered for phrase in _PASSWORD_PHRASES)
    if not named and not phrase:
        return False
    if words[-1].isdigit() or (words[0].isdigit() and len(words) < 4):
        return False  # "password 123"
    if phrase or (named and _written_without_spaces(value)):
        return True
    if value.isascii() and value == lowered and len(words) > 3 and not _SMALL_WORDS.intersection(words):
        return False  # "winter thunder key river", but "the key for the app"
    return len(set(words)) > 1


# What a form or an API says about a field: "is too short", "This field is required", "Must contain a digit".
_ABOUT_A_FIELD = frozenset(
    "required optional missing blank empty invalid valid incorrect wrong short long weak strong expired revoked found match matches equal "
    "character characters chars letter letters digit digits number numbers symbol symbols uppercase lowercase length minimum maximum min max "
    "least most field value input string hash hashed encrypted bcrypt contain contains include must cannot can't".split()
)
_BESIDE_IT = _SMALL_WORDS | frozenset("too has have may should does doesn't isn't don't was been already no only".split())


def _about_a_field(words: List[str]) -> bool:
    """Two such words, or one beside a small word. One alone can be a word of a passphrase."""
    about = _ABOUT_A_FIELD.intersection(words)
    return len(words) > 1 and (len(about) > 1 or (bool(about) and not _BESIDE_IT.isdisjoint({*words} - about)))


def _a_sentence(value: str, words: List[str]) -> bool:
    return len(words) >= 8 and value[:1].isupper() and value.rstrip().endswith(_END_OF_A_SENTENCE)


# An entry of a file: a name, a sign and a value in quotes, or a line with a name and a value without.
_ENTRY = re.compile(
    r"(?:=>|[:=])[ \t]{0,40}(?P<quote>\\{0,3}[\"'])(?P<quoted>(?:(?!(?P=quote))[^\r\n]){1,400})(?P=quote)"
    r"|(?:^|(?<=[\r\n]))[ \t]{0,80}(?:\d{1,6}[\t\u2192])?[ \t]{0,80}[\w.-]{1,100}[ \t]{0,40}[:=][ \t]{0,40}(?P<line>[^\s\"'{\[][^\r\n]{0,400})"
)
_NAME_BEFORE = re.compile(r"[\w.-]{1,60}(?=[\"'\\ \t]{0,8}(?:\Z|[:=]))")
_NEIGHBOURS = 20  # on each side
_A_SETTING = re.compile(r"(?i)[\d.,:x/%-]{1,40}(?:px|ms|s|m|h|d|kb|mb|gb)?|true|false|yes|no|on|off|null|none|nil|(?=\S{1,400}\Z)(?:[^\s\d@/\\_]{0,400}[\d@/\\_]\S{0,400})")


def _reads_as_a_text(value: str) -> int:
    """1 for a text ("Log in", "D\u00e9connexion"), -1 for a setting ("5432", "true", "db.acme.io/x"), 0 for a word."""
    plain = _decoded(value.strip())
    if _A_SETTING.fullmatch(plain):
        return -1
    letters = len(_LETTER.findall(plain[:200]))
    if letters < 2 or 2 * letters < len(plain[:200].replace(" ", "")):
        return 0
    parts = [part for part in plain.split(" ") if part]
    if len(parts) > 1 and all(part[0].isupper() or not part[0].isalpha() for part in parts):
        return 0  # "Ana Lopez", "New York": in a list of people too
    if any(ord(one) > 0x36F and one.isalpha() for one in plain):
        return 1
    return int(len(parts) > 1 and (plain[0].isupper() or not plain[0].isascii()) and not any(sign in plain for sign in "=;{}()$"))


class Texts:
    """The entries of a text, read once, when the first value asks what stands around it."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._starts: Optional[List[int]] = None
        self._names: List[str] = []
        self._texts: List[int] = []
        self._settings: List[int] = []

    def around(self, start: int, least: int = 8) -> bool:
        """Whether the entries next to the one at `start` are texts for people, `least` of them or more."""
        if self._starts is None:
            self._read()
        starts = self._starts or []
        at = bisect.bisect_right(starts, start) - 1
        first, last = max(0, at - _NEIGHBOURS), min(len(starts), at + _NEIGHBOURS + 1)
        texts = self._texts[last] - self._texts[first] - 1  # without the value itself
        settings = self._settings[last] - self._settings[first]
        if texts < least or texts * 2 < last - first - 1 or settings * 8 > texts:
            return False
        names = self._names[first:last]  # "title", "user" and "password" again and again: a list of accounts
        return len(set(names)) * 4 >= len(names) * 3

    def _read(self) -> None:
        kinds = []
        self._starts = []
        for entry in _ENTRY.finditer(self._text):
            self._starts.append(entry.start())
            name = _NAME_BEFORE.search(self._text[max(0, entry.start() - 60) : entry.start()] if entry["quoted"] else entry[0][:100])
            self._names.append(name[0].strip() if name is not None else "")
            kinds.append(_reads_as_a_text(entry["quoted"] or entry["line"]))
        self._texts = [0, *itertools.accumulate(int(kind > 0) for kind in kinds)]
        self._settings = [0, *itertools.accumulate(int(kind < 0) for kind in kinds)]


_A_SIGN = re.compile(r"[\x00-@\[-`{-\x7f]")
_LATIN = re.compile(r"[a-zA-Z]")


def _little_more_than_the_word(one: str, kind: str) -> bool:
    """"\u043f\u0430\u0440\u043e\u043b\u0438", "\u65b0\u5bc6\u7801": the word for it with an ending or one more short word."""
    if _A_SIGN.search(one) or not (one.isupper() or one[1:] == one[1:].lower()):
        return False
    others = () if kind == "PASSWORD" else (*_KEY_WORDS, *_KEY_STEMS)
    stems = [stem for stem in (*_PASSWORD_STEMS, *_PASSWORD_PHRASES, *others) if stem in one.lower()]
    if _written_without_spaces(one):
        return _LATIN.search(one) is None and any(len(one) <= len(stem) + 4 for stem in stems)
    return any(one.lower().startswith(stem) and len(one) <= len(stem) + 2 for stem in stems)


def is_a_text(value: str, kind: str, *, around: Optional[Tuple[Texts, int]] = None) -> bool:
    """Whether `value` is a text for people. `around`: the file it stands in, and where."""
    value = _decoded(value)
    if not _LETTER.search(value):
        return False
    words = _words(value)
    if words is None or not words:
        return False
    one = value.strip(_AROUND_A_WORD + " ")
    if len(words) == 1:
        if value.strip().rstrip(":\u2026\uff1a") == one:  # "Password!" is a password
            if one.isascii() and one[0].isupper() and one.lower() in _ONE_WORD:
                return True
            if not one.isascii() and _little_more_than_the_word(one, kind):
                return True
        # "Benutzerpasswort", "API-Secret" in a language file. "mypassword" alone is a password.
        named = _names_a_secret(one, [*one.lower().split("-"), "", " "], kind)
        return around is not None and (named or not one.isascii()) and around[0].around(around[1], 3 if named else 8)
    if _names_a_secret(value, words, kind) or _a_sentence(value, words) or _about_a_field(words):
        return True
    if around is None or not (one[:1].isupper() or not one[:1].isascii()):
        return False  # "correct horse battery staple"
    if one.isascii() and all(word[:1].isupper() for word in one.split()):
        return False  # "Correct Horse Battery Staple"
    return around[0].around(around[1])


# --- Code ---

# A list of rules for a field of a form: "required|string|min:8|confirmed".
_A_RULE = re.compile(r"[a-z][a-zA-Z_]{1,40}(?::[^|\s]{1,200})?")
_RULES = frozenset(
    "required nullable sometimes string min max between size confirmed same different regex alpha_num alpha_dash filled present bail unique exists "
    "required_if required_with required_without current_password numeric integer array uuid in not_in".split()
)
_STATES = frozenset({"hashed", "encrypted", "nullable", "confirmed", "sometimes"})
_IN_BRACKETS = re.compile(r"[a-z][a-z0-9-]{0,20}\[[a-z-]{1,40}[~|^$*]?=")  # input[name="password"]

_A_COLUMN = re.compile(r"(?i)(?:n?(?:var)?char|character varying|(?:var)?binary|string|text)\(\d{1,6}\)(?: NOT NULL| NULL)?")  # "varchar(255)"


def is_quoted_code(value: str) -> bool:
    """Whether `value`, written in quotes, is a list of rules, a state ("hashed") or a selector of a page."""
    if value in _STATES or _IN_BRACKETS.match(value) or _A_COLUMN.fullmatch(value):
        return True
    parts = value.split("|")
    if not all(_A_RULE.fullmatch(part) for part in parts):
        return False
    known = [part for part in parts if part.split(":")[0] in _RULES]
    return bool(known) and (len(parts) > 1 or ":" in value)


_CAST = re.compile(r"\((?:string|int|integer|bool|boolean|array|float|double|object|binary)\)(?=[ \t]{0,8}[$\w(\\])")
_NAME = r"\$?[A-Za-z_]\w{0,80}"
_OF_A_CLASS = re.compile(rf"\\?{_NAME}(?:\\\w{{1,80}}){{0,8}}::{_NAME}(?P<call>\()?")
_MEMBER = re.compile(rf"[!+]?[ ]?{_NAME}(?:\(\))?(?:->|\?\.){_NAME}")
_OF_THIS = re.compile(rf"!?(?:this|self)\.{_NAME}(?=[,;)}}\s]|$)")
_NOT_OF = re.compile(rf"!{_NAME}(?:\.{_NAME}){{1,6}}(?=[,;)}}\s]|$)")
_RESULT = re.compile(r"(?:[a-z]\w{0,80}\.){2,8}(?:value|result|arn|id|plaintext|secret_string|hex|b64_url|bcrypt_hash|private_key_pem|token|key|password)(?![\w.-])")
_MAKES_IT_ONE = re.compile(r"(?i)(?<![a-z])(?:make(?:_password)?|b?crypt|encrypt\w*|(?:generate_)?password_hash|hash(?:_?password|pw|sync)?|encode(?:password)?)$")
_ARGUMENT = re.compile(r"\([ \t]{0,8}(?P<quote>[\"'])(?P<value>(?:(?!(?P=quote))[^\\\r\n]){3,256})(?P=quote)")


def is_bare_code(text: str, start: int, *, assigned: bool) -> bool:
    """Whether what stands at `start` without quotes is code. `assigned`: a sign of code stands before it ("=>", " = ")."""
    if _CAST.match(text, start):
        return True
    of_a_class = _OF_A_CLASS.match(text, start)
    if of_a_class is not None and (assigned or of_a_class["call"]):
        return True
    return assigned and any(shape.match(text, start) for shape in (_MEMBER, _OF_THIS, _NOT_OF, _RESULT))


def hashed_literal(text: str, start: int) -> Optional[Span]:
    """The password in `Hash::make('Summer2024x')`, which stands at `start`."""
    opening = text.find("(", start, start + 120)
    if opening < 0 or _MAKES_IT_ONE.search(text[start:opening]) is None:
        return None
    argument = _ARGUMENT.match(text, opening)
    return None if argument is None else argument.span("value")


# --- A value where it stands in a text ---

_LABEL_BEFORE = re.compile(r"[\w.-]{1,64}(?=[\"'\\\]) \t]{0,8}(?:=>|[:=])?[\"'\\ \t]{0,8}\Z)")
_A_VARIABLE = re.compile(r"\$\w{1,80}=\Z")


def _assigns(before: str) -> bool:
    """Whether a sign of code stands at the end of `before`: "=>", ":=", " =" or "$name="."""
    before = before.rstrip(" \t")
    return before.endswith(("=>", ":=", " =", "\t=")) or (before.endswith("=") and _A_VARIABLE.search(before) is not None)


def _of_a_command_or_an_environment(before: str) -> bool:
    """--password "Mein Passwort", DB_PASSWORD="Mein Passwort": nothing there is a text."""
    label = _LABEL_BEFORE.search(before)
    if label is None:
        return False
    return label[0].startswith("--") or (label[0] == label[0].upper() and before.rstrip("\"'\\").endswith("="))


def _few_words_with_a_number(value: str) -> bool:
    """"Sunny porch 42": many a password is made like this, so the texts around it say nothing about it."""
    words = _words(_decoded(value))
    return words is not None and 1 < len(words) < 5 and any(word.isdigit() for word in words)


_TO_THE_END_OF_THE_LINE = re.compile(r"[^\r\n\"<>{}]{1,200}")
_QUOTES = ("'", '"', "`")


def what_is_secret(text: str, start: int, end: int, kind: str, texts: Texts) -> Optional[Span]:
    """The part of text[start:end] that is the secret: all of it, the password inside a call, or None when it
    is a text or code. The value was found after the name of a secret."""
    value, before = text[start:end], text[max(0, start - 100) : start]
    around = None if _few_words_with_a_number(value) else (texts, start)
    if before.endswith(_QUOTES):
        if not is_quoted_code(value) and not is_a_text(value, kind, around=around):
            return start, end
    elif is_bare_code(text, start, assigned=_assigns(before)):
        return hashed_literal(text, start)
    elif not is_a_text(value, kind):  # only "Passwort" is read of "reset.password=Passwort zur\u00fccksetzen"
        line = _TO_THE_END_OF_THE_LINE.match(text, start)
        whole = text[start : max(end, line.end() if line else end)]
        if not is_a_text(whole, kind, around=around):
            return start, end
        # "password: Sunshine is the password for the door" can be a note, so the lines around it have to be texts.
        if " " in whole.strip() and not texts.around(start, 3):
            return start, end
    return (start, end) if _of_a_command_or_an_environment(before) else None
