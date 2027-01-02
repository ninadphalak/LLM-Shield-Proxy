"""Passwords written in a sentence ("my password is hunter2X9!") or given to a program on its command
line ("mysql -pS3cret", "curl -u bob:S3cret").

Neither has a label with ":" or "=", so the rule for labels does not see them. In a sentence the place
is not enough: "the password is required" and "password is SHA256-hashed" have the same shape. So the
word must also look like a password: letters with digits, or with signs that no ordinary word has. A
password of letters only ("my password is sunshine") cannot be told from prose and is not found. On a
command line the place is enough, because the program reads nothing but the password there.

Both readers go through the text once, from each word that can start a find, and look at a bounded
number of characters behind it.
"""

import re
from typing import Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple

# Says whether a value is a literal: no variable, template, placeholder, mask or stand-in.
Literal = Callable[[str], bool]

# ---------------------------------------------------------------------------
# In a sentence
# ---------------------------------------------------------------------------

# Read in lower case. German and Dutch write compounds: "WLAN-Passwort", "Routerpasswort", "wifiwachtwoord".
_PASSWORD_WORD = re.compile(
    r"(?P<compound>passwort|kennwort|wachtwoord)|pass(?:word|phrase|code|wd)?|pwd|pw|mot de passe|mdp|contrase(?:\u00f1|n)a|clave|senha|has(?:\u0142|l)o"
)
# In a name, a path, a tag or a flag the word is no word of a sentence: "user_password", "./password", "--password".
_NOT_AFTER = frozenset("_$./@{<")
_PATCH_LINE = re.compile(r"(?:^|[\r\n]|\\n)-$")
_NOT_BEFORE = re.compile(r"[\w(\[-]|\.\w")


def _password_words(lowered: str) -> Iterator[Tuple[int, int]]:
    for word in _PASSWORD_WORD.finditer(lowered):
        start, end = word.span()
        if _NOT_BEFORE.match(lowered, end):
            continue
        before = lowered[start - 1] if start else " "
        if word.group("compound") is None:
            if start > 1 and before in "nrt" and lowered[start - 2] == "\\":
                before = " "  # "\\n" in a string of code
            if before == "-" and _PATCH_LINE.search(lowered, max(0, start - 3), start):
                before = " "  # a line that a patch takes out
            if before.isalnum() or before in _NOT_AFTER or (before == "-" and not lowered[max(0, start - 2) : start - 1].isalpha()):
                continue
            if before == " " and lowered.endswith("getent", 0, start - 1):
                continue  # "getent passwd bob2"
        yield start, end


_SAME_LINE = r"[^\S\r\n]"
# Right after the word: ":", "=", an arrow or the border of a table's cell, and no word between.
_SEPARATOR = re.compile(rf"{_SAME_LINE}{{0,3}}(?:\*\*|__|`|['\"])?{_SAME_LINE}{{0,3}}(?:->|=>|\u2192|[:=|])(?:\*\*|__)?{_SAME_LINE}{{0,8}}(?![=>:/])")
# The password alone on the next line, or the one after, maybe in a code block: "Password:\n\nhunter2X9!". An
# agent's listing has the number of the line before each.
_LINE_START = r"\r?\n(?:[ ]{0,8}\d{1,6}[\t\u2192])?[^\S\r\n]{0,8}"
_NEXT_LINE = re.compile(
    rf":(?:\*\*|__)?{_SAME_LINE}{{0,3}}(?:{_LINE_START}){{1,2}}(?:```\w{{0,12}}{_SAME_LINE}{{0,3}}{_LINE_START})?"
)
_HALF = re.compile(r"\\{1,15}[ux/bf]")
_ALONE = re.compile(rf"{_SAME_LINE}{{0,8}}(?:\r?\n|$)")
# The next word of the sentence. A quote, a backtick and a written escape (\n, \") end it.
_TOKEN = re.compile(r"[^\S\r\n]{1,3}(?:[^\s\"`\\\x01-\x1f]|\\(?![bfnrtux\"'\\/]))+")
_TOKEN_MAX_CHARS = 128
# How many words may stand between "password" and "is": "the password for the wifi in our office is ...".
_MAX_WORDS = 9
_IS = frozenset(
    "is was be are = : -> => \u2192 ist lautet war est \u00e9tait es era \u00e9 \u00e8 jest to".split()
)
_TO = frozenset("to from as auf in zu von en a \u00e0 de para por naar na".split())
_STILL = frozenset(
    "now still just currently again simply jetzt noch nun maintenant toujours ahora todav\u00eda agora nu teraz adesso".split()
)
_ANSWER = re.compile(r"(?i)\?\s{1,3}(?:(?:it|that)(?:['\u2019]s| is)|es ist|c['\u2019]est|es|\u00e8|\u00e9)\s")
_USER_BEFORE = re.compile(r"(?i)(?:user(?:name)?|login|log in|account|benutzer|usuario|utilisateur)\b[^\r\n]{0,50}$")
_SENTENCE_ENDS = (".", "!", ";", "?")
# Before the word: "hunter2X9! is the password", "use hunter2X9! as the admin password".
_BEFORE = re.compile(
    r"(?i)(?P<value>[^\s\"`\\]{6,128}|\"[^\s\"]{6,128}\"|`[^\s`]{6,128}`)"
    r"[ ](?:is|was|as|ist|als|est|comme|es|como|\u00e9|\u00e8)[ ]"
    r"(?:the|my|your|our|his|her|their|a|new|das|mein|dein|le|mon|ton|votre|la|mi|tu|su|a|minha|sua)[ ](?:[\w-]{1,20}[ ]){0,3}$"
)
_BEFORE_MAX_CHARS = 240
_OPENERS = "('\"*_`[\u201c\u201e\u2018\u00ab\u2039\u201a"
_CLOSERS = ".,;:)]}'\"`\u201d\u201c\u2019\u2018\u00bb\u203a"
_TAG_BEHIND = re.compile(r"</|<[a-z]{1,10}(?:[\s/>]|$)")
_TAG = re.compile(r"<(?:b|i|em|strong|code|kbd|tt|span|u|mark)(?:\s[^<>]{0,80})?>")

# Words with a number that name a technique or a product, never a password: "SHA256-hashed",
# "Base64", "WPA2", "Office365", "v2". Read at the start of the word and after "-" or "_".
_TECHNICAL = re.compile(
    r"(?i)(?:^|[-_/+])(?:(?:v|ver|version|sha|md|aes|des|3des|rc|rsa|dsa|ecdsa|ed|hmac|hs|rs|utf|ucs|iso|ansi|ascii|cp|latin|base"
    r"|argon|bcrypt|scrypt|pbkdf|yescrypt|ntlm|ntlmv|oauth|openid|oidc|saml|ssl|sslv|tls|tlsv|https?|ipv|wpa|pkcs|fido|ctap"
    r"|rfc|cve|cwe|win|windows|macos|ios|android|php|python|py|java|jdk|node|nodejs|ubuntu|debian|centos|rhel|postgres"
    r"|postgresql|pg|mysql|mariadb|sql|office|html|css|ecmascript|es|covid|u?int|float|n?varchar|char|boto|psycopg|jinja|angular|typo)"
    r"[-_]?\d{1,5}|x86|x64|x509|x25519|h26[45]|mp[34]|s3|k8s|i18n|l10n|a11y|b2[bc]|c2c|p2p|e2e|u2f|ec2|m365|log4j|web[23]|d365)"
    r"(?:$|[^\dA-Za-z]|[a-z]{1,10}(?:$|[^\dA-Za-z]))"
)
# A thing with a short number: "password field2", "the password for app is user1".
_NUMBERED_THING = re.compile(
    r"(?i)(?:\w{0,20}[._-])?(?:user|admin|app|server|host|field|step|version|section|part|phase|test|page|table|item|key|group|client|db|node|level|line"
    r"|option|rule|policy|type|round|note|example|sample|file|box|input|form|param|arg|value|hash|password|passwd|pass|pwd|secret|token|account|device"
    r"|router|site|project|team|role|slot|entry|case|figure|fig|tab|appendix|chapter|question|answer|attempt|try|reset|screen|stage|env|zone|region)"
    r"[._-]?\d{1,2}"
)
_ENDS_AS_A_FILE = re.compile(
    r"(?i)\.(?:txt|md|ya?ml|json|toml|ini|cfg|conf|env|py|pyc|js|jsx|ts|tsx|java|kt|go|rs|rb|php|cs?|cpp|h|hpp|sh|bash|zsh|ps1|bat|sql|db|log|xml"
    r"|html?|css|scss|csv|xlsx?|docx?|pptx?|pdf|png|jpe?g|gif|svg|zip|gz|tar|7z|rar|pem|key|crt|cer|p12|pfx|jks|kdbx|gpg|asc|com|org|net|io|dev|de|fr|es|it|uk|eu)$"
)
# A number with its unit or its ending: "24h", "8-character", "3rd", "2FA", "12chars", "1Password".
_A_MEASURE = re.compile(
    r"(?i)(?:[a-z]{1,16}-){0,4}\d{1,5}(?:[-\u2013]\d{1,5})?[-\u2013]?(?:st|nd|rd|th|e|er|\u00ba|h|hrs?|hours?|m|mins?|minutes?|s|secs?|seconds?|d|days?|weeks?|months?|years?"
    r"|x|k|kb|mb|gb|bits?|bytes?|chars?|characters?|digits?|letters?|numbers?|words?|symbols?|signs?|times|stellig\w*|zeichen|caract\w*|fa|factor|step|way|party"
    r"|password)(?:-[a-z]+)*"
)
_NAME_IN_CODE = re.compile(
    r"[a-z]{1,32}(?:_[a-z]{1,32}){1,8}\d{1,2}|[A-Z][A-Z0-9]{0,32}(?:_[A-Z0-9]{1,32}){1,8}"
    r"|[\w$]{1,64}(?:\.[A-Za-z_$][\w$]{0,63}){1,8}|[\w.$:-]{0,64}[(\[].{0,128}"
)
_ASSIGNMENT = re.compile(r"[\w.-]{1,40}=")
_MAIL_OR_HOST = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}")
_INNER_SIGN = re.compile(r"[!#$%^&*+=?~@|]")
_DIGIT_IN_WORD = re.compile(r"[A-Za-z]\d+[A-Za-z]")
_CASE_CHANGE = re.compile(r"[a-z](?=[A-Z])|[A-Z](?=[a-z])")
_NO_START = "$<{([%/\\@.-,;:#&|>+=~*"
_BARE_NUMBER = re.compile(r"\d{6,12}")


def looks_like_a_password(value: str, *, sure: bool) -> bool:
    """Whether a word of a sentence can only be a password there. `sure`: the sentence says what
    follows is one ("is", ":"); else ("password X", "password to X") a name with one digit is none."""
    if not 6 <= len(value) <= _TOKEN_MAX_CHARS or "://" in value or value.count("/") > 1:
        return False
    if value[0] in _NO_START and not (value[0] in "$%#&+=~*@" and _mixed(value) and len(value) >= 8):
        return False
    bare = value.rstrip("!?*")
    if sure and _BARE_NUMBER.fullmatch(value):
        return True
    if sum(character.isalpha() for character in value) < 2:
        return False
    if any(shape.fullmatch(bare) for shape in (_A_MEASURE, _NAME_IN_CODE, _MAIL_OR_HOST)):
        return False
    if not sure and _NUMBERED_THING.fullmatch(bare):
        return False
    if (not _INNER_SIGN.search(bare) and _TECHNICAL.search(value)) or _ENDS_AS_A_FILE.search(bare) or _ASSIGNMENT.match(value):
        return False
    digits = sum(character.isdigit() for character in value)
    sign = _INNER_SIGN.search(bare) is not None
    if not digits:
        return sign and _mixed(value) and "'" not in value
    if sure or sign:
        return True
    if digits > 1 or bare != value or _DIGIT_IN_WORD.search(value) is not None or len(_CASE_CHANGE.findall(value)) > 2:
        return True
    return value.islower() and len(value) >= 7


def _mixed(value: str) -> bool:
    return any(character.islower() for character in value) and any(character.isupper() for character in value)


def _bare(text: str, start: int, end: int) -> Tuple[int, int]:
    """text[start:end] without the quotes, brackets, tags and stars around it and the full stop after it."""
    tag = _TAG.match(text, start, end)
    if tag is not None:
        start = tag.end()
    behind = _TAG_BEHIND.search(text, start, end)
    if behind is not None and behind.start() > start:
        end = behind.start()
    while start < end and text[start] in _OPENERS:
        mark = text[start]
        start += 1
        if mark in "*_":
            last = text.rfind(mark, start, end)
            if last > start and not any(character.isalnum() for character in text[last:end]):
                end = last
    while end > start and text[end - 1] in _CLOSERS:
        end -= 1
    return start, end


def _word_at(text: str, at: int) -> Optional[Tuple[int, int]]:
    """The word that starts at `at`, or what stands in the quotes that open there, with no space in it."""
    opening = at
    while opening < len(text) and opening < at + 4 and text[opening] in "*_(<":
        opening += 1
    escapes = opening
    while text.startswith("\\", escapes) and escapes < opening + 4:
        escapes += 1
    mark = text[escapes : escapes + 1]
    if mark and mark in "\"'`":
        start = escapes + 1
        end = start
        while end < len(text) and end - start <= _TOKEN_MAX_CHARS and text[end] != mark:
            if text[end].isspace():
                return None
            end += 1
        if text[end : end + 1] != mark:
            return None
        while escapes > opening and end > start and text[end - 1] == "\\":
            end -= 1
        return start, end
    found = _TOKEN.match(" " + text[at : at + _TOKEN_MAX_CHARS + 2])
    if found is None or found.end() > _TOKEN_MAX_CHARS + 1:
        return None
    return _bare(text, at, at + found.end() - 1)


def in_sentences(text: str, literal: Literal) -> Iterator[Tuple[int, int]]:
    """(start, end) of each password that a sentence names."""
    done = 0
    lowered = text.lower()
    if len(lowered) != len(text):  # a few letters get longer in lower case
        lowered = "".join(character.lower() if len(character.lower()) == 1 else character for character in text)
    for word in _password_words(lowered):
        for start, end, sure in _candidates(text, *word):
            if start < done:
                continue
            value = text[start:end]
            if _HALF.match(text, end):
                break  # the rest is written as "\\u00f6": found in the copy of the text without escapes
            if looks_like_a_password(value, sure=sure) and literal(value):
                yield start, end
                done = end
                break


def _is_one_of_a_list(text: str, start: int, value_start: int, value_end: int) -> bool:
    """Whether letters and digits after "password:" stand in a list ("{user: u, password: password1}"), where
    they are more often a name in code. The rule for labels decides there."""
    before = text[max(0, start - 8) : start].rstrip(" \t\"'")
    return text[value_start:value_end].isalnum() and (before[-1:] in (",", "{") or text[value_end : value_end + 1] in (",", "}"))


def _candidates(text: str, start: int, end: int) -> Iterator[Tuple[int, int, bool]]:
    """The words that can be the password named at text[start:end], and whether the sentence says so."""
    before = _BEFORE.search(text, max(0, start - _BEFORE_MAX_CHARS), start) if text.endswith(" ", 0, start) and not text.startswith("=", end) else None
    if before is not None:
        yield (*_bare(text, *before.span("value")), False)
    below = _NEXT_LINE.match(text, end)
    if below is not None:
        found = _word_at(text, below.end())
        if found is not None and _ALONE.match(text, found[1]):
            yield (*found, True)
        return
    separator = _SEPARATOR.match(text, end)
    if separator is not None:
        label = text[start : start + 2].lower() in ("pa", "pw")
        if label and (separator.group(0)[-1:] == ":" or "=" in separator.group(0)):
            return  # the rule for labels reads "password=..." and "password:...", and knows a variable from a value
        found = _word_at(text, separator.end())
        if found is not None and not (label and _is_one_of_a_list(text, start, *found)):
            yield (*found, True)
        return
    at, said = end, False
    first = True
    if text.startswith("?", at):  # "what's the password? it's hunter2X9!"
        answer = _ANSWER.match(text, at)
        if answer is not None:
            found = _word_at(text, answer.end())
            if found is not None:
                yield (*found, True)
        return
    if text.startswith(("'s ", "\u2019s "), at):  # "his password's hunter2X9!"
        at, said = at + 2, True
    words = _MAX_WORDS
    if text[start:end].lower() == "pass":  # also a verb: "pass it as an argument to ClusterLoader2"
        words = 3
        first = _USER_BEFORE.search(text, max(0, start - 60), start) is not None
    for _ in range(words):
        gap = at
        while gap < len(text) and gap < at + 3 and text[gap] in " \t\u00a0":
            gap += 1
        if gap == at:
            return
        if first or said:
            found = _word_at(text, gap)
            if found is not None:
                yield (*found, said)
        token = _TOKEN.match(text, at)
        if token is None:
            return
        raw = token.group(0).strip()
        plain = raw.rstrip(":").lower()
        if plain in ("rename", "renamed"):
            return  # "password field renamed to passwd2"
        if said and plain in _STILL:
            pass
        elif plain in _IS:
            said = True
        elif plain in _TO and words == _MAX_WORDS:
            first, said = True, False
            at = token.end()
            continue
        elif raw.endswith("?"):
            answer = _ANSWER.match(text, token.end() - 1)
            found = None if answer is None else _word_at(text, answer.end())
            if found is not None:
                yield (*found, True)
            return
        elif raw.endswith(_SENTENCE_ENDS):
            return
        else:
            said = raw.endswith(":")
        first = False
        at = token.end()


# ---------------------------------------------------------------------------
# On a command line
# ---------------------------------------------------------------------------


class _Piece(NamedTuple):
    """One word of a command line: where it stands in the text, and where its quotes are."""

    start: int
    end: int
    raw: str


class _Program(NamedTuple):
    """Where a program reads a password: `flags` take it as the next word or after "=", `joined` right
    behind the flag, `after_user` as "user:password", and `needs` is a word that must come first."""

    flags: Tuple[str, ...] = ()
    joined: Tuple[str, ...] = ()
    after_user: Tuple[str, ...] = ()
    needs: str = ""
    user_end: str = ":"


# "-p3307" is meant as the port, which is "-P3307".
_A_PORT_OF_MYSQL = re.compile(r"-p33\d\d0?")
_MYSQL = _Program(joined=("-p",))
_LOGIN = _Program(flags=("-p", "--password"), joined=("-p",), needs="login")
_MONGO = _Program(flags=("-p", "--password"))
_LDAP = _Program(flags=("-w",), joined=("-w",))
_HTTPIE = _Program(after_user=("-a", "--auth"))
_JAVA_KEYS = _Program(
    flags=("-storepass", "-keypass", "-srcstorepass", "-deststorepass", "-srckeypass", "-destkeypass", "--ks-pass", "--key-pass")
)
_PROGRAMS = {
    **dict.fromkeys(("mysql", "mysqldump", "mysqladmin", "mysqlimport", "mysqlcheck", "mysqlshow"), _MYSQL),
    **dict.fromkeys(("mariadb", "mariadb-dump", "mariadb-admin", "mydumper", "myloader"), _MYSQL),
    **dict.fromkeys(("docker", "podman", "nerdctl", "helm", "oc", "az", "skopeo", "buildah", "crane", "oras", "heroku"), _LOGIN),
    **dict.fromkeys(("mongo", "mongosh", "mongodump", "mongorestore", "mongoexport", "mongoimport"), _MONGO),
    **dict.fromkeys(("ldapsearch", "ldapadd", "ldapmodify", "ldapdelete", "ldapwhoami", "ldappasswd"), _LDAP),
    **dict.fromkeys(("http", "https", "xh"), _HTTPIE),
    **dict.fromkeys(("keytool", "jarsigner", "apksigner"), _JAVA_KEYS),
    "curl": _Program(after_user=("-u", "--user", "-U", "--proxy-user"), flags=("--pass", "--proxy-pass")),
    "wget": _Program(flags=("--password", "--http-password", "--ftp-password", "--proxy-password")),
    "sshpass": _Program(flags=("-p",), joined=("-p",)),
    "redis-cli": _Program(flags=("-a", "--pass")),
    "sqlcmd": _Program(flags=("-P",), joined=("-P",)),
    "bcp": _Program(flags=("-P",), joined=("-P",)),
    "smbclient": _Program(after_user=("-U", "--user"), user_end="%"),
    "lftp": _Program(after_user=("-u", "--user"), user_end=","),
    "mosquitto_pub": _Program(flags=("-P", "--pw")),
    "mosquitto_sub": _Program(flags=("-P", "--pw")),
    "rabbitmqadmin": _Program(flags=("-p", "--password")),
    "7z": _Program(joined=("-p",)),
    "7za": _Program(joined=("-p",)),
    "zip": _Program(flags=("-P", "--password")),
    "unzip": _Program(flags=("-P",), joined=("-P",)),
}
PROGRAM = re.compile(
    # Not inside a name or a flag, but at the start of a line of a patch ("-mysql") or of a written one ("\\nmysql").
    r"(?:(?<![\w$.-])|(?<=\\[nrt])|(?<=[\r\n]-)|(?<=\\n-)|(?<!.)-(?=\w))(?P<name>" + "|".join(sorted(map(re.escape, _PROGRAMS), key=len, reverse=True)) + r")(?=[ \t])"
)
_NAMES = tuple(_PROGRAMS)
_PROGRAM_STEMS = (
    "mysql", "maria", "mydumper", "myloader", "docker ", "podman ", "nerdctl ", "helm ", "oc ", "az ", "skopeo ", "buildah ", "crane ", "oras ",
    "heroku ", "mongo", "ldap", "http ", "https ", "xh ", "keytool ", "jarsigner ", "apksigner ", "curl ", "wget ", "sshpass ", "redis-cli ",
    "sqlcmd ", "bcp ", "smbclient ", "lftp ", "mosquitto_", "rabbitmqadmin ", "7z", "zip ",
)
_COMMAND_MAX_CHARS = 1_000
_COMMAND_MAX_WORDS = 60
_MAX_INSIDE = 8
_GAP = re.compile(r"(?:[ \t]|\\\r?\n|\\\\n)+")
_ENDS_A_COMMAND = frozenset("|;&\r\n<>()`")
_ESCAPED_QUOTE = re.compile(r'\\{1,15}"')
_USER = re.compile(r"[^\s:%,\"'$]{1,128}")
# A command that only shows where the password goes: "curl -u user:password", "sshpass -p PASSWORD".
_SHOWS_THE_PLACE = re.compile(
    r"(?i)[*x.\u2026_-]+|(?:your|my|the|some|new|old|db|user|admin|root|mysql|redis|registry)?[-_]?"
    r"(?:pass|password|passwd|pwd|pw|passphrase|secret|token|apikey|api[-_]key)\d?|changeit|changeme|creds?|credentials?"
)

# The passwords that programs are shipped or tried out with. They are no secret, and as ordinary words
# they stand all over the same text.
_DEFAULTS = frozenset(
    "root admin test postgres elastic guest user example mysql mariadb redis docker vagrant packer toor demo default".split()
)


def _is_shown(value: str) -> bool:
    """Whether a program's or a statement's password is a name for one, or a default."""
    return value.lower() in _DEFAULTS or _SHOWS_THE_PLACE.fullmatch(value) is not None


def _pieces(text: str, start: int) -> List[_Piece]:
    """The words of the command that goes on at `start`, up to its end. Quotes and backslashes are read
    as a shell reads them; a command inside a JSON string has them escaped once more."""
    pieces: List[_Piece] = []
    at, limit = start, min(len(text), start + _COMMAND_MAX_CHARS)
    while at < limit and len(pieces) < _COMMAND_MAX_WORDS:
        gap = _GAP.match(text, at, limit)
        if gap is None:
            break
        begin = at = gap.end()
        quote = ""
        while at < limit:
            character = text[at]
            if quote:
                if text.startswith(quote, at):
                    at += len(quote)
                    quote = ""
                    continue
                if character in "\r\n":
                    return pieces  # a quote that never closes on its line
                at += 2 if character == "\\" and quote == '"' and text[at + 1 : at + 2] in '"\\$`' else 1
                continue
            escaped = _ESCAPED_QUOTE.match(text, at, limit) if character == "\\" else None
            if escaped is not None:
                quote = escaped.group(0)
                at = escaped.end()
            elif character in "\"'":
                quote = character
                at += 1
            elif character in "&;" and text[at + 1 : at + 2].isalnum() and at > begin:
                at += 1  # "-paB3&x9": a password typed without the quotes it needs
            elif character in " \t" or character in _ENDS_A_COMMAND:
                break
            elif character == "\\":
                if text[at + 1 : at + 2] in ("\n", "\r", "n"):
                    break
                at += 2
            else:
                at += 1
        at = min(at, limit)
        if quote or at == begin:
            break
        pieces.append(_Piece(begin, at, text[begin:at]))
        if at < limit and text[at] in _ENDS_A_COMMAND:
            break
    return pieces


def _unquoted(text: str, start: int, end: int) -> Tuple[int, int]:
    """text[start:end] without one pair of quotes around the whole."""
    for mark in ('\\\\\\"', '\\"', '"', "'"):
        if text.startswith(mark, start) and end - start >= 2 * len(mark) and text.startswith(mark, end - len(mark)):
            return start + len(mark), end - len(mark)
    return start, end


def _after_the_user(text: str, piece_start: int, piece_end: int, mark: str) -> Optional[Tuple[int, int]]:
    """The password in "user:password", also with quotes around both or around the password alone."""
    start, end = _unquoted(text, piece_start, piece_end)
    user = _USER.match(text, start, end)
    at = start if user is None else user.end()
    if not text.startswith(mark, at):
        return None
    return _unquoted(text, at + 1, end)


def _password_of(text: str, name: str, pieces: List[_Piece]) -> Iterator[Tuple[int, int]]:
    program = _PROGRAMS[name]
    ready = not program.needs
    for index, piece in enumerate(pieces):
        if piece.raw == name:
            return  # the same program again: its own words are read from there
        if not ready:
            ready = piece.raw == program.needs
            continue
        flag, equals, _rest = piece.raw.partition("=")
        following = pieces[index + 1] if index + 1 < len(pieces) else None
        if flag in program.after_user or flag in program.flags:
            if equals:
                start, end = piece.start + len(flag) + 1, piece.end
            elif following is not None:
                start, end = following.start, following.end
            else:
                continue
            if flag in program.after_user:
                found = _after_the_user(text, start, end, program.user_end)
                if found is not None:
                    yield found
            else:
                yield _unquoted(text, start, end)
            continue
        for short in program.joined + tuple(name for name in program.after_user if len(name) == 2):
            if piece.raw.startswith(short) and len(piece.raw) > len(short):
                if program is _MYSQL and _A_PORT_OF_MYSQL.fullmatch(piece.raw):
                    break
                if short in program.joined:
                    yield _unquoted(text, piece.start + len(short), piece.end)
                else:
                    found = _after_the_user(text, piece.start + len(short), piece.end, program.user_end)
                    if found is not None:
                        yield found
                break


def in_commands(text: str, literal: Literal) -> Iterator[Tuple[int, int]]:
    """(start, end) of each password on the command line of a program of _PROGRAMS."""
    if not _holds_a_program(text):
        return
    done = 0
    # Where each word that was read ends, with the words behind it: a program inside another's command
    # ("docker exec db mysql -pS3cret") is not read again.
    read: Dict[int, List[_Piece]] = {}
    read_to = inside = 0
    for hit in PROGRAM.finditer(text):
        if hit.start() < done:
            continue
        name = hit.group("name")
        pieces = read.get(hit.end())
        if pieces is None:
            # In the quotes of the command before ("ssh db 'mysql -pS3cret'"): a few of these are read.
            inside = inside + 1 if hit.end() < read_to else 0
            if inside > _MAX_INSIDE:
                continue
            pieces = _pieces(text, hit.end())
            read_to = max(read_to, pieces[-1].end if pieces else 0)
            read = {piece.end: pieces[index + 1 :] for index, piece in enumerate(pieces) if piece.raw.endswith(_NAMES)}
        for start, end in _password_of(text, name, pieces):
            value = text[start:end]
            if len(value) < 3 or value[0] == "-" or _is_shown(value) or not literal(value):
                continue
            yield start, end
            done = end


# The password of a statement or a settings file with no ":" or "=": SQL ("IDENTIFIED BY '...'",
# "WITH PASSWORD '...'"), redis.conf ("requirepass ...") and .netrc ("login bob password ..."). Each with
# the words of which a text must hold one.
_STATEMENTS = (
    (
        re.compile(
            r"(?i)\b(?:identified(?:[ ]with[ ][\w']{1,40})?[ ]by|(?:with|encrypted|set)[ ]password(?:[ ]=)?)[ ]"
            r"(?:'(?P<single>[^'\r\n]{3,128})'|\\?\"(?P<double>[^\"\\\r\n]{3,128})\\?\")"
        ),
        ("identified ", "with password", "encrypted password", "set password"),
    ),
    (re.compile(r"(?im)^[ \t]*(?:requirepass|masterauth)[ \t]+(?P<value>[^\s\"']{3,256})[ \t]*$"), ("requirepass", "masterauth")),
    (re.compile(r"(?m)\blogin[ \t]+[^\s\"']{1,128}\s+password[ \t]+(?P<value>[^\s\"']{3,256})[ \t]*$"), ("login ",)),
)
# A password piped into a program that asks for one, and Windows' "net user".
_PIPED = re.compile(
    r"\becho[ ](?:-n[ ])?(?P<quote>\\?[\"']|)(?P<value>[^\s\"']{3,128})(?P=quote)[ ]?\|[ ]?(?:sudo[ ](?:-\w+[ ]){0,3}-\w*S\b|(?:sudo[ ])?(?P<users>chpasswd)\b"
    r"|docker[ ]login\b|podman[ ]login\b|helm[ ]registry\b)"
    r"|\bnet[ ]user[ ][^\s/]{1,64}[ ](?P<windows>[^\s/]\S{2,127})"
)


def in_statements(text: str, literal: Literal) -> Iterator[Tuple[int, int]]:
    """(start, end) of each password of a statement or of a line with a place for one (see above)."""
    lowered = text.lower()
    for statement, words in _STATEMENTS:
        if not any(word in lowered for word in words):
            continue
        for found in statement.finditer(text):
            name = found.lastgroup or ""
            value = found.group(name)
            if not _is_shown(value) and literal(value):
                yield found.span(name)
    if "echo " in text or "net user " in text:
        for piped in _PIPED.finditer(text):
            start, end = piped.span("windows" if piped.group("windows") else "value")
            if piped.group("users"):
                start = text.find(":", start, end) + 1
            value = text[start:end]
            if start and not _is_shown(value) and literal(value):
                yield start, end


_PASSWORD_WORD_PARTS = ("pass", "pwd", "pw", "kennwort", "mdp", "contrase", "clave", "senha", "wachtwoord", "has\u0142o", "haslo", "identified", "masterauth", "echo ", "net user ")



# A line of .pgpass, also in a listing ("3:localhost:5432:...", "+localhost:5432:...") and in JSON.
_PGPASS = re.compile(r"(?m)(?:^|\\n|\")(?:[\w.@+/-]{0,160}[:-])??(?:[ ]{0,8}\d{1,6}(?:[\t\u2192:|-]|\\t|[ ]{2}))?[+> -]?[ ]?(?P<host>[\w.-]{1,128}|\*):(?P<port>\d{2,5}|\*):[^:\s\"',{}]{1,128}:[^:\s\"',{}]{1,128}:(?P<value>(?:[^\s:\\\"]|\\[:\\]){1,256})[ \t]{0,8}(?=\r?$|\\[nr]|\")")


def in_pgpass(text: str, literal: Literal) -> Iterator[Tuple[int, int]]:
    """The last field of each line of a .pgpass file: host:port:database:user:password."""
    for line in _PGPASS.finditer(text):
        certain = line["port"] == "5432" or line["host"] in ("*", "localhost")
        if literal(line["value"]) and (certain or looks_like_a_password(line["value"], sure=False)):
            yield line.span("value")


def possible(text: str) -> bool:
    """Whether `text` holds a word that can start a find."""
    lowered = text.lower()
    return any(part in lowered for part in _PASSWORD_WORD_PARTS) or _holds_a_program(text) or _PGPASS.search(text) is not None


def _holds_a_program(text: str) -> bool:
    return any(stem in text for stem in _PROGRAM_STEMS)


def find(text: str, literal: Literal) -> Iterator[Tuple[int, int]]:
    yield from in_sentences(text, literal)
    yield from in_commands(text, literal)
    yield from in_statements(text, literal)
    yield from in_pgpass(text, literal)
