"""Enterprise Session-Scoped Vault Management Module.

Provides bidirectional deterministic mapping between sensitive original PII values
and session-bound tokens (or realistic synthetic values), with namespace isolation
across tenants. Note: `Vault.original_to_token`/`token_to_original` are held in
plaintext in process memory for the vault's lifetime. In Redis (`RedisVaultStore`) the
values are plaintext too, unless STORED_VALUES_ENCRYPTION_KEYS is set (see
`engines/stored_values.py`).
"""

from __future__ import annotations

import asyncio
import base64
import bisect
import contextlib
import contextvars
import hashlib
import hmac
import json
import logging
import os
import random
import re
import string
import sys
import threading
import time
import unicodedata
from collections import OrderedDict
from itertools import islice
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterator, Optional, Set, Tuple, Type
from urllib.parse import unquote, unquote_plus

from faker import Faker

import llm_shield_proxy.engines.european_addresses as european_addresses
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.known_values import KnownValues, add_context_types
from llm_shield_proxy.engines.reply_urls import MAX_OWN_URL, OwnUrls, ReplyUrls, address_is_host
from llm_shield_proxy.engines.same_value import COUNTRY_CODE, Found, OtherLayouts
from llm_shield_proxy.engines.scan_cache import state_digest
from llm_shield_proxy.engines.stored_values import SessionFields, keys_in_force
from llm_shield_proxy.security.egress_guard import is_public_ip

if TYPE_CHECKING:
    import redis
    import redis.asyncio as aioredis

logger = logging.getLogger(__name__)


def redis_errors(name: str) -> Tuple[Type[BaseException], ...]:
    """The class `name` of redis.exceptions as a tuple for `except`, read when an error is matched.

    redis takes about 10 MB of memory, so only `RedisVaultStore` imports it. Until then the
    tuple is empty, and no error can be one of redis's.
    """
    error = getattr(sys.modules.get("redis.exceptions"), name, None)
    return (error,) if error is not None else ()


_faker_ctx: contextvars.ContextVar[Faker] = contextvars.ContextVar("faker_ctx")


class _NewValues:
    """The values one call stored as new, by entity type (see `counting_new_values`)."""

    __slots__ = ("counts", "seen")

    def __init__(self) -> None:
        self.counts: Dict[str, int] = {}
        # For vaults that store nothing: the (type, value) pairs this call already counted.
        # Dropped with the call; never logged.
        self.seen: Set[Tuple[str, str]] = set()


_new_values_ctx: contextvars.ContextVar[Optional[_NewValues]] = contextvars.ContextVar(
    "vault_new_values", default=None
)


def note_new_value(entity_type: str) -> None:
    """The session store answered that the current call stored a new value of this type.

    Called only where the store decides: under the in-process vault's lock after the
    "already stored" check, or on a Redis claim answered "new". A no-op when no caller
    counts (see `counting_new_values`).
    """
    counter = _new_values_ctx.get()
    if counter is not None:
        counter.counts[entity_type] = counter.counts.get(entity_type, 0) + 1


def note_value_seen(original_val: str, entity_type: str) -> None:
    """For a vault that stores nothing: counts a value once per call, the first time. As a
    replaced value (`counting_replaced_values`) every occurrence counts."""
    replaced = _replaced_values_ctx.get()
    if replaced is not None:
        replaced.counts[entity_type] = replaced.counts.get(entity_type, 0) + 1
    counter = _new_values_ctx.get()
    if counter is not None and (entity_type, original_val) not in counter.seen:
        counter.seen.add((entity_type, original_val))
        counter.counts[entity_type] = counter.counts.get(entity_type, 0) + 1


@contextlib.contextmanager
def counting_new_values() -> Iterator[Dict[str, int]]:
    """Yields a dict that counts, by type, the values the current call stores as new.

    The count lives in a context variable, and each call runs in its own copy of the
    context, so calls on one session vault can overlap without waiting for each other
    and without counting each other's values.
    """
    counter = _NewValues()
    token = _new_values_ctx.set(counter)
    try:
        yield counter.counts
    finally:
        _new_values_ctx.reset(token)


class _ReplacedValues:
    """The values replaced in one request, by entity type (see `counting_replaced_values`)."""

    __slots__ = ("counts", "seen")

    def __init__(self) -> None:
        self.counts: Dict[str, int] = {}
        # (one-way, value) pairs already counted. Dropped with the request; never logged.
        self.seen: Set[Tuple[bool, str]] = set()


_replaced_values_ctx: contextvars.ContextVar[Optional[_ReplacedValues]] = contextvars.ContextVar(
    "vault_replaced_values", default=None
)


def _note_replaced_value(original_val: str, entity_type: str, one_way: bool) -> None:
    """A session vault is asked for the stand-in of a value, new or already stored."""
    replaced = _replaced_values_ctx.get()
    if replaced is not None and (one_way, original_val) not in replaced.seen:
        replaced.seen.add((one_way, original_val))
        replaced.counts[entity_type] = replaced.counts.get(entity_type, 0) + 1


@contextlib.contextmanager
def counting_replaced_values() -> Iterator[Dict[str, int]]:
    """Yields a dict that counts, by type, the values replaced while the block runs.

    A session vault counts a value once per block, also when an earlier request of the session
    stored it. So a request has the same count with a session as without one. A vault that
    stores nothing counts every occurrence. Kept in a context variable, as
    `counting_new_values` is, so requests that share a vault do not count each other's values.
    """
    replaced = _ReplacedValues()
    token = _replaced_values_ctx.set(replaced)
    try:
        yield replaced.counts
    finally:
        _replaced_values_ctx.reset(token)


_SYNTHETIC_SEED_KEY: Optional[bytes] = None


def _synthetic_seed_key() -> bytes:
    """The secret the synthetic stand-in seeds are derived under.

    Uses SHIELD_ENCRYPTION_KEY when one is configured, so stand-ins are stable across
    restarts for a deployment that sets it. Without one, a random per-process key is
    generated: stand-ins stay stable for the life of the process, which is all invariant
    9 requires, and an attacker still cannot recompute the mapping offline.

    Never fall back to a fixed default. A published constant is the same as no key.
    """
    global _SYNTHETIC_SEED_KEY
    if _SYNTHETIC_SEED_KEY is None:
        configured = getattr(settings, "SHIELD_ENCRYPTION_KEY", None)
        if configured:
            _SYNTHETIC_SEED_KEY = str(configured).encode("utf-8")
        else:
            _SYNTHETIC_SEED_KEY = os.urandom(32)
            logger.warning(
                "SHIELD_ENCRYPTION_KEY is unset; synthetic stand-ins are seeded from a "
                "random per-process key. They will differ after a restart. Set the key "
                "if stand-ins must be reproducible across processes."
            )
    return _SYNTHETIC_SEED_KEY


_ISO_DATE = re.compile(r"\d{4}-\d{1,2}-\d{1,2}")
_US_DATE = re.compile(r"\d{2}/\d{2}/\d{4}")


# First names in Faker's list that are also a month, a season, a place or a common English word
# written with a capital. They are never a stand-in: a reply restores every whole word equal to
# one, so "14 April 2026" got the name of a person. "Don" is the start of "Don't", and "Jose" the
# end of "San Jose".
_ORDINARY_WORD_NAMES = frozenset(
    (
        "April May June August Dawn Autumn Summer Misty "
        "Alexandria Austin Brittany Chad Charlotte Chelsea Cheyenne Dakota Dalton Devon Douglas Franklin "
        "Jackson Jordan Kent Logan Madison Preston Regina Savannah Shannon Sierra Sydney Troy Tyler "
        "Victoria Virginia Wayne Ana Antonio Barbara Francisco Jose Juan Louis Luis Monica Paul "
        "Alexa Amber Angel Bill Bob Brandy Brooke Carol Chase Christian Crystal Daisy Dale Dean Destiny "
        "Diamond Don Drew Earl Ebony Faith Frank Gene Glen Grace Grant Guy Harry Heather Holly Hunter "
        "Jack Jade Jay Jean Jesus Joy Lance Mark Mason Max Melody Mercedes Penny Ray Robin Rose "
        "Sally Sandy Sherry Sue Tanner Victor"
    ).split()
)


# Type -> what makes a stand-in for a value of it, from the value and a seed (VAT_NUMBER).
_MADE_UP_NUMBERS: Dict[str, Callable[[str, int], str]] = {}


def made_up_by(makers: Dict[str, Callable[[str, int], str]]) -> None:
    """The makers of the stand-ins of some types: `pii_engine` gives those of its numbers of a fixed length,
    once, on import. A label can give such a number away, so it is also replaced where it stands without one."""
    _MADE_UP_NUMBERS.update(makers)
    add_context_types(makers)


def _synthetic_for(fake: Any, entity_type: str, seed: int) -> str:
    """The stand-in Faker produces for one entity type, at an already-applied seed."""
    if entity_type == "DATE_OF_BIRTH":
        # A US month/day/year date; _stand_in writes it as an ISO date for an ISO original.
        return fake.date_of_birth(minimum_age=18, maximum_age=90).strftime("%m/%d/%Y")
    if entity_type == "POSTAL_ADDRESS":
        return fake.street_address()
    if entity_type in _MADE_UP_NUMBERS:  # before the tests below, which read parts of the name ("IP", "PAT")
        return _MADE_UP_NUMBERS[entity_type]("", seed)
    if "PERSON" in entity_type or "NAME" in entity_type:
        while (name := fake.first_name()) in _ORDINARY_WORD_NAMES:
            pass  # the next draw of the same seed, so the value keeps one stand-in
        return name
    if "EMAIL" in entity_type:
        return fake.email()
    if "SSN" in entity_type:
        return fake.ssn()
    if "PHONE" in entity_type and (phone := _same_phone("201-202-2020", seed)):
        return phone  # a plain number, for an original that is not written as one
    if "IP" in entity_type:
        return fake.ipv4()
    if "CREDIT_CARD" in entity_type:
        return fake.credit_card_number()
    if "IBAN" in entity_type:
        return fake.iban()
    if "KEY" in entity_type or "SECRET" in entity_type or "TOKEN" in entity_type or "PAT" in entity_type:
        # Synthetic identifier generation, not a cryptographic operation.
        alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        return f"AKIA{''.join(random.Random(seed).choices(alphabet, k=16))}"  # nosec B311 noqa: S311
    if "GPE" in entity_type or "LOC" in entity_type:
        return fake.city()
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    if "NINO" in entity_type:
        # The "QQ" prefix is never issued; it is the prefix of published example numbers.
        return f"QQ{rng.randrange(10**6):06d}{rng.choice('ABCD')}"
    if "DIGIT" in entity_type or "MRN" in entity_type:
        # A digit run stays a digit run. Twelve digits starting 9 do not occur in prose.
        return "9" + "".join(rng.choices("0123456789", k=11))
    # Every other type (an encoded value, a type this function does not name) gets an
    # opaque reference that ordinary text never contains. This used to be `fake.word()`, a
    # common English word, and restoring a reply then put the caller's value wherever the
    # model happened to write that word ("where", "his", "call").
    return "ref_" + "".join(rng.choices("abcdefghijkmnpqrstuvwxyz23456789", k=12))


# Which shape a built-in type's stand-in may keep: the hex of a secret, the digits of a phone
# number or a digit run. The names are matched exactly. A card has `_same_last_four`, an IBAN
# `_same_iban` and a token with a known prefix `_same_token`. Every other type (a name, an e-mail address, an SSN, an IP address, a password, an encoded or a custom type,
# whatever its name holds) gets the stand-in of its type: the shape of a password or of a
# custom value could tell what it is made of.
_KEPT_SHAPE = {  # nosec B105 - type names and shapes, not a password
    "SECRET_KEY": "hex",
    "PHONE": "digits",
    "LONG_DIGIT_RUN": "digits",
    "MRN": "digits",
}
# Hex digits of one letter case, and digits with the separators of build, order and version
# numbers, dates and times. At most 64 characters (a SHA-256 digest), because a stream keeps
# every prefix of every stand-in in an index: a longer value keeps the stand-in of its type.
_HEX_SHAPE = re.compile(r"[0-9a-f]{7,64}|[0-9A-F]{7,64}")
_DIGIT_SHAPE = re.compile(r"[0-9][0-9._/: -]{0,63}")
# Written as a phone number: "555-0132", "415-555-0132", "1 415 555 0132" (see `_same_phone`).
_WRITTEN_AS_PHONE = re.compile(r"(?:(?:1[ .-])?\d{3}[ .-])?\d{3}[ .-]\d{4}")
_SSN_SHAPE = re.compile(r"\d{3}[ -]\d{2}[ -]\d{4}")


def _looks_like_card(digits: str) -> bool:
    """13 to 19 digits with a valid Luhn check digit."""
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, character in enumerate(reversed(digits)):
        value = (ord(character) - 48) * (2 if index % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


def _same_shape(original: str, seed: int, shape: str) -> Optional[str]:
    """A stand-in with the shape of `original`, or None when it does not have `shape`.

    A hex value (a commit hash, a digest, a trace id) gets hex digits of the same length and
    letter case. Digits with separators (a build or order number, a timestamp) get other
    digits with each separator in place. Both need at least 7 digits: a short number could
    occur in the reply by chance and be restored there. The draw is redone when it equals the
    original, loses the letters or the digits the original has, or reads as a card or an SSN.
    """
    number = bool(_DIGIT_SHAPE.fullmatch(original)) and not _WRITTEN_AS_PHONE.fullmatch(original)
    if shape != ("digits" if number else "hex") or not (number or _HEX_SHAPE.fullmatch(original)):
        return None
    separators = [(i, c) for i, c in enumerate(original) if not c.isdigit()] if number else []
    size = len(original) - len(separators)
    if size < 7:
        return None
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    case = "x" if original.islower() else "X"
    for _ in range(16):
        if number:
            drawn = f"{rng.randrange(10**size):0{size}d}"
        elif original.isalpha():
            drawn = "".join(rng.choices("abcdef" if case == "x" else "ABCDEF", k=size))
        else:
            drawn = f"{rng.getrandbits(4 * size):0{size}{case}}"
        candidate = drawn
        for i, c in separators:
            candidate = candidate[:i] + c + candidate[i:]
        if number:
            # No zero at the start that the original does not have: 0123456 is no JSON number.
            unusable = (
                _looks_like_card(drawn)
                or _SSN_SHAPE.fullmatch(candidate) is not None
                or (drawn[0] == "0" and original[0] != "0")
            )
        else:
            unusable = drawn.isdigit() or (drawn.isalpha() and not original.isalpha())
        if candidate != original and not unusable:
            return candidate
    return None


_PHONE_CHARACTERS = re.compile(r"[-0-9 +()./\u02d7\u2010-\u2015\u2043\u2212\u30fc]{7,64}")
_PHONE_EXTENSION = re.compile(r" ?(?:x|ext\.?|extension) ?[0-9]{1,6}\Z", re.IGNORECASE)
_US_PHONE = re.compile(r"1?[2-9][0-9]{2}[2-9][0-9]{6}")
# What a drawn number may be: a US number with no service, toll-free or 555 code and no area code
# that reads as an HTTP status ("404 5550132" is an ordinary number to the detector), a US number
# without its area code, and any other number.
_US_DRAW = re.compile(r"(?!20|4[012]|50)[2-9](?!([0-9])\1)[0-8][0-9](?!555)[2-9](?!11)[0-9]{6}")
_US_LOCAL_DRAW = re.compile(r"(?!555)[2-9](?!11)[0-9]{6}")
_OTHER_DRAW = re.compile(r"[1-9][0-9]*")
_SERVICE_NUMBER = re.compile(r"(?<![0-9])(?:[2-9]11|112|999|555)(?![0-9])")


def _phone_form(original: str) -> Optional[Tuple[str, int]]:
    """How a phone number is written, and how many digits of it are the country code (with "00").

    None for a number with no sign of a phone, such as a build number. An extension, a leading
    JSON escape and a bracket without its pair (the detector can take one of two) are left out:
    a model rewrites or drops them, and a stand-in with another extension is not restored.
    """
    form = _PHONE_EXTENSION.sub("", _LEADING_JSON_ESCAPES.sub("", original))
    form = re.sub(r"\s", " ", form)
    if form.count("(") > form.count(")"):
        form = form.replace("(", "", 1)
    elif form.count(")") > form.count("("):
        form = "".join(form.rsplit(")", 1))
    digits = re.sub(r"[^0-9]", "", form)
    if len(digits) < 7 or not _PHONE_CHARACTERS.fullmatch(form):
        return None
    start = 0 if form[0] == "+" else 2 if digits.startswith("00") else None
    code = COUNTRY_CODE.match(digits, start) if start is not None else None
    if code is None and digits[0] != "0" and "+" not in form:
        # "1-415-555-0132", "91 98765 43210", "49 151 50211750"
        code = COUNTRY_CODE.match(form)
        if code and not (
            (_US_PHONE.fullmatch(digits) and len(digits) == 11)
            or (form[code.end()] in " -" and len(digits) - code.end() in (10, 11))
        ):
            code = None
    if (
        code
        or re.match(r"0[1-9]", digits)
        or _US_PHONE.fullmatch(digits)
        or _WRITTEN_AS_PHONE.fullmatch(form)
        or not _DIGIT_SHAPE.fullmatch(form)
    ):
        return form, code.end() if code else 0
    return None


# The country codes by length, for the draw of another one.
_COUNTRY_CODES = {
    length: tuple(str(n) for n in range(10 ** (length - 1), 10**length) if COUNTRY_CODE.fullmatch(str(n))) for length in (1, 2, 3)
}
# How a number of 11 digits in one run may start. With no "+" or groups, the detector reads only
# a US number or a mobile number of a few countries as a phone.
_RUN_OF_ELEVEN = ("1", "336", "346")
_TRUNK_IN_BRACKETS = re.compile(r"\+?[0-9]+[ -]?\(0\)")
_UK_MOBILE_GROUPS = re.compile(r"0[0-9]{4} [0-9]{6}")


def _phone_prefix(form: str, digits: str, code: int, rng: random.Random) -> str:
    """The first digits of a stand-in, drawn from how the number is written and not from its digits.

    Only zeros of the notation stay: "00" before a country code, the trunk 0 of a national number
    and "(0)". The country code is another real one of the same length.
    """
    if code:
        if len(digits) == 11 and form.isdigit():
            return rng.choice(_RUN_OF_ELEVEN)
        zeros = "00" if form[0] != "+" and digits.startswith("00") else ""
        prefix = zeros + rng.choice(_COUNTRY_CODES[code - len(zeros)])
        return prefix + "0" if _TRUNK_IN_BRACKETS.match(form) else prefix
    if _UK_MOBILE_GROUPS.fullmatch(form):
        return "07"  # five and six digits: the detector knows this form only with 07, so all get it
    return "0" if digits[0] == "0" else ""


def _kept_prefix(digits: str, code: int) -> str:
    """The first digits of the caller's number that stay with PHONE_STAND_IN_KEEPS_PREFIX: the
    country code and, outside the US and Canada, the 0 before the number and one national digit."""
    national = digits[code:]
    if (len(national) == 10 and digits[:code].lstrip("0") in ("", "1") and national[0] in "23456789") or (
        len(national) == 7 and not code and national[0] != "0"
    ):
        return digits[:code]
    kept = code + 1 if national[0] == "0" else code
    return digits[: kept + 1] if kept and digits[kept] != "0" else digits[:kept]


def _same_phone(original: str, seed: int) -> Optional[str]:
    """Another phone number written as `original` is, or None when that is not a phone number.

    "(415) 555-0132" gets "(xxx) xxx-xxxx". Every digit is drawn (see `_phone_prefix`), unless
    PHONE_STAND_IN_KEEPS_PREFIX is on. Then the country code, the 0 before a national number and,
    outside the US and Canada, the digit after them stay.
    """
    written = _phone_form(original)
    if written is None:
        return None
    form, code = written
    digits = re.sub(r"[^0-9]", "", form)
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    for _ in range(64):
        prefix = _kept_prefix(digits, code) if settings.PHONE_STAND_IN_KEEPS_PREFIX else _phone_prefix(form, digits, code, rng)
        size = len(digits) - len(prefix)
        if size == 10 and prefix.lstrip("0") in ("", "1", "7") and prefix != "0":
            allowed = _US_DRAW
        elif size == 7 and not prefix:
            allowed = _US_LOCAL_DRAW
        else:
            allowed = _OTHER_DRAW
        drawn = f"{rng.randrange(10**size):0{size}d}"
        if allowed.fullmatch(drawn):
            drawn = prefix + drawn
            left = iter(drawn)
            candidate = re.sub(r"[0-9]", lambda _: next(left), form)
            if candidate != form and not (
                _looks_like_card(drawn) or _SSN_SHAPE.fullmatch(candidate) or _SERVICE_NUMBER.search(candidate)
            ):
                return candidate
    return None


_IBAN_CHARACTERS = re.compile(r"[A-Za-z]{2}[0-9]{2}[-. 0-9A-Za-z]{1,60}")


# A card number as it is written: no separators, groups of four, or the 4-6-5 and 4-6-4 of Amex and Diners.
_WRITTEN_CARD = re.compile(r"[0-9]{13,19}|[0-9]{4}([ -])(?:[0-9]{4}\1[0-9]{4}\1[0-9]{1,7}|[0-9]{6}\1[0-9]{4,5})")


def _same_last_four(original: str, seed: int) -> Optional[str]:
    """A made-up card of 16 digits that ends in the last four of `original`, or None when that is no card.

    A receipt and a support chat name a card by these four, and the model is asked for them. The digit
    before them is another one, so no more than four match, and the length says nothing of the issuer."""
    if not _WRITTEN_CARD.fullmatch(original):
        return None
    digits = re.sub(r"[^0-9]", "", original)
    if not _looks_like_card(digits):
        return None
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    while True:
        start = "4" + "".join(rng.choices("0123456789", k=10))
        # One digit of the ten makes the check digit right, whatever the last four are.
        card = next(each for check in "0123456789" if _looks_like_card(each := start + check + digits[-4:]))
        if card[-5] != digits[-5]:
            return card


def _same_iban(original: str, seed: int) -> Optional[str]:
    """Another IBAN of the same country and length, with valid check digits, without spaces.

    A digit becomes a drawn digit and a letter a drawn letter. The grouping is not kept: a model
    often drops the spaces. Digits the detector took in
    after the IBAN ("... 500") are left out, as a model that names only the account leaves them
    out; the reply gets them back with the IBAN. None when the country is not in the detector's
    table or the value is shorter than an IBAN of that country.
    """
    # Imported here: pii_engine imports this module.
    from llm_shield_proxy.engines.pii_engine import _IBAN_FORMATS

    form = _LEADING_JSON_ESCAPES.sub("", original)
    if not _IBAN_CHARACTERS.fullmatch(form):
        return None
    compact = re.sub(r"[-. ]", "", form).upper()
    country = compact[:2]
    length = _IBAN_FORMATS.get(country, (0, False))[0]
    after = compact[length:]
    if not length or len(compact) < length or (after and not after.isdigit()):
        return None
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    drawn = "".join(rng.choice(string.digits if c.isdigit() else string.ascii_uppercase) for c in compact[4:length])
    number = int("".join(str(int(c, 36)) for c in f"{drawn}{country}00"))
    return f"{country}{98 - number % 97:02d}{drawn}"


# The public prefixes that name the kind of a token: those of the detectors (pii_engine: GITHUB_PAT,
# SLACK_TOKEN, AWS_API_KEY) and a few that are found by a label or by entropy. An AWS key id that
# starts "AKIA" is not here: `_synthetic_for` draws one. Nothing else of a token is kept.
_TOKEN_PREFIXES = (
    *(f"gh{kind}_" for kind in "pousr"), "github_pat_",
    *(f"xox{kind}-" for kind in "baprse"), "xapp-",
    "sk-", "sk-proj-", "sk-svcacct-", "sk-admin-", "sk-or-v1-", "sk-ant-",
    *(f"{kind}_{mode}_" for kind in ("sk", "rk", "pk") for mode in ("live", "test")), "whsec_",
    "ASIA", "AIza", "hf_", "api_org_", "npm_",
    *(f"gl{kind}-" for kind in ("pat", "dt", "rt", "cbt", "ptt", "ft", "imt", "agent", "oas", "soat", "ffct")),
)
# The entropy tier reads "OPENAI_KEY=sk-..." as one value, name included; the name is left out.
# "sk-ant-api03-" would leave too few characters to draw: such a key keeps "sk-ant-".
_TOKEN = re.compile(
    f"(?:[A-Za-z0-9_.-]{{1,64}}=)?({'|'.join(sorted(_TOKEN_PREFIXES, key=len, reverse=True))})([A-Za-z0-9_.+/=-]+)"
)
_TOKEN_TYPES = frozenset({"GITHUB_PAT", "SLACK_TOKEN", "AWS_API_KEY", "SECRET_KEY"})
# As long as an AWS key id. A longer stand-in fills the characters that the reply scan reads ahead in
# a stream (a password the model wrote before it was shown in part) and takes more memory.
_TOKEN_STAND_IN_LENGTH = 20


def _same_token(original: str, seed: int) -> Optional[str]:
    """A made-up token with the same public prefix, or None for a value with no known prefix.

    Everything after the prefix is drawn, from the kinds of characters the original has there
    (digits, small hex digits, small or capital letters). The length is not kept."""
    match = _TOKEN.fullmatch(_LEADING_JSON_ESCAPES.sub("", original))
    if match is None or len(match[2]) < 10:
        return None
    used = set(match[2])
    small = "abcdef" if used <= _HEX_DIGITS else string.ascii_lowercase
    alphabet = "".join([kind for kind in (string.digits, string.ascii_uppercase, small) if not used.isdisjoint(kind)])
    if not alphabet:
        return None
    rng = random.Random(seed)  # nosec B311 noqa: S311 - synthetic identifier, not crypto
    return match[1] + "".join(rng.choices(alphabet, k=_TOKEN_STAND_IN_LENGTH - len(match[1])))


# A public draw comes within a few tries. Past this many, the stand-in is built in a
# range that is public by construction (see _public_ip_stand_in).
_PUBLIC_IP_DRAWS = 16


def _public_ip_stand_in(fake: Any, *, ipv6: bool) -> str:
    """A public address for a public original, drawn from the already-seeded `fake`.

    `fake.ipv4()` and `fake.ipv6()` draw from the whole address space, so a public
    address could get a private, loopback or multicast stand-in. The MCP gateway checks
    the URLs that sanitization introduced against the egress denylist, and refused such a
    call as an SSRF attempt although the caller sent a public address. Which draw a value
    got depends on the seed key and the session, so it happened in some processes only.
    "Public" is the egress gate's own test (`is_public_ip`), so the two cannot disagree.
    If no draw is public, the address is built in 93.0.0.0/8 or 2a00::/16, which no
    baseline range covers, so the result is always public.
    """
    draw = fake.ipv6 if ipv6 else fake.ipv4_public
    for _ in range(_PUBLIC_IP_DRAWS):
        candidate = draw()
        if is_public_ip(candidate):
            return candidate
    rng = fake.random
    if ipv6:
        return "2a00:" + ":".join(f"{rng.randrange(1 << 16):x}" for _ in range(7))
    return "93." + ".".join(str(rng.randrange(1, 255)) for _ in range(3))


def _stand_in(fake: Any, entity_type: str, seed: int, original: str) -> str:
    """The synthetic stand-in for `original`: an IPv6 address gets an IPv6 address, so a
    reply that keeps it in brackets with a port ("[addr]:443") still reads as one. A hash or
    a number keeps its shape (see `_same_shape`), so a commit hash does not reach the model
    as an AWS key id or a build number as a phone number. A phone number is written as the
    original is (see `_same_phone`), an IBAN keeps its country (see `_same_iban`) and a token
    with a known prefix keeps that prefix (see `_same_token`). A European address gets another one of
    its country (see `european_addresses.stand_in`)."""
    if entity_type == "IP_ADDRESS" and is_public_ip(_LEADING_JSON_ESCAPES.sub("", original)):
        return _public_ip_stand_in(fake, ipv6=":" in original)
    if entity_type == "IP_ADDRESS" and ":" in original:
        return fake.ipv6()
    if entity_type == "PHONE" and (phone := _same_phone(original, seed)):
        return phone
    if entity_type in _MADE_UP_NUMBERS:
        return _MADE_UP_NUMBERS[entity_type](_LEADING_JSON_ESCAPES.sub("", original), seed)
    if entity_type == "CREDIT_CARD" and (card := _same_last_four(_LEADING_JSON_ESCAPES.sub("", original), seed)):
        return card
    if entity_type == "IBAN" and (iban := _same_iban(original, seed)):
        return iban
    if entity_type in _TOKEN_TYPES and (token := _same_token(original, seed)):
        return token
    if entity_type == "POSTAL_ADDRESS" and (address := european_addresses.stand_in(_LEADING_JSON_ESCAPES.sub("", original), seed)):
        return address
    shape = _KEPT_SHAPE.get(entity_type)
    if shape:
        shaped = _same_shape(original, seed, shape)
        if shaped is not None:
            return shaped
    synthetic = _synthetic_for(fake, entity_type, seed)
    if entity_type == "DATE_OF_BIRTH" and _ISO_DATE.fullmatch(original) and _US_DATE.fullmatch(synthetic):
        month, day, year = synthetic.split("/")
        return f"{year}-{month}-{day}"  # an ISO date gets an ISO date
    return synthetic


# A JSON escape at the start of a value: the escape-aware scan replaces "\njohn@example.com"
# whole, escape included (see pii_engine._on_an_escape), so the value it hands the vault can
# start with one.
_LEADING_JSON_ESCAPES = re.compile(r"^(?:\\(?:[bfnrt]|u[0-9A-Fa-f]{4}))+")


def _shares_text(stand_in: str, original: str, entity_type: str = "") -> bool:
    """Whether the stand-in gives away the value it replaces, ignoring case.

    Faker draws from a fixed list, and nothing stopped it from drawing a stand-in that holds
    the value: "Janet" for "Jane", "wilsonjohn@example.com" for "john@example.com",
    "110.0.0.55" for "10.0.0.5". The provider then received the value inside its own
    stand-in. The draw depends on the secret seed key, so this happened for a few values in
    some processes and not in others.

    Either one holding the other counts ("Jane" for "Janet" sends most of it). For a name,
    so does a stand-in that holds one of its words of three letters or more ("Janet" for
    "Jane_Officer"), and for an email address, one whose local part holds its local part of
    two letters or more ("johnny@..." for "john@...", "joanna@..." for "jo@..."). Other parts
    of an address are not compared: every stand-in has a domain like example.com. For a
    number, a stand-in that holds any four of its digits in a row counts too, separators left
    out on both sides. A leading JSON escape is no part of the value, so it is not compared.
    """
    value = _LEADING_JSON_ESCAPES.sub("", original).casefold()
    drawn = stand_in.casefold()
    if not value or not drawn:
        return False
    if value in drawn or drawn in value:
        return True
    if "PERSON" in entity_type or "NAME" in entity_type:
        return any(len(word) >= 3 and word in drawn for word in re.split(r"[\W_]+", value))
    if "EMAIL" in entity_type and "@" in value:
        # The local part is the identifying piece itself, not one word of it, so two
        # letters count ("joanna@..." for "jo@..."). It is compared with the stand-in's
        # local part only: two letters are often found in a domain like example.com.
        local = value.split("@", 1)[0]
        return len(local) >= 2 and local in drawn.split("@", 1)[0]
    if entity_type not in ("DATE_OF_BIRTH", "POSTAL_ADDRESS", "IP_ADDRESS"):
        # A number: a stand-in that holds four of its digits in a row gives them away
        # ("6011000177582842" for the card digits in "219-09-1000-219-09-1001", "...830366"
        # for the last four of "4532015112830366", "+33 1 99 68 53 07" for
        # "+33 1 42 68 53 07"). Separators are left out on both sides, so a number written
        # in groups of under four digits is covered too. A date or a street number shares a
        # year or a house number by chance and gives nothing away. An IP address is left
        # out: its octets joined up ("10.0.0.9" and "10.0.0.5" both hold "1000") would
        # match without giving the address away. A stand-in that fails every redraw becomes
        # a tagged token instead.
        drawn_digits = re.sub(r"\D", "", drawn)
        value_digits = re.sub(r"\D", "", value)
        if entity_type == "PHONE" and (written := _phone_form(original)):
            # Both have the "00" of the notation, or the country code that a setting keeps.
            same = written[1] if settings.PHONE_STAND_IN_KEEPS_PREFIX else 2 if written[1] and value_digits[:2] == "00" else 0
            value_digits, drawn_digits = value_digits[same:], drawn_digits[same:]
        if (
            entity_type == "CREDIT_CARD"
            and _looks_like_card(value_digits)
            and value_digits[-4:] == drawn_digits[-4:]
            and value_digits[-5] != drawn_digits[-5:-4]
        ):
            # The last four stay on purpose (see `_same_last_four`).
            value_digits, drawn_digits = value_digits[:-4], drawn_digits[:-4]
        return any(value_digits[i : i + 4] in drawn_digits for i in range(len(value_digits) - 3))
    return False


class VaultEntryLimitExceeded(ValueError):
    """A session vault already holds VAULT_MAX_ENTRIES_PER_SESSION values.

    The request is refused (HTTP 413) rather than forwarded with a value left in place
    or the vault growing without bound. Carries the limit, never a value.
    """

    def __init__(self, limit: int) -> None:
        self.limit = limit
        super().__init__(f"Session vault holds the maximum of {limit} values")


def vault_entry_limit_message(limit: int) -> str:
    """The client-facing text of a vault_entry_limit_exceeded refusal, the same on every route."""
    return (
        f"This session already holds the most values one session may hold "
        f"(VAULT_MAX_ENTRIES_PER_SESSION={limit}). Start a new session with a new "
        "X-Session-ID, or raise VAULT_MAX_ENTRIES_PER_SESSION for this key."
    )


# JSON text writes a newline as a backslash and "n", and U+00A0 as a backslash, "u" and four
# hex digits. The detector reads such an escape as no word character before a value
# (pii_engine._ESCAPE_BODY), so a placeholder can sit right after one. Restoring must read it
# the same way, or the placeholder after "\n" stays in the reply.
_JSON_ESCAPE_LETTERS = frozenset("bfnrt")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
# The last character of an escape: a letter of the first kind, or a hex digit.
_JSON_ESCAPE_LAST_CHARS = _JSON_ESCAPE_LETTERS | _HEX_DIGITS


# An http(s) address after "](", with ")" as the second group when it ends in one, or a line break.
# No repeated group here: a possessive one is matched wrongly by Python 3.11.0 to 3.11.4
# (python/cpython#106052), and a plain one takes memory for every round.
_ADDRESS = re.compile(r"\]\((https?://[^\s)]+)(\)?)|\n")
# A value of plain words: "test", "admin", "wordpress2", "Ana Silva".
_WORDS = re.compile(r"[^\W\d_]+(?:[ ._-][^\W\d_]+)*\d{0,3}")
# What can be base64 or hex of four bytes or more.
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{6,}")
_HEX = re.compile(r"[0-9A-Fa-f]{8,}")
# The stand-in of a PASSWORD (_synthetic_for).
_PASSWORD_STAND_IN = re.compile(r"ref_[a-z2-9]{12}")
# A number so short that a long signature or id holds it by chance, with no letter or digit beside it.
_SHORT_NUMBER = re.compile(r"(?<![^\W_])[0-9]{4,7}(?![^\W_])")


def _decoded(text: str) -> Iterator[str]:
    """What the base64 and hex runs of `text` say. Where the encoded part of a run starts is not
    known (the path before it looks alike), so a run is read from each place in a group."""
    for run in _BASE64.findall(text):
        run = run.replace("-", "+").replace("_", "/")
        for start in range(4):
            part = run[start : len(run) - ((len(run) - start) % 4 == 1)]
            yield base64.b64decode(part + "=" * (-len(part) % 4)).decode("utf-8", "replace")
    for run in _HEX.findall(text):
        for start in range(2):
            yield bytes.fromhex(run[start : len(run) - (len(run) - start) % 2]).decode("utf-8", "replace")


def _parts(value: str) -> Tuple[str, ...]:
    """`value`, and its start up to a ")" as it stands at the end of a line (four characters or more)."""
    start, bracket, _ = value.partition(")")
    return (value, start + "\n") if bracket and len(start) >= 4 else (value,)


def json_escape_ends_at(text: str, end: int) -> bool:
    """Whether ``text[:end]`` ends with a whole JSON escape, however many backslashes start it.

    The escape is a backslash and b, f, n, r or t, or a backslash, "u" and four hex digits. A model
    that writes a file with "\\n" in it, such as source code or JSON, sends two backslashes in its tool
    arguments, and JSON inside those has four. The "n" could also be the first letter of a folder
    ("C:\\\\new"), but no folder is named "n" and then a stand-in.
    """
    for width in (2, 6):
        slash = end - width
        if slash < 0 or text[slash] != "\\":
            continue
        if width == 2:
            if text[end - 1] not in _JSON_ESCAPE_LETTERS:
                continue
        elif text[slash + 1] != "u" or not all(c in _HEX_DIGITS for c in text[slash + 2 : end]):
            continue
        return True
    return False


def hold_with_whole_escape(text: str, hold: int) -> int:
    """`hold` characters at the end of `text`, or more where that would cut a JSON escape in two:
    the "t" of "\\t" can be the start of a stand-in, and alone it reads as a letter before one."""
    cut = len(text) - hold
    for end in range(cut + 1, min(len(text), cut + 5) + 1):
        if json_escape_ends_at(text, end):
            start = end - 2 if text[end - 2] == "\\" else end - 6
            if start < cut:
                return len(text) - start
    return hold


def text_before_next(text: str) -> str:
    """The end of `text` that decides how a stand-in right after it is read.

    That is the longest JSON escape.
    """
    return text[-6:]


# The longest run of backslashes a stream holds back at the end of its text (see below).
MAX_HELD_BACKSLASHES = 64


def open_json_escape_length(text: str) -> int:
    """Characters at the end of streamed `text` that may be an escape whose end has not arrived.

    That is a run of backslashes, or a run whose last backslash starts "\\u" and up to three
    hex digits. A stream holds them back, so the escape and the placeholder after it reach
    `Vault.rehydrate` in one piece. Of a run longer than MAX_HELD_BACKSLASHES only the end is
    held: the backslashes before it decide nothing and can be emitted.
    """
    end = len(text)
    cut = end
    while cut > 0 and end - cut < 3 and text[cut - 1] in _HEX_DIGITS:
        cut -= 1
    if cut > 0 and text[cut - 1] == "u":
        cut -= 1
    else:
        cut = end
    start = cut
    while start > 0 and text[start - 1] == "\\":
        start -= 1
    run = cut - start
    return end - cut + min(run, MAX_HELD_BACKSLASHES) if run else 0


def _session_entry_cap() -> Optional[int]:
    """VAULT_MAX_ENTRIES_PER_SESSION under the caller's role; None when it is 0 (no cap)."""
    cap = int(getattr(settings, "VAULT_MAX_ENTRIES_PER_SESSION", 0) or 0)
    return cap if cap > 0 else None


class Vault:
    """Session-scoped bidirectional PII token mapping vault.

    Maintains deterministic bijective mappings between raw PII text values
    and temporary session tokens. Supports both bracketed structural tagging
    ([PERSON_1], [EMAIL_1]) and unbracketed synthetic entity swapping.

    Note: original PII values are held in plaintext in `original_to_token`/
    `token_to_original` for the vault's lifetime -- this class does NOT encrypt
    them. AES-256-GCM encryption elsewhere in the codebase (e.g.
    `engines/crypto_vault.py`, the stateless mutation engine's cipher) is
    separate from this vault's own token maps. Confidentiality of the in-memory
    mapping relies on process memory isolation (or, for `RedisVaultStore`, on
    Redis ACLs/TLS) and TTL-bounded lifetime, not on encryption at this layer.

    Thread-safe and supports multi-tenant namespace isolation.
    """

    # Whether the text this restores is JSON text, where an escape or a quote can end a URL.
    json_text: bool = False
    # Whether it is the input of a tool call, and no text that a client shows with its links.
    tool_input: bool = False
    # Text sent before every text that `rehydrate` gets: a URL that is still open.
    sent_url: str = ""

    def __init__(
        self,
        tenant_id: str = "default",
        session_id: str = "default",
        virtual_key_id: str = "default",
        synthetic: Optional[bool] = None,
        save_callback: Optional[Callable[[Vault], None]] = None,
    ) -> None:
        self.tenant_id: str = tenant_id
        self.session_id: str = session_id
        self.virtual_key_id: str = virtual_key_id
        self.synthetic: bool = synthetic if synthetic is not None else settings.ENABLE_SYNTHETIC_SWAPPING
        self.original_to_token: Dict[str, str] = {}
        self.token_to_original: Dict[str, str] = {}
        self.type_counters: Dict[str, int] = {}
        self.max_token_length: int = 0
        # Values redacted out of text the reply must never restore (tool definitions,
        # system and developer turns).
        # Kept out of `token_to_original` entirely, so no rehydration path can find them.
        self.one_way_original_to_token: Dict[str, str] = {}
        self._one_way_tokens: set[str] = set()
        # Tokens this vault must not hand out though it cannot restore them: taken by a
        # value another process minted, or ambiguous between stored formats.
        self._reserved_tokens: set[str] = set()
        self._lock: threading.Lock = threading.Lock()
        self.save_callback: Optional[Callable[[Vault], None]] = save_callback
        # Most values (restorable plus one-way) this vault may hold; None is no limit.
        # Set by the vault stores from VAULT_MAX_ENTRIES_PER_SESSION.
        self.max_entries: Optional[int] = None
        # Every proper prefix of every restorable token, so the stream's tail check costs
        # the length of the longest token, not the number of tokens. Rebuilt when
        # token_to_original was replaced or changed size behind the vault's back.
        self._token_prefixes: set[str] = set()
        self._indexed_map: Optional[Dict[str, str]] = None
        self._indexed_size: int = -1
        self._sorted_tokens: list[str] = []
        # The stand-ins as a model can also write them, and the values as the caller can.
        self._stand_in_layouts = OtherLayouts(_phone_form, json_escape_ends_at)
        self._value_layouts = OtherLayouts(_phone_form, json_escape_ends_at, to_stand_ins=True)
        # The first character of every restorable token, and a pattern that finds the next one
        # in a text. Kept with the index above.
        self._first_characters: set[str] = set()
        self._next_start: Optional[re.Pattern[str]] = None
        # The values found by a label or a heading, looked for in every text of the session.
        self.known_values = KnownValues()
        # Those a shared store holds: value -> "<digest of the detector settings>:<type>".
        self.stored_known: Dict[str, str] = {}
        # The first four characters of every value that long, with the lengths of the values that
        # start so. Kept for `_holds_a_value`, which adds the values the vault gained since.
        self._value_lengths: Dict[str, set[int]] = {}
        self._value_starts: set[str] = set()
        self._values_map: Optional[Dict[str, str]] = None
        self._values_seen: int = 0
        # The caller's URLs, inside which a reply gets its values (see reply_urls).
        self.own_urls = OwnUrls()
        # Each of them with its values restored, for `_is_the_callers`.
        self._own_written: Dict[str, str] = {}
        self._own_listed: list[str] = []
        # The type of each value, by its stand-in, for the marker a URL shows.
        self._token_types: Dict[str, str] = {}
        # The values that came from JSON text and are kept as written there, escapes included.
        self.json_written: set[str] = set()

    def _synthetic_seed(self, original_val: str, entity_type: str) -> int:
        """The seed for this value's stand-in, under a secret.

        This used to be `sha256(original_val)` with no secret, which meant the whole
        mapping could be recomputed offline: an audit recovered a real SSN from its
        stand-in in 0.1 seconds. It also made the stand-in identical for the same value
        in every tenant, so two redacted datasets could be joined on it.

        The vault's own identity is mixed in, so the same value looks different in
        different tenants, and the result stays stable within one vault, which is what
        invariant 9 requires.
        """
        material = "\x00".join(
            (self.tenant_id, self.virtual_key_id, self.session_id, entity_type, original_val)
        )
        digest = hmac.new(_synthetic_seed_key(), material.encode("utf-8"), hashlib.sha256)
        return int(digest.hexdigest()[:16], 16)

    def _resolve_collision(
        self, original_val: str, entity_type: str, token: str, current_count: int
    ) -> str:
        """A stand-in already in use, replaced by a free one.

        Re-seeds a bounded number of times. The tagged fallback is unique by
        construction, so this always terminates with a usable token.
        """
        for attempt in range(1, 8):
            retry_seed = self._synthetic_seed(f"{original_val}\x00{attempt}", entity_type)
            try:
                fake = _faker_ctx.get()
            except LookupError:
                fake = Faker()
                _faker_ctx.set(fake)
            fake.seed_instance(retry_seed)
            candidate = _stand_in(fake, entity_type, retry_seed, original_val)
            if self._usable_stand_in(candidate, original_val, entity_type):
                return candidate
        return f"[{entity_type}_{current_count}]"

    def _in_its_layout(self, original_val: str, entity_type: str) -> Optional[str]:
        """The stand-in of a value that the session has in another layout, in the layout of `original_val`:
        "(415) 555-0132" after "415-555-0132". The model then reads one number, and a reply that had it in that
        layout goes back to the provider as the model wrote it. Caller holds the lock."""
        if not self.synthetic or original_val[:1] == "[":
            return None
        held = self._value_layouts.read(self.original_to_token, self._token_types).whole(original_val)
        return held.written if held and self._usable_stand_in(held.written, original_val, entity_type) else None

    def _synthetic_candidates(self, original_val: str, entity_type: str):
        """The stand-ins `_mint_token` would try for this value, in order (9 at most)."""
        if same := self._in_its_layout(original_val, entity_type):
            yield same
        try:
            fake = _faker_ctx.get()
        except LookupError:
            fake = Faker()
            _faker_ctx.set(fake)
        seed = self._synthetic_seed(original_val, entity_type)
        fake.seed_instance(seed)
        yield _stand_in(fake, entity_type, seed, original_val)
        for attempt in range(1, 8):
            retry_seed = self._synthetic_seed(f"{original_val}\x00{attempt}", entity_type)
            fake.seed_instance(retry_seed)
            yield _stand_in(fake, entity_type, retry_seed, original_val)

    def _usable_stand_in(self, candidate: str, original_val: str, entity_type: str) -> bool:
        """Free in this session, and does not give the value away (see `_shares_text`)."""
        return not self._token_taken(candidate) and not _shares_text(candidate, original_val, entity_type)

    def _token_taken(self, token: str) -> bool:
        # Another value of the session is refused too: the provider would receive it as a
        # stand-in, and the reply would restore it as the wrong value.
        return (
            token in self.token_to_original
            or token in self._one_way_tokens
            or token in self._reserved_tokens
            or token in self.original_to_token
            or token in self.one_way_original_to_token
        )

    def _mint_token(self, original_val: str, entity_type: str) -> str:
        """A fresh token for `original_val`. Caller holds the lock."""
        current_count = self.type_counters.get(entity_type, 0) + 1
        self.type_counters[entity_type] = current_count
        if same := self._in_its_layout(original_val, entity_type):
            return same

        if self.synthetic:
            seed = self._synthetic_seed(original_val, entity_type)
            try:
                fake = _faker_ctx.get()
            except LookupError:
                fake = Faker()
                _faker_ctx.set(fake)

            fake.seed_instance(seed)
            token = _stand_in(fake, entity_type, seed, original_val)
        else:
            token = f"[{entity_type}_{current_count}]"

        # A collision would overwrite the reverse map and restore the earlier
        # value as the later one: two people become one. Faker draws from a
        # finite list, so this happens with ordinary data, not just adversarial
        # data -- 16 distinct names were enough. Re-seed until the stand-in is
        # free, then give up and fall back to a tagged token, which is unique by
        # construction. A stand-in that gives the value away ("Janet" for "Jane") is
        # re-seeded the same way, or the value would reach the provider inside it.
        if self._token_taken(token) or (self.synthetic and _shares_text(token, original_val, entity_type)):
            token = self._resolve_collision(original_val, entity_type, token, current_count)
        return token

    def _check_capacity(self) -> None:
        """Raises VaultEntryLimitExceeded when one more value would pass max_entries."""
        if self.max_entries is not None:
            held = len(self.original_to_token) + len(self.one_way_original_to_token)
            if held >= self.max_entries:
                raise VaultEntryLimitExceeded(self.max_entries)

    def _register_restorable(self, original_val: str, token: str) -> None:
        tokens = self.token_to_original
        index_current = tokens is self._indexed_map and len(tokens) == self._indexed_size
        is_new = token not in tokens
        self.original_to_token[original_val] = token
        tokens[token] = original_val
        self.max_token_length = max(self.max_token_length, len(token))
        if index_current and is_new:
            # Keep the index current instead of rebuilding it on the next delta.
            for k in range(1, len(token)):
                self._token_prefixes.add(token[:k])
            if token[:1] not in self._first_characters:
                self._index_first_characters({*self._first_characters, token[:1]})
            position = bisect.bisect_right(self._sorted_tokens, -len(token), key=lambda t: -len(t))
            self._sorted_tokens.insert(position, token)
            self._indexed_size = len(tokens)

    def _index_first_characters(self, characters: set[str]) -> None:
        self._first_characters = characters
        self._next_start = re.compile(f"[{re.escape(''.join(characters))}]") if any(characters) else None

    def _token_index(self) -> set[str]:
        """The proper-prefix set over token_to_original, rebuilt only when that changed."""
        tokens = self.token_to_original
        if tokens is not self._indexed_map or len(tokens) != self._indexed_size:
            prefixes: set[str] = set()
            for token in list(tokens):
                for k in range(1, len(token)):
                    prefixes.add(token[:k])
            self._token_prefixes = prefixes
            self._index_first_characters({token[:1] for token in list(tokens)})
            self._sorted_tokens = sorted(tokens, key=len, reverse=True)
            self._indexed_map = tokens
            self._indexed_size = len(tokens)
            self.max_token_length = max(self.max_token_length, max(map(len, tokens), default=0))
        return self._token_prefixes

    def tail_hold_length(self, text: str) -> int:
        """Characters at the end of `text` to hold back from a stream: they may be a token
        whose rest has not arrived yet.

        That is the longest end of `text` that is a proper prefix of a restorable token, or
        a complete token ending in a word character (the next chunk could extend it into
        an ordinary word, as "Maya" + "ns"). The cost depends on the longest token, not on
        how many tokens the vault holds.
        """
        if not text:
            return 0
        with self._lock:
            prefixes = self._token_index()
            tokens = self.token_to_original
            longest = self.max_token_length
            by_length = list(self._sorted_tokens)
            hold = other = self._layouts().hold(text)
        for k in range(min(len(text), longest), 0, -1):
            tail = text[-k:]
            if tail in prefixes or (tail in tokens and self._is_word_char(tail[-1])):
                hold = max(k, other)
                break
        # A complete token that runs into the held end is held whole. `rehydrate` leaves a
        # token that crosses the hold for later, so cutting there sent its first part out
        # unrestored: "…:c43b:64d9:" held "64d9:", the start of another IPv6 stand-in, and
        # the address before it reached the client as the stand-in.
        while hold:
            cut = len(text) - hold
            start = next(
                (
                    at
                    for at in range(max(0, cut - longest + 1), cut)
                    if text[at:cut] in prefixes
                    and any(len(t) > cut - at and text.startswith(t, at) for t in by_length)
                ),
                None,
            )
            if start is None:
                break
            hold = len(text) - start
        return hold

    def _saved(self) -> None:
        if self.save_callback:
            try:
                self.save_callback(self)
            except Exception as exc:
                # Type name only: a callback that stores the vault can fail with an error
                # that quotes what it was storing.
                logger.debug("Vault save_callback execution failed: %s", type(exc).__name__)

    def _allocate(self, original_val: str, entity_type: str, one_way: bool) -> str:
        """A new token for `original_val`, not used by any other value. Caller holds the lock.

        A store that shares vaults between processes overrides this to claim the token
        where every process can see the claim (see RedisVault).
        """
        token = self._mint_token(original_val, entity_type)
        note_new_value(entity_type)
        return token

    def get_or_create_token(self, original_val: str, entity_type: str) -> str:
        """Retrieves an existing token or generates a deterministic replacement.

        Args:
            original_val: The raw sensitive string (e.g. 'Jane Doe', '555-0199').
            entity_type: The detected entity classifier (e.g. 'PERSON', 'SSN').

        Returns:
            A deterministic session-unique token or synthetic word string.
        """
        _note_replaced_value(original_val, entity_type, one_way=False)
        with self._lock:
            if original_val in self.original_to_token:
                return self.original_to_token[original_val]

            # A value already redacted one-way gets a SECOND, restorable token rather
            # than unlocking the first. Sharing one token let a caller type a value they
            # guessed, ask the model to repeat the system prompt, and see the guess
            # restored there: a confirmation of the application's text.
            self._check_capacity()
            token = self._allocate(original_val, entity_type, one_way=False)
            self._token_types[token] = entity_type
            self._register_restorable(original_val, token)

        self._saved()
        return token

    def get_or_create_one_way_token(self, original_val: str, entity_type: str) -> str:
        """A token for a value the reply must never get back.

        Used for application-authored text: tool descriptions, system and developer
        turns. The token is never entered into `token_to_original`, so rehydration
        cannot restore it; a model that echoes it echoes a placeholder. A value the
        caller also sends on a restorable path gets a separate restorable token, never
        this one, so typing the value cannot unlock this occurrence.
        """
        _note_replaced_value(original_val, entity_type, one_way=True)
        with self._lock:
            if original_val in self.one_way_original_to_token:
                return self.one_way_original_to_token[original_val]

            self._check_capacity()
            token = self._allocate(original_val, entity_type, one_way=True)
            self.one_way_original_to_token[original_val] = token
            self._one_way_tokens.add(token)

        self._saved()
        return token

    def save_known(self, values: Dict[str, str], state: Tuple[Any, ...]) -> None:
        """Called after each request with the known values. A vault in this process keeps them itself."""

    def note_json_written(self, values: list[str]) -> None:
        """`values`, already in this vault, are held as JSON text writes them."""
        with self._lock:
            new = set(values) - self.json_written
            self.json_written = self.json_written | new
        if new:
            self._store_json_written(sorted(new))
            self._saved()

    def _store_json_written(self, new: list[str]) -> None:
        """Nothing to store: `dump_state` holds them."""

    def dump_state(self) -> Dict[str, Any]:
        """The vault's mappings as JSON-serialisable data, for a persistent store."""
        with self._lock:
            return {
                "original_to_token": dict(self.original_to_token),
                "token_to_original": dict(self.token_to_original),
                "one_way_original_to_token": dict(self.one_way_original_to_token),
                "type_counters": dict(self.type_counters),
                "token_types": dict(self._token_types),
                "max_token_length": self.max_token_length,
                "json_written": sorted(self.json_written),
            }

    def load_state(self, state: Dict[str, Any]) -> None:
        """Restores what `dump_state` produced."""
        with self._lock:
            self.original_to_token = state.get("original_to_token", {})
            self.token_to_original = state.get("token_to_original", {})
            self.one_way_original_to_token = state.get("one_way_original_to_token", {})
            self._one_way_tokens = set(self.one_way_original_to_token.values())
            self.type_counters = state.get("type_counters", {})
            self._token_types = state.get("token_types", {})
            self.max_token_length = state.get("max_token_length", 0)
            self.stored_known = state.get("stored_known", {})
            self.json_written = set(state.get("json_written", ()))

    def own_urls_changed(self, new: list[str], dropped: list[str]) -> None:
        """The caller sent URLs not remembered before. For a store that shares vaults."""

    def _in_a_url(self, token: str) -> str:
        """What a URL shows for a stand-in that is not restored: a tag as it is, and a marker for
        a made-up value, which a reader would take for a real one."""
        if token[0] == "[" and token[-1] == "]":
            return token
        if token not in self.token_to_original and (other := self._other_layout(token)):
            token = other.source
        entity_type = self._token_types.get(token)
        return f"[{entity_type}_REDACTED]" if entity_type else "[REDACTED]"

    def _is_word_char(self, c: str) -> bool:
        """Determines if character is an alphanumeric word character, including NFKC normalized Unicode."""
        if not c:
            return False
        folded = unicodedata.normalize("NFKC", c)
        if not (folded.isalnum() or folded == "_"):
            return False
        if len(folded) == 1:
            c = folded
        elif not c.isalnum():
            # It folds to several letters or digits ("\u2116" to "No") but is none itself.
            return False

        val = ord(c)
        # Exclude CJK ideographs, Hiragana, Katakana, and Hangul which don't use space boundaries
        if (0x3040 <= val <= 0x309F) or (0x30A0 <= val <= 0x30FF) or \
           (0x4E00 <= val <= 0x9FFF) or (0x3400 <= val <= 0x4DBF) or \
           (0x20000 <= val <= 0x2A6DF) or (0xAC00 <= val <= 0xD7AF):
            return False

        return True

    def _joins(self, edge: str, neighbour: str, side: int, token: str) -> bool:
        """Whether `neighbour`, next to the end `edge` of `token`, makes it part of a longer word.

        A value beside a letter of another script is found in a request, so its stand-in there
        has to be restored: "до555-010-7788". The rule never refuses more than `_is_word_char`,
        which `tail_hold_length` asks. `side` is the end of the neighbour's NFKC form that
        touches the token: -1 before it, 0 after it.
        """
        if not neighbour or not self._is_word_char(edge) or not self._is_word_char(neighbour):
            return False
        touching = unicodedata.normalize("NFKC", neighbour)[side]
        if touching.isascii() and (touching.isalnum() or touching == "_"):
            return True
        if any(c in "0123456789@_" for c in token):
            # A number, an address or a key: no word of any script holds it. The line above has
            # the characters of the detectors' own boundary (pii_engine._ASCII_LEFT_BOUNDARY).
            # Beside a digit of another script the restore is wider: a detector can take that
            # digit into the value, here the value is put back beside it.
            return False
        # A plain word, such as a name: "Mark" is part of "Markéting", not of "для Markа".
        edge_name, *names = (unicodedata.name(c, "") for c in (edge, touching, neighbour))
        return not edge_name.startswith("LATIN") or touching.isdecimal() or any(n.startswith("LATIN") for n in names)

    def _is_boundary_safe_chars(self, before: str, after: str, token: str) -> bool:
        """Whether `token` stands alone between these two characters ('' at an edge of the text)."""
        if self._joins(token[-1], after, 0, token):
            return False
        # The made-up value of a password is no word at all, and stands right behind the flag in "mysql -pS3cret".
        return not self._joins(token[0], before, -1, token) or _PASSWORD_STAND_IN.fullmatch(token) is not None

    def _is_boundary_safe(self, text: str, start: int, end: int, token: str) -> bool:
        """`_is_boundary_safe_chars` for the token at text[start:end]."""
        return self._is_boundary_safe_chars(text[start - 1 : start] if start else "", text[end : end + 1], token)

    def rehydrate(
        self,
        text: str,
        retention_length: int = 0,
        max_output_bytes: Optional[int] = None,
    ) -> str:
        """Replaces every stand-in in `text` with the value it stands for.

        `text` is read once, from left to right (see `restore_prefix`). A restored value is
        never read again, so a value that contains or equals another stand-in comes back
        as it was sent.

        Args:
            text: Input string containing redacted tokens or synthetic words.
            retention_length: Number of trailing characters at buffer boundary to protect.
                The text from the first stand-in that reaches into them is returned as it
                came.
            max_output_bytes: Optional fail-closed UTF-8 byte ceiling. The limit is
                checked before each replacement allocation so repeated short tokens
                cannot amplify into an unbounded result.

        Returns:
            Rehydrated text with tokens restored to original values.
        """
        if not text or not self.token_to_original:
            return text
        restored, consumed = self.restore_prefix(text, retention_length, max_output_bytes, self.sent_url)
        result = restored + text[consumed:]
        if retention_length == 0:
            result = self.check_images(result, text)[0]
        return result

    def _exact_stand_ins(self, text: str, first: int, stop: int) -> Iterator[Tuple[int, int]]:
        """The (start, end) of each stand-in in `text` that starts from `first` on and before `stop`.

        At each position it is the longest one that starts there and passes the word-boundary
        check, and reading goes on after it. The cost is the length of `text` times at most the
        length of the longest stand-in.
        """
        with self._lock:
            prefixes = self._token_index()
            longest = self.max_token_length
            next_start = self._next_start
        if next_start is None:
            return
        tokens = self.token_to_original
        length = len(text)
        escape_last_chars = _JSON_ESCAPE_LAST_CHARS
        boundary_safe = self._is_boundary_safe_chars
        last = first
        # Only places that hold the first character of a stand-in are looked at.
        for match in next_start.finditer(text, first):
            pos = match.start()
            if pos < last:
                continue  # inside the stand-in just found
            if pos >= stop:
                return
            before = text[pos - 1] if pos > 0 else ""
            match_end = 0
            end = pos + 1
            limit = min(length, pos + longest)
            while end <= limit:
                candidate = text[pos:end]
                if candidate in tokens:
                    after = text[end] if end < length else ""
                    if boundary_safe(before, after, candidate) or (
                        # A JSON escape ends in a letter or a hex digit, but it is no word:
                        # the stand-in after "\n" is restored.
                        before in escape_last_chars
                        and json_escape_ends_at(text, pos)
                        and boundary_safe("", after, candidate)
                    ) or (
                        # The value took a backslash with it, which stood after a letter: "CORP\\nancy@example.com".
                        tokens[candidate][:1] == "\\"
                        and boundary_safe("", after, candidate)
                    ):
                        match_end = end
                if candidate not in prefixes:
                    break
                end += 1
            if match_end:
                yield pos, match_end
                last = match_end

    def _layouts(self) -> OtherLayouts:
        """The other layouts of the stand-ins. Caller holds the lock."""
        return self._stand_in_layouts.read(self.token_to_original, self._token_types)

    def _other_layout(self, written: str, spelled: Callable[[str], str] = str) -> Optional[Found]:
        """The stand-in that `written`, a part of a reply, is in another layout, with the value in that layout."""
        with self._lock:
            return self._layouts().found(written, spelled)

    def other_layouts_in(self, text: str) -> list[str]:
        """The stand-ins that `text` has in another layout, as they are written there."""
        with self._lock:
            written = [text[found.start : found.end] for found in self._layouts().find(text)]
        return [each for each in written if each not in self.token_to_original]

    def _stand_ins(self, text: str, first: int, stop: int) -> Iterator[Tuple[int, int]]:
        """The (start, end) of each stand-in in `text`, as it was handed out or in another layout (see
        `same_value`), that starts from `first` on and before `stop`. Of two that overlap, the longer one."""
        with self._lock:
            others = [(found.start, found.end) for found in self._layouts().find(text, first) if found.start < stop]
        if not others:
            yield from self._exact_stand_ins(text, first, stop)
            return
        kept: list[Tuple[int, int]] = []
        for start, end in sorted([*self._exact_stand_ins(text, first, stop), *others]):
            if not kept or start >= kept[-1][1]:
                kept.append((start, end))
            elif end - start > kept[-1][1] - kept[-1][0]:
                kept[-1] = (start, end)
        yield from kept

    def stand_ins_in(self, text: str) -> list[Tuple[int, int]]:
        """The (start, end) of each stand-in that `restore_prefix` reads in `text`, in order."""
        if not text or not self.token_to_original:
            return []
        return list(self._stand_ins(text, 0, len(text)))

    def restore_prefix(
        self,
        text: str,
        retention_length: int = 0,
        max_output_bytes: Optional[int] = None,
        preceding: str = "",
        more: bool = False,
        in_urls: bool = False,
    ) -> Tuple[str, int]:
        """Restores the start of `text` and says how much of it was read.

        Returns `(restored, consumed)`: `restored` is `text[:consumed]` with each stand-in
        replaced by its value, and `text[consumed:]` is left for the caller as it came.

        The text is read once, from left to right. At each position the longest stand-in
        that starts there and passes the word-boundary check is replaced, and reading goes
        on after it in `text`. What a replacement writes is never read again. The boundary
        check reads the characters of `text` around the stand-in, and those of `preceding`,
        the text a stream already sent before `text` (see `text_before_next`).

        A stand-in that would end inside the trailing `retention_length` characters stops
        the read where it starts, so a stream never emits part of a stand-in; without one,
        the read stops where those characters begin.

        A stand-in inside a URL is not restored, unless the caller sent that URL or it is an IP
        address and the whole host (see `reply_urls` and `_in_a_url`).
        `more` says that text can follow. Then the read also stops at a stand-in in a URL that
        is not complete and can still be one the caller sent. `in_urls` restores in every URL, to
        look at the result.

        The cost is the length of `text` times at most the length of the longest stand-in,
        whatever the number of stand-ins the vault holds.
        """
        length = len(text)
        stop = length - retention_length if retention_length > 0 else length
        if not text or not self.token_to_original:
            stop = max(stop, 0)
            return text[:stop], stop
        skipped = len(preceding)

        # The byte accounting is a streaming-only safety boundary. A Unicode code point
        # occupies at most four UTF-8 bytes, so ordinary small deltas need only cheap length
        # arithmetic; exact encoding is deferred until an expansion approaches the ceiling.
        result_bytes: Optional[int] = None
        if max_output_bytes is not None:
            if length > max_output_bytes:
                raise ValueError("Rehydrated output exceeded maximum safe length")
            if length * 4 > max_output_bytes:
                result_bytes = len(text.encode("utf-8", "surrogatepass"))
                if result_bytes > max_output_bytes:
                    raise ValueError("Rehydrated output exceeded maximum safe length")

        tokens = self.token_to_original
        out_len = length  # length of the output if the read stopped here
        text = preceding + text
        length += skipped
        stop += skipped
        pieces: list[str] = []
        last = skipped  # text[skipped:last] is covered by pieces
        urls: Optional[ReplyUrls] = None
        for pos, match_end in self._stand_ins(text, skipped, stop):
            if retention_length > 0 and match_end > stop:
                # Reaches into the held end: leave it, and all after it, for later.
                stop = pos
                break
            if urls is None:
                urls = ReplyUrls(text, self.json_text)
            token = text[pos:match_end]
            original = self._value_at(text, pos, token, tokens)
            url = None if in_urls else urls.around(pos)
            if url and (self.json_text or self.tool_input):
                in_code = self.own_urls.in_source_code(text, urls, url[0], pos, match_end)
                if in_code is None and more:
                    stop = pos
                    break
                url = None if in_code else url
            if url:
                address = text[url[0] : min(url[1], url[0] + MAX_OWN_URL + 1)]
                host = address_is_host(text, url, (pos, match_end), original)
                if more and url[1] == length and (host is None or self.own_urls.may_hold(address, match_end - url[0])):
                    stop = pos
                    break
                if host is False and not self.own_urls.holds(address, match_end - url[0]):
                    original = self._in_a_url(token)
                    if original != token and any(map(str.isspace, token)):
                        # A made-up name with a space ended the URL there. The marker does it too.
                        if more and match_end == length:
                            stop = pos
                            break
                        # At the end of the text, or of the JSON string, nothing goes on after it.
                        after = text[match_end : match_end + 1]
                        original += "" if not after.strip() or (after == '"' and self.json_text) else " "

            if max_output_bytes is not None:
                projected_characters = out_len - len(token) + len(original)
                if projected_characters > max_output_bytes:
                    raise ValueError("Rehydrated output exceeded maximum safe length")
                if result_bytes is not None or projected_characters * 4 > max_output_bytes:
                    if result_bytes is None:
                        result_bytes = len("".join(pieces).encode("utf-8", "surrogatepass")) + len(
                            text[last:].encode("utf-8", "surrogatepass")
                        )
                    projected_bytes = (
                        result_bytes - len(token.encode("utf-8", "surrogatepass")) + len(original.encode("utf-8", "surrogatepass"))
                    )
                    if projected_bytes > max_output_bytes:
                        raise ValueError("Rehydrated output exceeded maximum safe length")
                    result_bytes = projected_bytes
            pieces.append(text[last:pos])
            pieces.append(original)
            out_len = out_len - len(token) + len(original)
            last = match_end

        end = max(stop, last)
        pieces.append(text[last:end])
        return "".join(pieces), end - skipped

    def _value_at(self, _text: str, _pos: int, token: str, tokens: Dict[str, str]) -> str:
        """What to write for the stand-in at `pos`. A view of the vault can go by the place."""
        if token not in tokens and (other := self._other_layout(token)):
            return other.written
        return tokens[token]

    def _holds_a_value(self, address: str, as_written: bool = False) -> bool:
        """Whether `address` contains a value of four characters or more, or the stand-in of one.

        Both are looked for as written and percent-encoded, and a value in base64 and hex too. The
        cost depends on the length of the address, not on how many values the vault holds: only a
        few values are looked for one by one.

        `check_images` ends an address at its first ")", so a value with one in it, such as
        "(212)555-0147", is also found by its part before that at the end of the address.

        A value of four to seven digits counts only where no letter or digit touches it: a long
        signature holds such a number by chance. Decoded text does not, so there it counts anywhere.

        `as_written` is for an address that the provider wrote so, with nothing restored in it. After
        `POSTGRES_PASSWORD: test`, "test" is a value, and a badge has ".../workflows/test.yml". The provider
        got a stand-in for the password, so that is the word and not the value: a value of plain words counts
        only in decoded text there.
        """
        plain = unquote_plus(address)
        if "REDACTED]" in plain:  # the marker of one (see `_in_a_url`)
            return True
        forms = [self.restore_prefix(form, in_urls=True)[0] for form in {address, plain}]
        written = "\n".join([*forms, ""])
        decoded = "\n".join([*_decoded(unquote(address)), ""])
        address = written + decoded
        numbers = set(_SHORT_NUMBER.findall(written))

        def counts(part: str, in_written: bool) -> bool:
            if not in_written:
                return True
            return not (as_written and _WORDS.fullmatch(part)) and (part in numbers or not _SHORT_NUMBER.fullmatch(part))

        with self._lock:
            values = self.original_to_token
            if len(values) <= 200:
                return any(
                    len(part) >= 4 and (part in decoded or (part in written and counts(part, True)))
                    for value in values
                    for part in _parts(value)
                )
            if values is not self._values_map or len(values) < self._values_seen:
                self._value_lengths, self._values_map, self._values_seen = {}, values, 0
                self._value_starts = set()
            if len(values) > self._values_seen:  # a dict keeps its order: the new ones are last
                for value in islice(values, self._values_seen, None):
                    if len(value) >= 4:
                        self._value_lengths.setdefault(value[:4], set()).add(len(value))
                    if ")" in value:
                        for start in _parts(value)[1:]:
                            self._value_lengths.setdefault(start[:4], set()).add(len(start))
                            self._value_starts.add(start)
                self._values_seen = len(values)
            return any(
                ((part := address[at : at + length]) in values or part in self._value_starts)
                and counts(part, at < len(written))
                for at in range(len(address) - 3)
                for length in self._value_lengths.get(address[at : at + 4], ())
            )

    def _is_the_callers(self, address: str) -> bool:
        """Whether `address`, with its values restored, is one that the caller sent."""
        urls = self.own_urls.listed()
        if urls != self._own_listed:
            known = self._own_written
            self._own_written = {url: known.get(url) or self.restore_prefix(url, in_urls=True)[0] for url in urls}
            self._own_listed = urls
        written = self._own_written.values()
        # `check_images` ends an address at its first ")".
        return address in written or ("(" in address and any(url.startswith(address + ")") for url in written))

    def block_image_exfiltration(self, result: str) -> str:
        """Replaces the address of a Markdown image that holds a value."""
        return self.check_images(result)[0]

    def check_images(self, text: str, provider_text: str = "") -> Tuple[str, int]:
        """`text` with the address of each Markdown image that holds a value replaced, and where in
        it an image starts that more text could still finish (its length if none).

        An address that the caller sent is shown: whoever wrote it knew the value in it. `provider_text` is
        what `text` was before its values were restored (see `_holds_a_value`).

        An image runs from a "![" to the first address on its line that ends in ")". The text is
        read once: an address that does not end so is passed over whole.
        """
        pieces: list[str] = []
        as_written: Optional[set[str]] = None
        done = 0
        at = image = text.find("![")
        while image >= 0 and (found := _ADDRESS.search(text, at)):
            at = found.end()
            address = found[1]
            if address and not found[2]:
                continue
            if address and self._holds_a_value(address) and not self._is_the_callers(address):
                if as_written is None:
                    as_written = {found[1] for found in _ADDRESS.finditer(provider_text)}
                if address in as_written and not self._holds_a_value(address, True):
                    at = image = text.find("![", at)
                    continue
                pieces += text[done : found.start(1)], "[IMAGE_EXFILTRATION_BLOCKED]"
                done = found.end(1)
            at = image = text.find("![", at)
        unfinished = len(text) - image if image >= 0 else 0
        result = "".join(pieces) + text[done:]
        return result, len(result) - unfinished


# Capacity bucket shared by every fingerprint not derived from a configured key.
_POOL_BUCKET = "\x00unconfigured-pool"


class VaultStore:
    """Thread-safe in-memory session vault store with LRU and TTL eviction.

    Capacity is shared fairly between virtual keys: when the store is full, the
    vault evicted is the oldest one of the key holding the MOST vaults (the
    requesting key's own on a tie). One key minting fresh session ids therefore
    evicts its own vaults, not another tenant's live sessions.

    Fingerprints not derived from a VALID_VIRTUAL_KEYS entry (BYOK, anonymous, any
    key the operator did not configure) share ONE pooled bucket for this accounting:
    minting many keys with one vault each grows the pool, not the number of tenants,
    so it cannot evict configured tenants. Inside the pool the same largest-first
    rule picks the victim.

    Attributes:
        max_capacity: Maximum number of active tenant session vaults.
        per_tenant_capacity: Maximum vaults one virtual key may hold (defaults to
            max_capacity, i.e. only the fair-share rule applies).
        ttl_seconds: Rolling TTL in seconds after which inactive session vaults expire.
    """

    def __init__(
        self,
        max_capacity: Optional[int] = None,
        ttl_seconds: Optional[int] = None,
        per_tenant_capacity: Optional[int] = None,
    ) -> None:
        self._sessions: OrderedDict[str, Vault] = OrderedDict()
        self._timestamps: Dict[str, float] = {}
        # Per-virtual-key LRU index over the same keys, and each key's owner.
        self._tenant_keys: Dict[str, OrderedDict[str, None]] = {}
        self._key_tenant: Dict[str, str] = {}
        self.max_capacity: int = max_capacity or settings.MAX_SESSION_VAULTS
        self.per_tenant_capacity: int = per_tenant_capacity or self.max_capacity
        self.ttl_seconds: int = ttl_seconds or settings.SESSION_TTL_SECONDS
        self._lock: threading.Lock = threading.Lock()
        # Vaults held by unconfigured fingerprints (the pooled bucket). Membership is
        # recorded per vault, so a reload of VALID_VIRTUAL_KEYS keeps the count exact.
        self._pool_size: int = 0
        self._pool_member: Dict[str, bool] = {}
        self._configured_cache: Tuple[Any, frozenset] = (None, frozenset())

    def _new_vault(self, session_id: str, virtual_key_id: str) -> Vault:
        return Vault(session_id=session_id, virtual_key_id=virtual_key_id)

    def _configured_tenants(self) -> frozenset:
        """Fingerprints of the configured virtual keys, recomputed when the set changes."""
        keys = settings.valid_virtual_keys_set
        cached_keys, fingerprints = self._configured_cache
        if cached_keys is not keys:
            from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id

            fingerprints = frozenset(get_virtual_key_id(key) for key in keys)
            self._configured_cache = (keys, fingerprints)
        return fingerprints

    def _bucket_sizes(self, configured: frozenset) -> Dict[str, int]:
        """Vault count per capacity bucket: each configured tenant, plus the pool."""
        sizes = {tenant: len(keys) for tenant, keys in self._tenant_keys.items() if tenant in configured}
        if self._pool_size:
            sizes[_POOL_BUCKET] = self._pool_size
        return sizes

    def _largest(self, sizes: Dict[str, int], preferred: str) -> Optional[str]:
        victim = preferred if preferred in sizes else None
        best = sizes[victim] if victim is not None else 0
        for name, size in sizes.items():
            if size > best:
                victim, best = name, size
        return victim

    def _evict_from_pool(self, virtual_key_id: str, configured: frozenset) -> bool:
        """Drops the oldest vault of the largest unconfigured tenant; False if none."""
        sizes = {tenant: len(keys) for tenant, keys in self._tenant_keys.items() if tenant not in configured}
        victim = self._largest(sizes, virtual_key_id)
        if victim is None:
            return False
        self._drop(next(iter(self._tenant_keys[victim])))
        return True

    def _drop(self, vault_key: str) -> None:
        """Removes one vault from every index. Caller holds the lock."""
        self._sessions.pop(vault_key, None)
        self._timestamps.pop(vault_key, None)
        if self._pool_member.pop(vault_key, False):
            self._pool_size -= 1
        tenant = self._key_tenant.pop(vault_key, None)
        if tenant is not None:
            keys = self._tenant_keys.get(tenant)
            if keys is not None:
                keys.pop(vault_key, None)
                if not keys:
                    del self._tenant_keys[tenant]

    def _evict_one_for(self, virtual_key_id: str) -> None:
        """Frees one slot at capacity: the oldest vault of the largest bucket."""
        configured = self._configured_tenants()
        requester = virtual_key_id if virtual_key_id in configured else _POOL_BUCKET
        victim = self._largest(self._bucket_sizes(configured), requester)
        if victim == _POOL_BUCKET and self._evict_from_pool(virtual_key_id, configured):
            return
        if victim is not None and victim in self._tenant_keys:
            self._drop(next(iter(self._tenant_keys[victim])))
            return
        # Always free a slot (e.g. pool counts stale after a key reload).
        if self._sessions:
            self._drop(next(iter(self._sessions)))

    def _evict_expired(self) -> None:
        """Full O(active-sessions) sweep evicting every orphaned, TTL-expired vault.

        This is the expensive pass: don't call it on the request hot path (see
        `get_vault`, which does a cheap O(1) per-key check instead). Intended to
        run periodically off-path via `run_eviction_loop`, so vaults that expire
        without ever being looked up again still get reclaimed instead of sitting
        in memory until LRU capacity eviction happens to reach them.
        """
        now = time.time()
        expired_keys = [k for k, ts in self._timestamps.items() if now - ts > self.ttl_seconds]
        for k in expired_keys:
            self._drop(k)

    async def run_eviction_loop(self, interval_seconds: float, stop_event: asyncio.Event) -> None:
        """Periodically sweeps expired session vaults in the background.

        Runs until `stop_event` is set. Each iteration is wrapped so one failed
        sweep can't silently kill the loop (matches the policy-watcher pattern
        in api/main.py's lifespan).
        """
        while not stop_event.is_set():
            try:
                with self._lock:
                    self._evict_expired()
            except Exception as exc:
                logger.error("Vault background eviction sweep failed: %s", type(exc).__name__)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval_seconds)
            except asyncio.TimeoutError:
                pass

    def _lookup(self, vault_key: str, now: float) -> Optional[Vault]:
        """The live vault under `vault_key`, refreshed, or None. Caller holds the lock."""
        ts = self._timestamps.get(vault_key)
        if ts is not None and now - ts > self.ttl_seconds:
            self._drop(vault_key)

        vault = self._sessions.get(vault_key)
        if vault is None:
            return None
        self._sessions.move_to_end(vault_key)
        tenant = self._key_tenant.get(vault_key)
        if tenant is not None and tenant in self._tenant_keys:
            self._tenant_keys[tenant].move_to_end(vault_key)
        self._timestamps[vault_key] = now
        return vault

    def get_existing_vault(self, session_id: Optional[str], virtual_key_id: str = "default") -> Optional[Vault]:
        """The session's vault if one exists. Never allocates (for rehydration lookups)."""
        if not session_id:
            return None
        with self._lock:
            return self._lookup(f"{virtual_key_id}:{session_id}", time.time())

    async def get_existing_vault_async(
        self, session_id: Optional[str], virtual_key_id: str = "default"
    ) -> Optional[Vault]:
        return self.get_existing_vault(session_id, virtual_key_id)

    def get_vault(self, session_id: Optional[str] = None, virtual_key_id: str = "default") -> Vault:
        """Retrieves or creates an in-memory session vault enforcing TTL eviction.

        Only performs an O(1) check of the requested key's own timestamp (not a
        scan of all active sessions), so per-request latency doesn't grow as the
        number of concurrent sessions climbs toward `max_capacity`. The full
        multi-key sweep that actually reclaims memory from sessions that never
        get looked up again runs separately via `run_eviction_loop`.

        Args:
            session_id: Unique client session identifier.
            virtual_key_id: Tenant or virtual key identifier for namespace isolation.

        Returns:
            The session-bound Vault instance.
        """
        if not session_id:
            vault = Vault(virtual_key_id=virtual_key_id)
            vault.max_entries = _session_entry_cap()
            return vault

        vault_key = f"{virtual_key_id}:{session_id}"
        now = time.time()
        with self._lock:
            existing = self._lookup(vault_key, now)
            if existing is not None:
                existing.max_entries = _session_entry_cap()
                return existing

            # Capacity: a key at its own cap evicts its own oldest vault; a full
            # store evicts from the largest tenant (fair share), never globally.
            # The pool as a whole is held to the per-tenant cap too.
            own = self._tenant_keys.get(virtual_key_id)
            if own is not None and len(own) >= self.per_tenant_capacity:
                self._drop(next(iter(own)))
            pooled = virtual_key_id not in self._configured_tenants()
            if pooled and self._pool_size >= self.per_tenant_capacity:
                self._evict_from_pool(virtual_key_id, self._configured_tenants())
            while len(self._sessions) >= self.max_capacity:
                self._evict_one_for(virtual_key_id)

            new_vault = self._new_vault(session_id, virtual_key_id)
            new_vault.max_entries = _session_entry_cap()
            self._sessions[vault_key] = new_vault
            self._timestamps[vault_key] = now
            self._tenant_keys.setdefault(virtual_key_id, OrderedDict())[vault_key] = None
            self._key_tenant[vault_key] = virtual_key_id
            if pooled:
                self._pool_member[vault_key] = True
                self._pool_size += 1
            return new_vault

    async def get_vault_async(self, session_id: Optional[str] = None, virtual_key_id: str = "default") -> Vault:
        """Async-compatible interface for retrieving in-memory vault."""
        return self.get_vault(session_id, virtual_key_id)

    def clear_session(self, session_id: str, virtual_key_id: str = "default") -> bool:
        """Removes a session vault from the in-memory cache. True when there was one."""
        vault_key = f"{virtual_key_id}:{session_id}"
        with self._lock:
            held = vault_key in self._sessions
            self._drop(vault_key)
            return held

    async def clear_session_async(self, session_id: str, virtual_key_id: str = "default") -> bool:
        return self.clear_session(session_id, virtual_key_id)


# Redis layout of a session vault since 1.8.0: one hash per (virtual key id, session id).
# Each new value adds one field, so it costs one or two small writes, never a rewrite of
# the whole vault. Fields:
#   t:<token>  -> "<r|w>:<entity type>:<value>". The claim, written with HSETNX, so
#                 exactly one value ever owns a token. r = restorable, w = one-way.
#   c:<type>   -> last structural-tag number handed out for that entity type (HINCRBY).
#   u:<url>    -> when the caller sent this URL (see reply_urls.OwnUrls). A
#                 version that does not know the field leaves it alone.
#   n          -> entries in the session (restorable and one-way), counted atomically
#                 with HINCRBY before a claim is written. VAULT_MAX_ENTRIES_PER_SESSION is
#                 enforced against this count, so it holds across requests and replicas.
# Everything else (value -> token, counts per type) is derived from the claims on load.
# A value minted by two requests at once gets two tokens; both restore to that value.
# 1.7.3 kept one JSON document under `<virtual key id>:<session id>`. It is still read
# (and its TTL renewed), never written, so 1.7.3 and 1.8.0 replicas can share a Redis
# during a rolling upgrade.
# With STORED_VALUES_ENCRYPTION_KEYS the fields that hold a value are encrypted (see
# stored_values.py). Everything here works on their clear form; `SessionFields` translates.
# A 1.7.3 document is not encrypted: it goes with its session.
REDIS_VAULT_KEY_PREFIX = "vault:v2:"


def _redis_vault_keys(session_id: str, virtual_key_id: str) -> Tuple[str, str]:
    """(1.8.0 hash key, 1.7.3 document key) for one session."""
    legacy = f"{virtual_key_id}:{session_id}"
    return REDIS_VAULT_KEY_PREFIX + legacy, legacy


def _parse_redis_vault(fields: Any, legacy_raw: Any) -> Tuple[Dict[str, Any], set[str], Dict[str, int]]:
    """(vault state, reserved tokens, tag counters to seed) from what Redis holds. Never raises.

    A token is restorable only when its claim says so. A token the two formats give to
    different values is restored by neither and never handed out again.
    """
    claimed: Dict[str, Tuple[str, str]] = {}
    stored_known: Dict[str, str] = {}
    json_written: list[str] = []
    token_types: Dict[str, str] = {}
    minted: Dict[str, int] = {}
    numbering: Dict[str, int] = {}
    if isinstance(fields, dict):
        for name, value in fields.items():
            if not isinstance(name, str) or not isinstance(value, str):
                continue
            prefix, _, rest = name.partition(":")
            if prefix == "t":
                parts = value.split(":", 2)
                # An empty token or value is never written by a claim; one in the hash
                # would match everywhere in every reply.
                if len(parts) == 3 and parts[0] in ("r", "w") and rest and parts[2]:
                    claimed[rest] = (parts[0], parts[2])
                    token_types[rest] = parts[1]
                    minted[parts[1]] = minted.get(parts[1], 0) + 1
            elif prefix == "k" and rest:
                stored_known[rest] = value
            elif prefix == "j" and rest:
                json_written.append(rest)
            elif prefix == "c":
                try:
                    numbering[rest] = int(value)
                except ValueError:
                    pass

    reserved: set[str] = set()
    legacy_counters: Dict[str, int] = {}
    legacy_index: Dict[str, str] = {}
    legacy: Any = None
    if legacy_raw:
        try:
            legacy = json.loads(legacy_raw)
        except (ValueError, TypeError):
            legacy = None
    if isinstance(legacy, dict):
        for source, kind in (("token_to_original", "r"), ("one_way_original_to_token", "w")):
            entries = legacy.get(source)
            if not isinstance(entries, dict):
                continue
            for a, b in entries.items():
                token, original = (a, b) if kind == "r" else (b, a)
                if not isinstance(token, str) or not isinstance(original, str) or not token or not original:
                    continue
                if token in claimed and claimed[token] != (kind, original):
                    reserved.add(token)
                else:
                    claimed.setdefault(token, (kind, original))
        index = legacy.get("original_to_token")
        if isinstance(index, dict):
            legacy_index = {v: t for v, t in index.items() if isinstance(v, str) and isinstance(t, str)}
        types = legacy.get("type_counters")
        if isinstance(types, dict):
            legacy_counters = {t: c for t, c in types.items() if isinstance(t, str) and isinstance(c, int)}

    for token in reserved:
        claimed.pop(token, None)
    token_to_original = {t: v for t, (k, v) in claimed.items() if k == "r"}
    # Prefer the token 1.7.3 indexed for a value, so its replies and ours agree.
    original_to_token = {v: t for v, t in legacy_index.items() if token_to_original.get(t) == v}
    for token, original in sorted(token_to_original.items()):
        original_to_token.setdefault(original, token)
    one_way: Dict[str, str] = {}
    for token, (kind, original) in sorted(claimed.items()):
        if kind == "w":
            one_way.setdefault(original, token)

    type_counters = dict(minted)
    for entity_type, count in legacy_counters.items():
        type_counters[entity_type] = max(type_counters.get(entity_type, 0), count)
    state = {
        "original_to_token": original_to_token,
        "token_to_original": token_to_original,
        "one_way_original_to_token": one_way,
        "type_counters": type_counters,
        "token_types": token_types,
        "max_token_length": max((len(t) for t in token_to_original), default=0),
        "stored_known": stored_known,
        "json_written": json_written,
    }
    seed = {t: c for t, c in legacy_counters.items() if c > numbering.get(t, 0)}
    # One-way tokens are taken too, and a second token for a value stays taken.
    reserved |= {t for t, (k, _) in claimed.items() if k == "w"}
    return state, reserved, seed


# A value HINCRBY can count from: a whole number in the signed 64-bit range, written the
# way Redis writes one (no "+", no leading zeros, no spaces).
_REDIS_INTEGER = re.compile(r"0|-?[1-9][0-9]{0,18}")


def _is_redis_integer(value: Any) -> bool:
    return isinstance(value, str) and _REDIS_INTEGER.fullmatch(value) is not None and -(2**63) <= int(value) < 2**63


def _counter_repairs(fields: Any, held: int, type_counters: Dict[str, int]) -> Dict[str, int]:
    """Counters in the hash that HINCRBY cannot count from, with the value to set instead.

    Every new value counts the entry count ("n") up, and a structural tag counts its
    type's number ("c:<type>") up. One that is not a whole number made every new value of
    the session fail until the hash expired, and each request renewed its TTL. The count
    is set again from the entries the hash holds; a negative count is set again too, as
    it would let the session pass VAULT_MAX_ENTRIES_PER_SESSION. A tag number is set from
    the tags of that type the hash holds; a number already taken is skipped when it is
    claimed, so the value only saves round trips.
    """
    repairs: Dict[str, int] = {}
    if not isinstance(fields, dict):
        return repairs
    for name, value in fields.items():
        if name == "n" and _unusable_counter(name, value):
            repairs[name] = held
        elif isinstance(name, str) and name.startswith("c:") and _unusable_counter(name, value):
            repairs[name] = type_counters.get(name[2:], 0)
    return repairs


def _unusable_counter(name: str, value: Any) -> bool:
    """Whether HINCRBY cannot count from this stored counter (or, for "n", it is negative)."""
    if not _is_redis_integer(value):
        return True
    return name == "n" and int(value) < 0


def _type_name(reply: Any) -> str:
    """A TYPE reply as text, whether the client decodes replies or not."""
    return reply.decode("ascii", "replace") if isinstance(reply, bytes) else str(reply)


def _unreadable_types(key_type: Any, legacy_type: Any) -> Tuple[bool, bool]:
    """(the hash key is not a hash, the 1.7.3 key is not a string), from TYPE replies."""
    return _type_name(key_type) not in ("hash", "none"), _type_name(legacy_type) not in ("string", "none")


class RedisVault(Vault):
    """A session vault whose entries live in a Redis hash shared by every replica.

    Each new value claims its token with HSETNX before the token is used, so two
    requests in one session, on any replicas, can never give one token to two values.
    A new value costs one round trip (synthetic stand-in) or two (structural tag number
    first). Called from the request walk, which runs in a worker thread, so the calls use
    the synchronous client.
    """

    def __init__(
        self,
        client: Any,
        redis_key: str,
        ttl: int,
        session_id: str,
        virtual_key_id: str,
        fields: Optional[SessionFields] = None,
    ) -> None:
        super().__init__(session_id=session_id, virtual_key_id=virtual_key_id)
        self._client = client
        self._redis_key = redis_key
        self._ttl = ttl
        self._fields = SessionFields(redis_key) if fields is None else fields

    def _stored(self, fields: Dict[str, str]) -> Dict[str, str]:
        """`fields`, by their clear names, as they are written to Redis."""
        return dict(self._fields.stored(name, content) for name, content in fields.items())

    def _put(self, pipe: Any, fields: Dict[str, str]) -> None:
        """Writes `fields`, whose names hold a value, and removes the same fields in their other forms, in clear
        text or under another key. So the last one written is the only one, whichever replica reads it."""
        stored = self._stored(fields)
        pipe.hset(self._redis_key, mapping=stored)
        others = [name for field in fields for name in self._fields.names(field) if name not in stored]
        if others:
            pipe.hdel(self._redis_key, *others)

    def own_urls_changed(self, new: list[str], dropped: list[str]) -> None:
        try:
            with self._client.pipeline(transaction=False) as pipe:
                self._put(pipe, {"u:" + url: str(time.time_ns()) for url in new})
                if dropped:
                    pipe.hdel(self._redis_key, *(name for url in dropped for name in self._fields.names("u:" + url)))
                pipe.expire(self._redis_key, self._ttl)
                pipe.execute()
        except Exception as exc:  # noqa: BLE001
            # Without them a later reply shows a placeholder in these URLs. Type name only.
            logger.warning("The URLs of a request were not stored (%s)", type(exc).__name__)

    def _store_json_written(self, new: list[str]) -> None:
        try:
            with self._client.pipeline(transaction=False) as pipe:
                self._put(pipe, {"j:" + value: "1" for value in new})
                pipe.expire(self._redis_key, self._ttl)
                pipe.execute()
        except Exception as exc:  # noqa: BLE001
            # Without it a later request restores these values with their escapes escaped again.
            logger.warning("How the values of a request were written was not stored (%s)", type(exc).__name__)

    def _claim(self, token: str, claim: str) -> Optional[str]:
        """Claims `token` for `claim` ("<r|w>:<type>:<value>").

        Returns "new" when this call wrote the claim, "existing" when another request had
        already claimed this token for this same value (a synthetic stand-in is derived
        from the value, so both requests pick it), or None when another value owns it.
        """
        field = "t:" + token
        with self._client.pipeline(transaction=False) as pipe:
            pipe.hsetnx(self._redis_key, *self._fields.stored(field, claim))
            pipe.expire(self._redis_key, self._ttl)
            won, _ = pipe.execute()
        if won:
            return "new"
        held = self._client.hget(self._redis_key, field)
        if held is not None and self._fields.open(held, field) == claim:
            return "existing"
        self._reserved_tokens.add(token)
        return None

    def save_known(self, values: Dict[str, str], state: Tuple[Any, ...]) -> None:
        """Stores the values that are new or found with other settings, in one round trip."""
        digest = state_digest(state)
        records = {"k:" + value: f"{digest}:{entity_type}" for value, entity_type in list(values.items())}
        new = {field: record for field, record in records.items() if self.stored_known.get(field[2:]) != record}
        if new:
            with self._client.pipeline(transaction=False) as pipe:
                self._put(pipe, new)
                pipe.expire(self._redis_key, self._ttl)
                pipe.execute()
            self.stored_known.update({field[2:]: record for field, record in new.items()})

    def _reserve_entry(self) -> None:
        """Counts one more entry in the session, atomically; refuses past max_entries.

        HINCRBY returns the count after this request's increment, so of several requests
        racing for the last slot exactly one sees a count within the limit. A refused
        increment is taken back at once and nothing has been written for it.
        """
        count = int(self._client.hincrby(self._redis_key, "n", 1))
        if self.max_entries is not None and count > self.max_entries:
            self._client.hincrby(self._redis_key, "n", -1)
            raise VaultEntryLimitExceeded(self.max_entries)

    def _allocate(self, original_val: str, entity_type: str, one_way: bool) -> str:
        claim = f"{'w' if one_way else 'r'}:{entity_type}:{original_val}"
        # The slot is reserved before any claim is written, so a refusal never has to
        # remove a claim (and so never removes a placeholder another request may use).
        self._reserve_entry()
        # On an error the slot is kept: the claim may have been written before the error
        # reached us, and a count one too high can only refuse early, never let a session
        # past the limit.
        token, outcome = self._claim_a_token(original_val, entity_type, claim)
        if outcome == "existing":
            # The value already had this token: no new entry, so give the slot back.
            self._client.hincrby(self._redis_key, "n", -1)
        else:
            # Counted only on the store's own answer: of several processes that claim one
            # value, only the one whose claim was written counts it.
            note_new_value(entity_type)
        self.type_counters[entity_type] = self.type_counters.get(entity_type, 0) + 1
        return token

    def _claim_a_token(self, original_val: str, entity_type: str, claim: str) -> Tuple[str, str]:
        if self.synthetic:
            for candidate in self._synthetic_candidates(original_val, entity_type):
                if self._usable_stand_in(candidate, original_val, entity_type):
                    outcome = self._claim(candidate, claim)
                    if outcome:
                        return candidate, outcome
        while True:
            number = int(self._client.hincrby(self._redis_key, "c:" + entity_type, 1))
            candidate = f"[{entity_type}_{number}]"
            if not self._token_taken(candidate):
                outcome = self._claim(candidate, claim)
                if outcome:
                    return candidate, outcome


# With encryption on, a hash with more fields than this is read in a worker thread.
_FIELDS_READ_INLINE = 500


def _log_unreadable(drop: bool, skip: bool) -> None:
    if drop:
        logger.warning("Stored session vault is not a Redis hash; it is removed and a new vault started")
    if skip:
        logger.warning("Stored 1.7.3 session document is not a Redis string; it is ignored")


class RedisVaultStore:
    """Distributed Redis-backed session vault store with rolling TTLs.

    Supports horizontal multi-instance scaling using async and sync Redis pools. The
    layout is described at REDIS_VAULT_KEY_PREFIX.
    """

    def __init__(self, redis_url: str) -> None:
        # Here and not in the clients, so that no request waits for it.
        try:
            import redis.asyncio  # noqa: F401
        except ImportError as exc:
            raise ImportError("Redis is required when REDIS_URL is set. Run `pip install redis`.") from exc
        self.redis_url: str = redis_url
        self.ttl: int = settings.SESSION_TTL_SECONDS
        self._sync_client: Optional[redis.Redis] = None
        self._async_client: Optional[aioredis.Redis] = None

    @property
    def sync_client(self) -> redis.Redis:
        """Lazy-loaded synchronous Redis client (used by token minting, off the event loop)."""
        if self._sync_client is None:
            import redis

            self._sync_client = redis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_timeout=5.0,
                socket_connect_timeout=2.0,
            )
        return self._sync_client

    @property
    def async_client(self) -> aioredis.Redis:
        """Lazy-loaded asynchronous Redis client with connection pooling."""
        if self._async_client is None:
            import redis.asyncio as aioredis

            self._async_client = aioredis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_timeout=5.0,
                socket_connect_timeout=2.0
            )
        return self._async_client

    def _build(
        self, session_id: str, virtual_key_id: str, key: str, fields: Any, legacy_raw: Any
    ) -> Tuple[RedisVault, Dict[str, int], Optional[int], Dict[str, int], Dict[str, str]]:
        """(vault, tag counters to seed, entry count to seed or None, counters to repair, fields to encrypt again)."""
        translate = SessionFields(key)
        fields, unreadable, outdated = translate.read(fields if isinstance(fields, dict) else {})
        state, reserved, seed_counters = _parse_redis_vault(fields, legacy_raw)
        vault = RedisVault(self.sync_client, key, self.ttl, session_id, virtual_key_id, translate)
        vault.load_state(state)
        vault._reserved_tokens = reserved | unreadable
        sent = {n[2:]: str(at) for n, at in (fields or {}).items() if isinstance(n, str) and n.startswith("u:")}
        vault.own_urls.add(sorted(sent, key=lambda url: (len(sent[url]), sent[url])))
        vault.max_entries = _session_entry_cap()
        # The first 1.8.0 load of a session starts the count at the entries already held,
        # in the hash and in a 1.7.3 document. HSETNX: a count that exists is never reset.
        held = len(state["token_to_original"]) + len(set(state["one_way_original_to_token"].values())) + len(unreadable)
        has_count = isinstance(fields, dict) and "n" in fields
        repairs = _counter_repairs(fields, held, state["type_counters"])
        return vault, seed_counters, (held if held and not has_count else None), repairs, outdated

    def _read(self, key: str, legacy_key: str) -> Tuple[Any, Any]:
        """(hash fields, 1.7.3 document) for one session, renewing both TTLs."""
        try:
            with self.sync_client.pipeline(transaction=False) as pipe:
                pipe.hgetall(key)
                pipe.get(legacy_key)
                pipe.expire(key, self.ttl)
                pipe.expire(legacy_key, self.ttl)
                fields, legacy_raw, _, _ = pipe.execute()
            return fields, legacy_raw
        except redis_errors("ResponseError"):
            # Redis answered with an error. When one of the keys holds a type the vault
            # cannot read, read around it; any other error is the store's and is raised.
            drop, skip = _unreadable_types(self.sync_client.type(key), self.sync_client.type(legacy_key))
            if not (drop or skip):
                raise
            _log_unreadable(drop, skip)
            if drop:
                self._drop_if_not_hash(key)
            fields = self.sync_client.hgetall(key)
            legacy_raw = None if skip else self.sync_client.get(legacy_key)
            self.sync_client.expire(key, self.ttl)
            if not skip:
                self.sync_client.expire(legacy_key, self.ttl)
            return fields, legacy_raw

    def _drop_if_not_hash(self, key: str) -> None:
        """Deletes `key` if it still holds something other than a hash. In a WATCH/MULTI
        transaction, so a hash another request has just started there is never deleted."""
        with self.sync_client.pipeline(transaction=True) as pipe:
            try:
                pipe.watch(key)
                if _type_name(pipe.type(key)) not in ("hash", "none"):
                    pipe.multi()
                    pipe.delete(key)
                    pipe.execute()
            except redis_errors("WatchError"):
                pass  # changed meanwhile: it is read as it is now

    async def _read_async(self, key: str, legacy_key: str) -> Tuple[Any, Any]:
        """`_read`, on the async client."""
        client = self.async_client
        try:
            async with client.pipeline(transaction=False) as pipe:
                pipe.hgetall(key)
                pipe.get(legacy_key)
                pipe.expire(key, self.ttl)
                pipe.expire(legacy_key, self.ttl)
                fields, legacy_raw, _, _ = await pipe.execute()
            return fields, legacy_raw
        except redis_errors("ResponseError"):
            drop, skip = _unreadable_types(await client.type(key), await client.type(legacy_key))
            if not (drop or skip):
                raise
            _log_unreadable(drop, skip)
            if drop:
                await self._drop_if_not_hash_async(key)
            fields = await client.hgetall(key)
            legacy_raw = None if skip else await client.get(legacy_key)
            await client.expire(key, self.ttl)
            if not skip:
                await client.expire(legacy_key, self.ttl)
            return fields, legacy_raw

    async def _drop_if_not_hash_async(self, key: str) -> None:
        """`_drop_if_not_hash`, on the async client."""
        async with self.async_client.pipeline(transaction=True) as pipe:
            try:
                await pipe.watch(key)
                if _type_name(await pipe.type(key)) not in ("hash", "none"):
                    pipe.multi()
                    pipe.delete(key)
                    await pipe.execute()
            except redis_errors("WatchError"):
                pass

    def _encrypt_again(self, key: str, outdated: Dict[str, str], fields: SessionFields) -> None:
        """Writes fields that are in clear text, or under an older key, again under the key that encrypts.

        In a WATCH/MULTI transaction and only while they are as they were read, so a session that is
        deleted meanwhile does not come back. The request goes on when it fails: the fields can still
        be read, and the next load of the session tries again. A field that is there under the key that
        encrypts already is newer, so only the outdated one is removed.
        """
        write, delete = fields.renewed(outdated)
        names, new_names = list(outdated), [name for name in write if name not in outdated]
        try:
            with self.sync_client.pipeline(transaction=True) as pipe:
                for _ in range(3):
                    try:
                        pipe.watch(key)
                        held = pipe.hmget(key, names + new_names)
                        if held[: len(names)] != [outdated[name] for name in names]:
                            return
                        there = {name for name, content in zip(new_names, held[len(names) :]) if content is not None}
                        missing = {name: content for name, content in write.items() if name not in there}
                        pipe.multi()
                        if missing:
                            pipe.hset(key, mapping=missing)
                        if delete:
                            pipe.hdel(key, *delete)
                        pipe.expire(key, self.ttl)
                        pipe.execute()
                        return
                    except redis_errors("WatchError"):
                        continue  # another request of the session wrote a value
        except Exception as exc:  # noqa: BLE001
            # Type name only: a redis-py pipeline error quotes the failed command.
            logger.warning("Stored values could not be encrypted again (%s)", type(exc).__name__)

    def _repair(self, key: str, repairs: Dict[str, int]) -> None:
        """Sets counters HINCRBY cannot count from, unless another request changed the hash first."""
        with self.sync_client.pipeline(transaction=True) as pipe:
            try:
                pipe.watch(key)
                names = list(repairs)
                current = pipe.hmget(key, names)
                todo = {n: repairs[n] for n, value in zip(names, current) if value is not None and _unusable_counter(n, value)}
                if todo:
                    pipe.multi()
                    pipe.hset(key, mapping=todo)
                    pipe.expire(key, self.ttl)
                    pipe.execute()
                    logger.warning("Session vault counters were not whole numbers; set again from the stored entries")
            except redis_errors("WatchError"):
                # Changed meanwhile; the next load of the session checks again.
                pass

    async def _repair_async(self, key: str, repairs: Dict[str, int]) -> None:
        """`_repair`, on the async client."""
        async with self.async_client.pipeline(transaction=True) as pipe:
            try:
                await pipe.watch(key)
                names = list(repairs)
                current = await pipe.hmget(key, names)
                todo = {n: repairs[n] for n, value in zip(names, current) if value is not None and _unusable_counter(n, value)}
                if todo:
                    pipe.multi()
                    pipe.hset(key, mapping=todo)
                    pipe.expire(key, self.ttl)
                    await pipe.execute()
                    logger.warning("Session vault counters were not whole numbers; set again from the stored entries")
            except redis_errors("WatchError"):
                pass

    def get_vault(self, session_id: Optional[str] = None, virtual_key_id: str = "default") -> Vault:
        """Synchronous vault retrieval for backward compatibility and sync tests."""
        if not session_id:
            vault = Vault(virtual_key_id=virtual_key_id)
            vault.max_entries = _session_entry_cap()
            return vault

        key, legacy_key = _redis_vault_keys(session_id, virtual_key_id)
        fields, legacy_raw = self._read(key, legacy_key)
        vault, seed_counters, seed_count, repairs, outdated = self._build(session_id, virtual_key_id, key, fields, legacy_raw)
        if seed_counters or seed_count is not None:
            with self.sync_client.pipeline(transaction=False) as pipe:
                for entity_type, count in seed_counters.items():
                    pipe.hsetnx(key, "c:" + entity_type, count)
                if seed_count is not None:
                    pipe.hsetnx(key, "n", seed_count)
                pipe.expire(key, self.ttl)
                pipe.execute()
        if repairs:
            self._repair(key, repairs)
        if outdated:
            self._encrypt_again(key, outdated, vault._fields)
        return vault

    async def get_vault_async(self, session_id: Optional[str] = None, virtual_key_id: str = "default") -> Vault:
        """Non-blocking async Redis vault retrieval using redis.asyncio."""
        if not session_id:
            vault = Vault(virtual_key_id=virtual_key_id)
            vault.max_entries = _session_entry_cap()
            return vault

        key, legacy_key = _redis_vault_keys(session_id, virtual_key_id)
        fields, legacy_raw = await self._read_async(key, legacy_key)
        if fields and len(fields) > _FIELDS_READ_INLINE and keys_in_force().by_id:
            built = await asyncio.to_thread(self._build, session_id, virtual_key_id, key, fields, legacy_raw)
        else:
            built = self._build(session_id, virtual_key_id, key, fields, legacy_raw)
        vault, seed_counters, seed_count, repairs, outdated = built
        if seed_counters or seed_count is not None:
            # Tag numbers continue after the ones 1.7.3 handed out in this session, and the
            # entry count starts at the entries already held.
            async with self.async_client.pipeline(transaction=False) as pipe:
                for entity_type, count in seed_counters.items():
                    pipe.hsetnx(key, "c:" + entity_type, count)
                if seed_count is not None:
                    pipe.hsetnx(key, "n", seed_count)
                pipe.expire(key, self.ttl)
                await pipe.execute()
        if repairs:
            await self._repair_async(key, repairs)
        if outdated:
            await asyncio.to_thread(self._encrypt_again, key, outdated, vault._fields)
        return vault

    async def get_existing_vault_async(
        self, session_id: Optional[str], virtual_key_id: str = "default"
    ) -> Optional[Vault]:
        """The session's vault if Redis holds one (in either format), else None."""
        if not session_id:
            return None
        if not await self.async_client.exists(*_redis_vault_keys(session_id, virtual_key_id)):
            return None
        return await self.get_vault_async(session_id, virtual_key_id)

    def clear_session(self, session_id: str, virtual_key_id: str = "default") -> bool:
        """Deletes the session's vault from Redis, in both formats. True when there was one."""
        return bool(self.sync_client.delete(*_redis_vault_keys(session_id, virtual_key_id)))

    async def clear_session_async(self, session_id: str, virtual_key_id: str = "default") -> bool:
        """Asynchronously deletes the session's vault from Redis, in both formats."""
        return bool(await self.async_client.delete(*_redis_vault_keys(session_id, virtual_key_id)))

    async def ping_async(self) -> bool:
        """Checks connectivity to the Redis instance."""
        try:
            return bool(await self.async_client.ping())
        except Exception:
            return False


def create_vault_store() -> VaultStore | RedisVaultStore:
    """Factory creating configured vault store."""
    if settings.REDIS_URL:
        return RedisVaultStore(settings.REDIS_URL)
    return VaultStore()


vault_store = create_vault_store()
