"""REDACTION_ALLOW_VALUES and REDACTION_DISABLED_TYPES: values and types the operator keeps.

Both are read where the engine redacts text values (PIIEngine.detect_spans), from the global
setting or the request's role. Both are empty by default, and then nothing here runs.

An allowed value is kept only when a detection's whole text equals an entry, compared with
ASCII letters case-folded, or has one of two wildcard forms: "*@example.com" (any address at
exactly that domain) and "*.internal.example.com" (a host name ending in that suffix). Keys,
tokens and encoded values are never kept by an entry.
"""

from __future__ import annotations

import functools
import logging
import re
import string
import unicodedata
from dataclasses import dataclass
from typing import Any, FrozenSet, List, Optional, Tuple

from llm_shield_proxy.core.config import request_policy_ctx

logger = logging.getLogger(__name__)

MAX_ALLOW_ENTRIES = 1_000
MAX_ALLOW_ENTRY_CHARS = 256

# Keys and tokens: never kept by an allowed value, and a warning when turned off.
SECRET_TYPES: FrozenSet[str] = frozenset(
    {"SECRET_KEY", "AWS_API_KEY", "GITHUB_PAT", "SLACK_TOKEN", "JWT_TOKEN", "SSH_PRIVATE_KEY"}
)
# A detection of these is an encoded run that can hold anything, keys included.
ENCODED_TYPES: FrozenSet[str] = frozenset({"BASE64_OBFUSCATED_PII", "PERCENT_OBFUSCATED_PII", "ENTITY_OBFUSCATED_PII"})
NEVER_ALLOWED_TYPES: FrozenSet[str] = SECRET_TYPES | ENCODED_TYPES

_ASCII_FOLD = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
# The local part the EMAIL pattern takes, and the characters of a host name.
_LOCAL_PART = re.compile(r"[a-z0-9._%+\-]{1,64}")
_HOST_NAME = re.compile(r"[a-z0-9.\-]{1,253}")
_DOMAIN = re.compile(r"[a-z0-9\-]{1,63}(?:\.[a-z0-9\-]{1,63}){1,8}")


def fold(value: str) -> str:
    """ASCII letters lower-cased, nothing else: no Unicode case mapping can make two values equal."""
    return value.translate(_ASCII_FOLD)


def setting_items(configured: Any) -> Optional[List[str]]:
    """The entries of a comma-separated string or a list (policies.yaml), or None for another type."""
    if configured is None:
        return []
    if isinstance(configured, str):
        parts: List[Any] = configured.split(",")
    elif isinstance(configured, (list, tuple)):
        parts = list(configured)
    else:
        return None
    return [str(part).strip() for part in parts if str(part).strip()]


@dataclass(frozen=True)
class AllowList:
    exact: FrozenSet[str] = frozenset()
    email_domains: FrozenSet[str] = frozenset()
    host_suffixes: FrozenSet[str] = frozenset()

    def __bool__(self) -> bool:
        return bool(self.exact or self.email_domains or self.host_suffixes)

    def allows(self, value: str) -> bool:
        """Set lookups only; the host check looks at each dot of a value of at most 253 characters."""
        folded = fold(value)
        if folded in self.exact:
            return True
        if self.email_domains and "@" in folded:
            local, _, domain = folded.rpartition("@")
            if domain in self.email_domains and _LOCAL_PART.fullmatch(local):
                return True
        if self.host_suffixes and _HOST_NAME.fullmatch(folded):
            for index, character in enumerate(folded):
                if character == "." and index > 0 and folded[index + 1 :] in self.host_suffixes:
                    return True
        return False


@dataclass(frozen=True)
class Choices:
    allow: AllowList
    disabled: FrozenSet[str]


def allow_list(configured: Any) -> Tuple[AllowList, List[str]]:
    """The allow list and its problems, one line each, naming an entry by its number only."""
    entries = setting_items(configured)
    if entries is None:
        return AllowList(), [f"REDACTION_ALLOW_VALUES is a {_type_name(configured)}, not a comma-separated string or a list"]
    if len(entries) > MAX_ALLOW_ENTRIES:
        return AllowList(), [f"REDACTION_ALLOW_VALUES lists {len(entries)} entries; at most {MAX_ALLOW_ENTRIES:,} are allowed"]
    exact, domains, suffixes, problems = set(), set(), set(), []
    for number, raw in enumerate(entries, start=1):
        entry = fold(unicodedata.normalize("NFKC", raw))
        if len(entry) > MAX_ALLOW_ENTRY_CHARS:
            problems.append(f"REDACTION_ALLOW_VALUES entry {number} is longer than {MAX_ALLOW_ENTRY_CHARS} characters")
        elif entry.startswith("*@") and _DOMAIN.fullmatch(entry[2:]):
            domains.add(entry[2:])
        elif entry.startswith("*.") and _DOMAIN.fullmatch(entry[2:]):
            suffixes.add(entry[2:])
        elif "*" in entry:
            problems.append(
                f"REDACTION_ALLOW_VALUES entry {number} has a '*' but is not '*@domain' or '*.host.suffix' "
                "(a domain or suffix of at least two labels)"
            )
        else:
            exact.add(entry)
    return AllowList(frozenset(exact), frozenset(domains), frozenset(suffixes)), problems


def disabled_types(configured: Any, known: FrozenSet[str]) -> Tuple[FrozenSet[str], List[str]]:
    """The type names to leave unreplaced (exact names only) and the problems."""
    names = setting_items(configured)
    if names is None:
        return frozenset(), [f"REDACTION_DISABLED_TYPES is a {_type_name(configured)}, not a comma-separated string or a list"]
    unknown = [number for number, name in enumerate(names, start=1) if name not in known]
    problems = [
        f"REDACTION_DISABLED_TYPES entry {number} is not an entity type. Valid names: {', '.join(sorted(known))}"
        for number in unknown[:1]
    ]
    return frozenset(name for name in names if name in known), problems


@dataclass(frozen=True)
class _Unusable:
    """Stands for a value of another type (a mapping), so it is parsed and reported once."""

    type_name: str


def _type_name(configured: Any) -> str:
    return configured.type_name if isinstance(configured, _Unusable) else type(configured).__name__


def _hashable(configured: Any) -> Any:
    if isinstance(configured, list):
        return tuple(str(item) for item in configured)
    try:
        hash(configured)
    except TypeError:
        return _Unusable(type(configured).__name__)
    return configured


# The last values seen and their choices: a role's list from policies.yaml is the same object
# on every request, so the common case costs three identity checks, not a hash of the list.
_last: Tuple[Any, ...] = (None, None, None, None)


def current(allow_value: Any, disabled_value: Any, known: FrozenSet[str]) -> Optional[Choices]:
    """The choices in force for this request, or None when both settings are empty.

    Each setting is parsed on its own: a wrong value in one leaves the other in force.
    """
    global _last
    if not allow_value and not disabled_value:
        return None
    last = _last
    if last[0] is allow_value and last[1] is disabled_value and last[2] is known:
        return last[3]
    from_role = "REDACTION_DISABLED_TYPES" in (request_policy_ctx.get() or {})
    choices = Choices(
        _parsed_allow(_hashable(allow_value)) if allow_value else AllowList(),
        _parsed_disabled(_hashable(disabled_value), known, from_role) if disabled_value else frozenset(),
    )
    _last = (allow_value, disabled_value, known, choices)
    return choices


# Parsed once per distinct value. A problem in a value that skipped the start-up check (a role in
# policies.yaml, a settings reload) drops that entry, so its value is replaced and its type stays
# on, and is logged once.
@functools.lru_cache(maxsize=64)
def _parsed_allow(allow_value: Any) -> AllowList:
    allow, problems = allow_list(allow_value)
    for problem in problems:
        logger.warning("%s. That part of the setting is not used.", problem)
    return allow


@functools.lru_cache(maxsize=64)
def _parsed_disabled(disabled_value: Any, known: FrozenSet[str], from_role: bool) -> FrozenSet[str]:
    disabled, problems = disabled_types(disabled_value, known)
    for problem in problems:
        logger.warning("%s. That part of the setting is not used.", problem)
    if from_role and disabled & NEVER_ALLOWED_TYPES:  # the global value is warned about at start-up
        logger.warning(
            "REDACTION_DISABLED_TYPES turns off %s: keys, tokens and encoded values of these types are "
            "sent to the provider unchanged.",
            ", ".join(sorted(disabled & NEVER_ALLOWED_TYPES)),
        )
    return disabled
