"""Reads the RBAC policies file (POLICIES_FILE_PATH) and checks it before it takes effect.

`read_policies` returns the flattened key-to-role map, or raises PolicyFileError with one
line that says what is wrong. Settings.reload_policies decides what a problem does: it stops
the start, and on a hot reload it leaves the policy in force as it is. No message here
carries text of the file: an entry is named by its position, because a role name can be a key
written in the wrong place. A setting is named only when it is one of the names below.

A role holds settings and the keys in ROLE_KEYS, each written exactly as its reader looks it up.
The names are checked here, and the value of every setting: it is read as the global setting reads
it from config.yaml, so "60" in quotes becomes the number 60. The keys that have no global setting are
checked by their readers. Nothing expands ${NAME} in this file, so such a text is an error.
"""

from __future__ import annotations

import functools
import hashlib
import os
import re
from typing import Annotated, Any, Dict, List, Literal, NamedTuple, Tuple, get_args, get_origin

_MAX_SHOWN_ENTRIES = 5

# What a role may hold besides settings: these are read from the role itself, in lower case.
# Nothing reads allowed_entities and blocked_entities, which older examples showed, or
# description, which is a note.
ROLE_KEYS = frozenset(
    {
        "additional_denied_cidrs",
        "agent_identity_enforcer",
        "allowed_audiences",
        "allowed_domains",
        "allowed_entities",
        "allowed_issuers",
        "allowed_masking_modes",
        "allowed_resources",
        "allowed_tools",
        "blocked_entities",
        "blocked_tools",
        "description",
        "egress_mode",
        "enforced_masking_mode",
        "payload_skip_keys",
        "role_name",
        "upstream_api_key",
    }
)


class PolicyFileError(ValueError):
    """The policies file cannot be put in force. The text is one line, without key material."""


class PolicyFile(NamedTuple):
    policies: Dict[Any, Any]  # key (or its fingerprint, or "default_role") to its role
    digest: str  # SHA-256 of the content
    empty: bool  # nothing in the file: no policy, as with no file
    warnings: List[str]
    role_names: Dict[Any, Any]  # the same keys to (role, its name under `roles`)
    roles: Dict[Any, Any]  # every role by its name, also one that no key has
    default_role: Any  # its name, or None


def _yaml_problem(exc: Exception) -> str:
    """The error's type and place. A parser's own text can quote the file, so it is left out."""
    mark = getattr(exc, "problem_mark", None)
    where = f", line {mark.line + 1}, column {mark.column + 1}" if mark is not None else ""
    return f"it is not valid YAML ({type(exc).__name__}{where})"


def _section(data: Dict[Any, Any], name: str) -> Dict[Any, Any]:
    section = data.get(name)
    if section is None:
        return {}  # `roles:` with nothing under it
    if not isinstance(section, dict):
        raise PolicyFileError(f"'{name}' is not a mapping")
    return section


def _is_defined(role_name: Any, roles: Dict[Any, Any]) -> bool:
    try:
        return role_name in roles
    except TypeError:  # a list or a mapping where a role name belongs
        return False


@functools.lru_cache(maxsize=1)
def _names() -> frozenset[str]:
    """Every name a reader of a role looks up, exactly as it looks it up."""
    from llm_shield_proxy.core.config import Settings

    # identity.py reads a role's issuers as `allowed_issuers` only, so the upper-case name does
    # nothing in a role. masking.py reads its two keys in upper case too. A profile is applied when
    # the global settings are built, so in a role it would do nothing either. EXTRA_PROVIDERS is read
    # before the caller's role is known. STORED_VALUES_ENCRYPTION_KEYS is for the whole store,
    # which has requests, deletes and key changes of every caller.
    settings = Settings.model_fields.keys() - {
        "ALLOWED_ISSUERS", "SHIELD_PROFILE", "EXTRA_PROVIDERS", "STORED_VALUES_ENCRYPTION_KEYS"
    }
    return frozenset({*settings, *ROLE_KEYS, "ENFORCED_MASKING_MODE", "ALLOWED_MASKING_MODES"})


_MASKING_MODE_NAMES = frozenset({"SHIELD_DEFAULT_MASKING_MODE", "enforced_masking_mode", "ENFORCED_MASKING_MODE"})
# The readers of these (provider_factory.py, masking.py) take their words in any case, so a role can too.
_ANY_CASE = _MASKING_MODE_NAMES | {"DEFAULT_UPSTREAM_PROVIDER"}


@functools.lru_cache(maxsize=None)  # called with known names only
def _words(name: str) -> Tuple[Any, ...]:
    """What `name` takes when its value must be one of a fixed set of words, else nothing.

    The words are those of the setting's own type. The masking modes are typed as text, so theirs are
    those of the enum that their reader uses.
    """
    if name in _MASKING_MODE_NAMES:
        from llm_shield_proxy.engines.masking import MaskingMode

        return tuple(mode.value for mode in MaskingMode)
    from llm_shield_proxy.core.config import Settings

    field = Settings.model_fields.get("AGENT_IDENTITY_ENFORCER" if name == "agent_identity_enforcer" else name)
    if field is None:
        return ()
    kinds = (field.annotation, *get_args(field.annotation))  # the type, and the parts of a union
    words = [word for kind in kinds if get_origin(kind) is Literal for word in get_args(kind)]
    return (*words, True, False) if words and bool in kinds else tuple(words)


def _wrong_word(name: str, value: Any) -> str:
    """The words `name` takes, when `value` is not one of them. Never says what the value is."""
    words = _words(name)
    if not words or (not value and name.lower() == "enforced_masking_mode"):  # empty: no mode is enforced
        return ""
    if isinstance(value, str) and name in _ANY_CASE:
        value = value.upper() if name in _MASKING_MODE_NAMES else value.lower()
    if isinstance(value, (str, bool)) and value in words:  # the number 1 equals True, but is no word
        return ""
    shown = ", ".join(word if isinstance(word, str) else str(word).lower() for word in words)
    quotes = ' ("off" needs the quotes)' if "off" in words and False not in words else ""
    return f"{name} must be exactly one of: {shown}{quotes}"


# The role keys that are a global setting under another name.
_GLOBAL_NAMES = {
    "agent_identity_enforcer": "AGENT_IDENTITY_ENFORCER",
    "allowed_audiences": "ALLOWED_AUDIENCES",
    "allowed_issuers": "ALLOWED_ISSUERS",
    "upstream_api_key": "UPSTREAM_API_KEY",
}
# The readers of these take one text, a list, or nothing from a role, which is more than the type of the
# global setting says. A list can hold a number or a date: YAML makes them of an unquoted 4155552671.
_LISTS = frozenset(
    {
        "ALLOWED_AUDIENCES",
        "QUERY_FORWARD_ALLOW",
        "REDACTION_ALLOW_VALUES",
        "REDACTION_DISABLED_TYPES",
        "allowed_audiences",
        "allowed_issuers",
    }
)
# A note, and the values that stay as they are in a request, where ${NAME} can be such a value.
_ANY_TEXT = frozenset({"description", "REDACTION_ALLOW_VALUES"})
_REFERENCE = re.compile(r"\$\{[A-Za-z_][^{}]*\}")
_LIMIT_ERRORS = frozenset({"greater_than", "greater_than_equal", "less_than", "less_than_equal"})  # name the limit only


@functools.lru_cache(maxsize=None)  # called with known names only
def _type(name: str) -> Any:
    """The type of the global setting with its limits, or None for a key that only a role holds."""
    from pydantic import TypeAdapter

    from llm_shield_proxy.core.config import Settings

    field = Settings.model_fields.get(_GLOBAL_NAMES.get(name, name))
    return None if field is None else TypeAdapter(Annotated[field.annotation, field])


def _has_reference(name: str, value: Any) -> bool:
    texts = value if isinstance(value, list) else [value]
    return name not in _ANY_TEXT and any(isinstance(text, str) and _REFERENCE.search(text) for text in texts)


def _read_value(name: str, value: Any) -> Tuple[Any, str]:
    """The value as the global setting reads it, and what is wrong with it. Never says what the value is."""
    from pydantic import ValidationError

    from llm_shield_proxy.core.startup_checks import validation_message

    if _has_reference(name, value):
        return value, f"{name} holds a ${{NAME}} reference, and nothing is expanded in this file: write the value itself"
    if _words(name):
        return value, _wrong_word(name, value)
    if name in _LISTS:
        good = value is None or isinstance(value, (str, list))
        return value, "" if good else f"{name} is not valid: it must be a text or a list of texts"
    kind = _type(name)
    if kind is None:
        return value, ""
    try:
        return kind.validate_python(value), ""
    except ValidationError as exc:
        error = exc.errors(include_input=False, include_url=False)[0]
    if value is None:
        return value, f"{name} has no value: write one, or remove the line to use the global setting"
    message = error["msg"] if error["type"] in _LIMIT_ERRORS else validation_message(error)
    if error["type"] == "string_type" and isinstance(value, list):
        message = "it must be one text, not a list; a setting that takes several entries has them separated by commas"
    elif error["type"] == "string_type" and not isinstance(value, dict):
        message += " (put it in quotes)"
    return value, f"{name} is not valid: {message}"


def _unknown_name(position: int, written: Any, *, suggest: bool) -> str:
    import difflib

    from llm_shield_proxy.core.config import _SUGGESTION_CUTOFF

    hint = ""
    if suggest and isinstance(written, str):
        exact = {name.upper(): name for name in sorted(_names(), reverse=True)}  # a setting's own name wins
        close = difflib.get_close_matches(written.upper(), list(exact), n=1, cutoff=_SUGGESTION_CUTOFF)
        hint = f" (did you mean {exact[close[0]]}?)" if close else ""
    return f"name {position} in the role is not a setting or a key that a role can hold{hint}"


def _role_problems(role: Dict[Any, Any], *, shown: int) -> List[str]:
    """What is wrong in a role. Only the first `shown` problems get the search for a close name.

    A value that the global setting reads as another one, such as "60" in quotes, is replaced by it.
    """
    problems: List[str] = []
    for position, (written, value) in enumerate(role.items(), 1):
        if written not in _names():
            problems.append(_unknown_name(position, written, suggest=len(problems) < shown))
            continue
        role[written], problem = _read_value(written, value)
        if problem:
            problems.append(problem)
    return problems


def _turned_off_in_quotes(written: Dict[Any, Any], role: Dict[Any, Any]) -> List[str]:
    """One warning for each switch whose off word stands in quotes: such a text used to count as on."""
    return [
        f"{name} holds an off word in quotes, so this line now turns the setting off. Up to 1.13.0 it counted as on. "
        "The quotes are not needed: write false to keep it off, or true to turn it on."
        for name, value in written.items()
        if isinstance(value, str) and role[name] is False
    ]


def _needs_hmac_secret(role: Dict[Any, Any]) -> bool:
    """The role's own masking mode is HMAC, and the role does not hold the secret that mode needs."""
    mode = role.get("enforced_masking_mode") or role.get("ENFORCED_MASKING_MODE") or role.get("SHIELD_DEFAULT_MASKING_MODE")
    return str(mode).upper() == "HMAC" and not role.get("SHIELD_WATERMARK_SECRET")


def _found(problems: List[str]) -> str:
    more = len(problems) - _MAX_SHOWN_ENTRIES
    return "; ".join(problems[:_MAX_SHOWN_ENTRIES]) + (f"; and {more} more" if more > 0 else "")


def read_policies(path: str, *, fail_closed: bool, hmac_secret: bool = True) -> PolicyFile:
    """The policies in the file at `path`.

    A key whose role is not defined, or that has none, is left out of the map, so it is an unmapped key. That is
    an error where an unmapped key is served (`default_role`, or `fail_closed` off), because
    the key would get other permissions than its role's. Where an unmapped key is refused, it
    is a warning. An undefined `default_role` follows the same rule. `hmac_secret` says whether
    SHIELD_WATERMARK_SECRET is set for every role: without it a role in HMAC mode is an error.
    """
    try:
        with open(path, "rb") as f:
            content = f.read()
    except OSError as exc:
        raise PolicyFileError(f"it could not be read ({type(exc).__name__})") from exc
    try:
        import yaml

        data = yaml.safe_load(content)
    except Exception as exc:
        raise PolicyFileError(_yaml_problem(exc)) from None

    digest = hashlib.sha256(content).hexdigest()
    if data is None:
        return PolicyFile({}, digest, True, [], {}, {}, None)
    if not isinstance(data, dict):
        raise PolicyFileError("its top level is not a mapping with 'roles' and 'virtual_keys'")
    roles, virtual_keys = _section(data, "roles"), _section(data, "virtual_keys")
    wrong: List[str] = []
    warnings: List[str] = []
    for position, role in enumerate(roles.values(), 1):
        if role and not isinstance(role, dict):
            raise PolicyFileError(f"entry {position} under 'roles' is not a mapping of settings")
        if role:
            written = dict(role)
            problems = _role_problems(role, shown=_MAX_SHOWN_ENTRIES - len(wrong))
            if not hmac_secret and _needs_hmac_secret(role):
                problems.append("its masking mode is HMAC, which needs SHIELD_WATERMARK_SECRET to be set")
            wrong += [f"entry {position} under 'roles': {problem}" for problem in problems]
            warnings += [f"entry {position} under 'roles': {warning}" for warning in _turned_off_in_quotes(written, role)]
    if wrong:
        raise PolicyFileError(_found(wrong))

    policies: Dict[Any, Any] = {}
    role_names: Dict[Any, Any] = {}
    default_role = data.get("default_role")
    undefined: List[str] = []
    if default_role:
        if _is_defined(default_role, roles):
            policies["default_role"] = roles[default_role]
        else:
            undefined.append("'default_role' names a role that 'roles' does not define")
    for position, (key, role_name) in enumerate(virtual_keys.items(), 1):
        if _is_defined(role_name, roles):
            policies[key] = roles[role_name]
            role_names[key] = (roles[role_name], role_name)
        elif role_name is None or role_name == "":
            undefined.append(f"entry {position} under 'virtual_keys' has no role")
        else:
            undefined.append(f"entry {position} under 'virtual_keys' names a role that 'roles' does not define")

    if undefined:
        found = _found(undefined)
        if "default_role" in policies or not fail_closed:
            raise PolicyFileError(found)
        warnings.append(f"{found}. Every key without a role is refused with HTTP 403.")
    if not policies and not undefined:
        effect = "every key is refused with HTTP 403" if fail_closed else "every key gets the global settings"
        warnings.append(
            f"it gives no key a role and sets no default_role, so per-key policy is not in force and {effect}."
        )
    return PolicyFile(
        policies, digest, False, warnings, role_names, roles, default_role if "default_role" in policies else None
    )


def exists(path: str) -> bool:
    """A file, folder or link is at `path`, also a link whose target is gone."""
    return bool(path) and os.path.lexists(path)
