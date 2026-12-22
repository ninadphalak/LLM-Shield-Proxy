"""Reads the RBAC policies file (POLICIES_FILE_PATH) and checks it before it takes effect.

`read_policies` returns the flattened key-to-role map, or raises PolicyFileError with one
line that says what is wrong. Settings.reload_policies decides what a problem does: it stops
the start, and on a hot reload it leaves the policy in force as it is. No message here
carries text of the file: an entry is named by its position, because a role name can be a key
written in the wrong place. A setting is named only when it is one of the names below.

A role holds settings, checked as the global ones are, and the keys in ROLE_KEYS.
"""

from __future__ import annotations

import functools
import hashlib
import os
from typing import Any, Dict, List, NamedTuple, Tuple

_MAX_SHOWN_ENTRIES = 5

# What a role may hold besides settings: these are read from the role itself, in lower case.
# allowed_entities and blocked_entities are in the published examples and nothing reads them.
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
        "egress_mode",
        "enforced_masking_mode",
        "payload_skip_keys",
        "role_name",
        "upstream_api_key",
    }
)
# The role keys whose value gets a setting's check. Every other one has a reader that takes the
# closed option for a value it cannot use.
_CHECKED_ROLE_KEYS = {
    "agent_identity_enforcer": "AGENT_IDENTITY_ENFORCER",
    "upstream_api_key": "UPSTREAM_API_KEY",
}


class PolicyFileError(ValueError):
    """The policies file cannot be put in force. The text is one line, without key material."""


class PolicyFile(NamedTuple):
    policies: Dict[Any, Any]  # key (or its fingerprint, or "default_role") to its role
    digest: str  # SHA-256 of the content
    empty: bool  # nothing in the file: no policy, as with no file
    warnings: List[str]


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
def _role_settings() -> Any:
    """A model with the fields of Settings (types, choices, bounds) and none of its sources."""
    from pydantic import create_model

    from llm_shield_proxy.core.config import Settings

    fields: Dict[str, Any] = {name: (field.annotation, field) for name, field in Settings.model_fields.items()}
    return create_model("RoleSettings", **fields)


def _known_name(written: Any) -> str:
    """The name the readers of a role look up for a name in the file, or "" for none."""
    name = str(written)
    if name in ROLE_KEYS:
        return name
    if name.upper() in _role_settings().model_fields:
        return name.upper()
    return name.lower() if name.lower() in ROLE_KEYS else ""


def _unknown_name(position: int, written: Any) -> str:
    import difflib

    from llm_shield_proxy.core.config import _SUGGESTION_CUTOFF

    names = sorted({*_role_settings().model_fields, *(key.upper() for key in ROLE_KEYS)})
    close = difflib.get_close_matches(str(written).upper(), names, n=1, cutoff=_SUGGESTION_CUTOFF)
    hint = f" (did you mean {_known_name(close[0])}?)" if close else ""
    return f"name {position} in the role is not a setting or a key that a role can hold{hint}"


def _checked_role(role: Dict[Any, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """The role as its readers look it up, with the values the global settings would hold, and
    what is wrong with it."""
    from pydantic import ValidationError

    from llm_shield_proxy.core.startup_checks import validation_message

    checked: Dict[str, Any] = {}
    problems: List[str] = []
    seen = set()
    for position, (written, value) in enumerate(role.items(), 1):
        name = _known_name(written)
        if not name:
            problems.append(_unknown_name(position, written))
        elif name.upper() in seen:
            problems.append(f"{name} is set twice, in different spellings")
        else:
            seen.add(name.upper())
            checked[name] = value

    settings_in: Dict[str, Any] = {}  # setting to its value, as the global setting takes it
    fields = _role_settings().model_fields
    for name, value in checked.items():
        setting = _CHECKED_ROLE_KEYS.get(name, name)
        if setting not in fields:
            continue
        if setting == "QUERY_FORWARD_ALLOW" and isinstance(value, list) and all(isinstance(v, str) for v in value):
            value = ",".join(value)  # documented as a list in a role, as text elsewhere
        elif fields[setting].annotation == list[str] and isinstance(value, str):
            value = [value] if value else []
        settings_in[setting] = value
    try:
        accepted = _role_settings().model_validate(settings_in)
    except ValidationError as exc:
        messages: Dict[str, str] = {}
        for item in exc.errors(include_input=False):
            # Only the setting's name: a deeper part of the location can be text of the file.
            messages.setdefault(str(item["loc"][0]), validation_message(item))
        for name in checked:
            setting = _CHECKED_ROLE_KEYS.get(name, name)
            if setting in messages:
                reason = "it has no value" if settings_in[setting] is None else messages[setting]
                if isinstance(settings_in[setting], bool):
                    reason += " (YAML reads off, on, yes and no as true or false: put the word in quotes)"
                problems.append(f"{name} is not valid: {reason}")
        return checked, problems
    for name in checked:
        # The enforcer's own reader takes 0 and "false" as strict, so they are left as written.
        if name in settings_in and name != "AGENT_IDENTITY_ENFORCER":
            checked[name] = getattr(accepted, name)
    return checked, problems


def _found(problems: List[str]) -> str:
    more = len(problems) - _MAX_SHOWN_ENTRIES
    return "; ".join(problems[:_MAX_SHOWN_ENTRIES]) + (f"; and {more} more" if more > 0 else "")


def read_policies(path: str, *, fail_closed: bool) -> PolicyFile:
    """The policies in the file at `path`.

    A key whose role is not defined, or that has none, is left out of the map, so it is an unmapped key. That is
    an error where an unmapped key is served (`default_role`, or `fail_closed` off), because
    the key would get other permissions than its role's. Where an unmapped key is refused, it
    is a warning. An undefined `default_role` follows the same rule.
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
        return PolicyFile({}, digest, True, [])
    if not isinstance(data, dict):
        raise PolicyFileError("its top level is not a mapping with 'roles' and 'virtual_keys'")
    roles, virtual_keys = _section(data, "roles"), _section(data, "virtual_keys")
    wrong: List[str] = []
    for position, (role_name, role) in enumerate(roles.items(), 1):
        if role and not isinstance(role, dict):
            raise PolicyFileError(f"entry {position} under 'roles' is not a mapping of settings")
        if role:
            roles[role_name], problems = _checked_role(role)
            wrong += [f"entry {position} under 'roles': {problem}" for problem in problems]
    if wrong:
        raise PolicyFileError(_found(wrong))

    policies: Dict[Any, Any] = {}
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
        elif role_name is None or role_name == "":
            undefined.append(f"entry {position} under 'virtual_keys' has no role")
        else:
            undefined.append(f"entry {position} under 'virtual_keys' names a role that 'roles' does not define")

    warnings: List[str] = []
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
    return PolicyFile(policies, digest, False, warnings)


def exists(path: str) -> bool:
    """A file, folder or link is at `path`, also a link whose target is gone."""
    return bool(path) and os.path.lexists(path)
