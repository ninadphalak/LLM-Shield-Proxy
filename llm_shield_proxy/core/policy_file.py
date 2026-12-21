"""Reads the RBAC policies file (POLICIES_FILE_PATH) and checks it before it takes effect.

`read_policies` returns the flattened key-to-role map, or raises PolicyFileError with one
line that says what is wrong. Settings.reload_policies decides what a problem does: it stops
the start, and on a hot reload it leaves the policy in force as it is. No message here
carries a key or any other text of the file except a role name, and a role name that may be
a key is left out.
"""

from __future__ import annotations

import hashlib
import os
from typing import Any, Collection, Dict, List, NamedTuple

_MAX_SHOWN_ROLES = 5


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


def _role_label(role_name: Any, secret_names: Collection[Any], key_prefixes: tuple[str, ...]) -> str:
    """The role name in quotes, unless it may be a key written in the wrong place."""
    if not isinstance(role_name, (str, int)):
        return "a role name that is not text"
    text = str(role_name)
    if role_name in secret_names or text.startswith(key_prefixes) or len(text) > 64 or not text.isprintable():
        return "a role name that is not shown because it may be a key"
    return f"role '{text}'"


def read_policies(
    path: str, *, fail_closed: bool, valid_keys: Collection[str] = (), key_prefixes: tuple[str, ...] = ("sk-",)
) -> PolicyFile:
    """The policies in the file at `path`.

    A key whose role is not defined is left out of the map, so it is an unmapped key. That is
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
    secret_names = {*valid_keys, *virtual_keys}
    for position, (name, role) in enumerate(roles.items(), 1):
        if role and not isinstance(role, dict):
            label = _role_label(name, secret_names, key_prefixes)
            raise PolicyFileError(f"{label} (entry {position} under 'roles') is not a mapping of settings")

    policies: Dict[Any, Any] = {}
    default_role = data.get("default_role")
    undefined: List[str] = []
    if default_role:
        if _is_defined(default_role, roles):
            policies["default_role"] = roles[default_role]
        else:
            undefined.append(f"'default_role' names {_role_label(default_role, secret_names, key_prefixes)}")
    for position, (key, role_name) in enumerate(virtual_keys.items(), 1):
        if _is_defined(role_name, roles):
            policies[key] = roles[role_name]
        else:
            undefined.append(
                f"entry {position} under 'virtual_keys' names {_role_label(role_name, secret_names, key_prefixes)}"
            )

    warnings: List[str] = []
    if undefined:
        more = len(undefined) - _MAX_SHOWN_ROLES
        found = "; ".join(undefined[:_MAX_SHOWN_ROLES]) + (f"; and {more} more" if more > 0 else "")
        found += ", which 'roles' does not define" if len(undefined) == 1 else ". 'roles' defines none of these"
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
