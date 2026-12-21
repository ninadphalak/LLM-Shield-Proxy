"""Reads the list keys of a role (`allowed_tools`, `blocked_tools`, `allowed_resources`,
`allowed_domains`, `additional_denied_cidrs`), whichever resolver supplied it.

One string is a list of one entry and an empty string is an empty list. White space around an
entry is dropped. Any other value that is not a list of strings gives None, and so does a list
with an empty entry, or one string that holds several entries (a comma or white space inside).
The caller then takes the closed option for that key, never the empty list.
"""

from __future__ import annotations

import logging
from typing import Any, List, Optional

logger = logging.getLogger(__name__)

# (key, hash of the value) already logged: one line per mistake, not one per request.
_reported: set[tuple[str, int]] = set()
_MAX_REPORTED = 1000


def report_unusable(key: str, value: Any, needed: str) -> None:
    """Logs once, at ERROR, that `key` cannot be used. The value itself is never logged."""
    seen = (key, hash(repr(value)))
    if seen in _reported or len(_reported) >= _MAX_REPORTED:
        return
    _reported.add(seen)
    logger.error(
        'Role key "%s" must be %s (its value is of type %s). What depends on this key is refused until the role '
        "is corrected. The audit record of each refused call names the caller.",
        key,
        needed,
        type(value).__name__,
    )


def read_string_list(value: Any, key: str) -> Optional[List[str]]:
    """The entries of a role's list key, or None (logged) for a value of another form."""
    if value == "" and isinstance(value, str):
        return []
    needed = "a string with one entry or a list of strings that are not empty"
    # A URI pattern may hold a comma or a space, so `allowed_resources` takes such a string.
    if isinstance(value, str) and key != "allowed_resources" and ("," in value or len(value.split()) > 1):
        needed = "a list, with one string for each entry, because this string holds more than one"
    else:
        entries = [value] if isinstance(value, str) else value
        if isinstance(entries, (list, tuple, set, frozenset)) and all(isinstance(e, str) and e.strip() for e in entries):
            return [entry.strip() for entry in entries]
    report_unusable(key, value, needed)
    return None
