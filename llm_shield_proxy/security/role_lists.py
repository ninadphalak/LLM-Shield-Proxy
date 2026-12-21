"""Reads the list keys of a role (`allowed_tools`, `blocked_tools`, `allowed_resources`,
`allowed_domains`, `additional_denied_cidrs`), whichever resolver supplied it.

One string is a list of one entry and an empty string is an empty list. Any other value that
is not a list of strings gives None: the caller then takes the closed option for that key,
never the empty list.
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
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set, frozenset)) and all(isinstance(entry, str) for entry in value):
        return list(value)
    report_unusable(key, value, "a string or a list of strings")
    return None
