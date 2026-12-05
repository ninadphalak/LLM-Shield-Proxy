"""Constant-time comparison of presented credentials.

Every place that checks a caller's secret goes through here. Both sides are compared as
UTF-8 bytes: `hmac.compare_digest` raises TypeError for a `str` with a non-ASCII
character, which turned a malformed key into an unauthenticated HTTP 500.
"""

from __future__ import annotations

import hmac
from typing import Iterable, Optional


def _utf8(value: str) -> bytes:
    # surrogatepass: a lone surrogate cannot come from an HTTP header, but must not raise.
    return value.encode("utf-8", "surrogatepass")


def secrets_equal(presented: Optional[str], expected: Optional[str]) -> bool:
    """True when both are set and equal. Constant time in the presented value's content."""
    if not presented or not expected:
        return False
    return hmac.compare_digest(_utf8(presented), _utf8(expected))


def match_configured_key(presented: Optional[str], configured: Iterable[str]) -> Optional[str]:
    """The configured key equal to `presented`, or None.

    Checks every configured key with no early exit, so timing does not reveal which
    configured key was compared last.
    """
    matched: Optional[str] = None
    if not presented:
        return None
    presented_bytes = _utf8(presented)
    for key in configured:
        if hmac.compare_digest(presented_bytes, _utf8(key)):
            matched = key
    return matched
