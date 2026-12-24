"""The one place request, reply and stream JSON is read and written, with Python's own `json`.

`loads` takes strict JSON only: UTF-8, no NaN or Infinity, no number past the float range, no half
of a surrogate pair, at most MAX_DEPTH levels. Whatever it cannot read is a JSONDecodeError,
whatever the cause. `dumps` returns compact UTF-8 bytes, keys in the order given; whatever it
cannot write is a TypeError. Neither error quotes the body in its message.
"""

from __future__ import annotations

import json
import math
from json import JSONDecodeError
from typing import Any, Union

__all__ = ["JSONDecodeError", "MAX_DEPTH", "dumps", "loads"]

# Levels of objects and arrays `loads` accepts. Set here, because Python's own limit differs from
# version to version (Python 3.11 stops a little earlier, at its recursion limit).
MAX_DEPTH = 1024


def _finite_float(number: str) -> float:
    value = float(number)
    if math.isinf(value):
        raise ValueError("number out of range")
    return value


def _refuse_constant(name: str) -> None:
    raise ValueError("NaN and Infinity are not JSON")


_DECODER = json.JSONDecoder(parse_float=_finite_float, parse_constant=_refuse_constant)
_ENCODER = json.JSONEncoder(ensure_ascii=False, allow_nan=False, separators=(",", ":"))
_SORTED_ENCODER = json.JSONEncoder(ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def _too_deep(root: Any) -> bool:
    """Read level by level, with no recursion."""
    level, depth = [root], 0
    while level := [node for node in level if isinstance(node, (dict, list))]:
        depth += 1
        if depth > MAX_DEPTH:
            return True
        level = [child for node in level for child in (node.values() if isinstance(node, dict) else node)]
    return False


def loads(data: Union[bytes, bytearray, memoryview, str]) -> Any:
    try:
        if isinstance(data, str):
            text = data
            if not text.isascii():
                text.encode("utf-8")  # half a surrogate pair is no text
        else:
            text = str(data, "utf-8")  # json.loads would also take UTF-16, UTF-32 and a BOM
        if text[:1] in ("{", "["):
            # `decode` without its two searches for white space around the value.
            value, end = _DECODER.raw_decode(text)
            if end != len(text) and text[end:].strip(" \t\n\r"):
                _DECODER.decode(text)  # raises: something stands after the value
        else:
            value = _DECODER.decode(text)
        if "\\ud" in text or "\\uD" in text:
            dumps(value)  # an escaped half of a surrogate pair cannot be written again
    except JSONDecodeError:
        raise
    except (ValueError, TypeError, RecursionError):
        raise JSONDecodeError("Not readable as JSON", "", 0) from None
    # A text with fewer brackets than MAX_DEPTH, nearly every one, needs no walk. A text with no
    # more characters than that needs no count.
    if len(text) > MAX_DEPTH and text.count("[") + text.count("{") > MAX_DEPTH and _too_deep(value):
        raise JSONDecodeError("Nested too deeply", "", 0)
    return value


def _without_nan(value: Any) -> Any:
    """`value` with null for NaN and Infinity, which JSON cannot hold."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {key: _without_nan(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_without_nan(item) for item in value]
    return value


def dumps(value: Any, *, sort_keys: bool = False) -> bytes:
    encoder = _SORTED_ENCODER if sort_keys else _ENCODER
    try:
        try:
            text = encoder.encode(value)
        except ValueError:  # NaN or Infinity
            text = encoder.encode(_without_nan(value))
        return text.encode("utf-8")
    except (ValueError, RecursionError):
        raise TypeError("Value cannot be written as JSON") from None
