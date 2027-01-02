"""The messages of this request that the same caller sent before, as they went out then.

A chat is sent whole on every turn. A value can be recognised only by a later message ("the token is
abcd1234" after a file that held abcd1234 alone), and it is then replaced in the earlier messages too.
For a message that went out before, that hides nothing any more, and it does harm: Claude's newer models
refuse a chat whose earlier text has changed, and every provider's prompt cache starts again.

So such a message goes out as it did then (PIIEngine.replace_values_found_later). What the proxy knows of
it is a hash, and only a text with that very hash is sent in place of the one with the value replaced. A
message that is not known to have gone out, as in a history from elsewhere, has the value replaced.
"""

from __future__ import annotations

import bisect
import contextvars
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple

# Where the formats of the providers keep the messages of a chat.
_LISTS = ("messages", "input", "contents")


class Sent(NamedTuple):
    """A part of the request that reads otherwise than when it was sent."""

    holder: Any  # the object or list with the part in it
    key: Any  # its name or place there
    turn: int  # the request that sent it first, counted from 0
    digest: str  # of the part as it was sent


class SentTurns:
    """`ends`: how many messages each earlier request had, in order. `messages`: the digest of each of
    those messages as it was sent. `others`: the same for the other fields of the last request."""

    def __init__(
        self, ends: List[int], messages: Dict[int, str], others: Dict[str, str], digest: Callable[[Any], str]
    ) -> None:
        self._ends, self._messages, self._others, self.digest = ends, messages, others, digest

    def changed(self, body: Dict[str, Any]) -> List[Sent]:
        name = name_of_list(body)
        if name is None:
            return []
        items = body[name]
        parts = [Sent(body, key, 0, sent) for key, sent in self._others.items() if key in body]
        parts += [
            Sent(items, number, self._turn(number), sent) for number, sent in self._messages.items() if number < len(items)
        ]
        return [part for part in parts if self.digest(part.holder[part.key]) != part.digest]

    def _turn(self, number: int) -> int:
        return bisect.bisect_right(self._ends, number)

    def strings(self, body: Dict[str, Any]) -> Iterator[Tuple[str, int]]:
        """Every string of `body` with its turn. What stands outside the messages counts as sent first."""
        name = name_of_list(body)
        waiting = [(value, 0) for key, value in body.items() if key != name]
        waiting += [(item, self._turn(number)) for number, item in enumerate(body[name] if name else ())]
        while waiting:
            node, turn = waiting.pop()
            if isinstance(node, str):
                yield node, turn
            elif isinstance(node, (dict, list)):
                waiting.extend((value, turn) for value in (node.values() if isinstance(node, dict) else node))


def name_of_list(body: Any) -> Optional[str]:
    if not isinstance(body, dict):
        return None
    return next((name for name in _LISTS if isinstance(body.get(name), list)), None)


def with_strings(node: Any, strings: Dict[int, str]) -> Any:
    """A copy of `node` in which each string whose id is in `strings` is another one."""
    if isinstance(node, str):
        return strings.get(id(node), node)
    if isinstance(node, dict):
        return {name: with_strings(value, strings) for name, value in node.items()}
    if isinstance(node, list):
        return [with_strings(value, strings) for value in node]
    return node


# Set by the route around the scan of a request.
current: contextvars.ContextVar[Optional[SentTurns]] = contextvars.ContextVar("sent_turns", default=None)
