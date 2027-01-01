"""Replies that a client fetches later: a background answer, or any other stored one.

`GET /v1/responses/{id}` (with `/input_items`), `POST /v1/responses/{id}/cancel` and
`GET /v1/chat/completions/{id}` (with `/messages`) show a reply of an earlier request, with the
stand-ins of that request in it. They are restored with the values that previous_turns.py keeps
under the id of the reply. So the same key in the same role gets them, from any replica behind Redis,
for NEXT_TURN_VALUES_SECONDS after their last use. For anyone else there are none. A request that has
a session id gets the values of its session where nothing is kept under the id.

Without the values a stand-in would look like a real address or number. The reply then has the header
of a follow-up turn that is not known, and personal data in it shows as a marker (`[EMAIL_REDACTED]`),
the model's own too, because nothing tells the two apart. EXPIRED_TURN_POLICY=answer leaves the text as
the provider wrote it. A tag (STRUCTURAL_TAG) is a sign by itself and stays. The request always goes to
the provider: a cancel must work, and a client that polls needs the status.
"""

from __future__ import annotations

import re
from typing import Any, AsyncIterator, Dict, List, NamedTuple, Optional, Tuple

from llm_shield_proxy.api import previous_turns
from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.engines.masking import MaskingMode
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream

_Query = List[Tuple[str, Optional[str]]]

_END_OF_EVENT = re.compile(rb"\r?\n\r?\n")


def reply_id(method: str, path: str) -> Optional[str]:
    """The id of the stored reply that the answer to this request shows, or None for any other request.
    `path` is decoded, without its query. A provider or a base URL may put a prefix before the route."""
    words = path.strip("/").split("/")
    if method == "POST" and words[-1] == "cancel":
        kinds = ("responses",)
    elif method == "GET":
        kinds = {"input_items": ("responses",), "messages": ("completions",)}.get(words[-1], ())
    else:
        return None
    if kinds:
        words.pop()
    elif method == "GET":
        kinds = ("responses", "completions")
    if len(words) < 2 or words[-2] not in kinds or words[-2] == "completions" and words[-3:-2] != ["chat"]:
        return None
    return words[-1] or None


class StoredReply(NamedTuple):
    """How to show one stored reply."""

    vault: Any  # holds its values, when they are known
    hides: bool  # personal data that stays is shown as a marker
    headers: Dict[str, str]
    query: _Query  # as it goes to the provider
    streamed: bool
    after: Optional[int]  # the client has the events of the stream up to this number

    def stream(self, source: AsyncIterator[bytes], request_id: Optional[str]) -> AsyncIterator[bytes]:
        """The provider's events for the client. To be called in the context of the request."""
        # Not metered, like one that is fetched whole: a client can read the same reply many times.
        policy = {**(request_policy_ctx.get() or {}), "ENABLE_FINOPS_METERING": False}
        if self.hides:
            policy["ENABLE_RESPONSE_PII_REDACTION"] = True
        request_policy_ctx.set(policy)
        events = rehydrate_sse_stream(source, self.vault, path="v1/responses", request_id=request_id)
        return events if self.after is None else _events_after(events, self.after)


async def find(
    reply: str, query: _Query, session_store: Any, virtual_key_id: str, role: str, vault: Any, in_session: bool, mode: MaskingMode
) -> StoredReply:
    """`vault`: that of this request, so of its session when it has one."""
    headers: Dict[str, str] = {}
    hides = False
    if mode in (MaskingMode.SYNTHETIC, MaskingMode.STRUCTURAL_TAG):
        # A vault of its own: the values of a reply must not get into a session.
        kept = Vault(synthetic=mode == MaskingMode.SYNTHETIC)
        turn = previous_turns.Turn(session_store, virtual_key_id, role, kept)
        known = await turn.load_reply(reply)
        if in_session and not kept.token_to_original:
            known = known or bool(vault.token_to_original)
        else:
            vault = kept
        if not known or turn.headers:
            headers = previous_turns.UNKNOWN
            hides = mode == MaskingMode.SYNTHETIC and settings.EXPIRED_TURN_POLICY != "answer"

    asked = dict(query)
    streamed = (asked.get("stream") or "").lower() in ("true", "1")
    after = asked.get("starting_after") if streamed else None
    if after is not None and after.isdecimal() and (hides or getattr(vault, "token_to_original", mode == MaskingMode.STATELESS_CRYPTO)):
        # A value can begin in an event that the client has and end in one that it asks for. So the
        # provider sends all events, and those that the client has are left out here.
        query = [pair for pair in query if pair[0] != "starting_after"]
    else:
        after = None
    return StoredReply(vault, hides, headers, query, streamed, int(after) if after else None)


async def _events_after(events: AsyncIterator[bytes], last: int) -> AsyncIterator[bytes]:
    """The events whose `sequence_number` is higher than `last`. One that has no number belongs to the
    next one: the proxy adds it, to send text that it held back."""
    rest, unnumbered = b"", b""
    passing = False
    async for piece in events:
        if passing:
            yield piece
            continue
        rest += piece
        while not passing and (end := _END_OF_EVENT.search(rest)):
            event, rest = rest[: end.end()], rest[end.end() :]
            number = _number(event)
            if number is None:
                unnumbered += event
            elif number > last:
                passing = True
                yield unnumbered + event + rest
            else:
                unnumbered = b""
    if not passing and unnumbered + rest:
        yield unnumbered + rest


def _number(event: bytes) -> Optional[int]:
    for line in event.splitlines():
        if line.startswith(b"data:"):
            try:
                data = jsonio.loads(line[5:])
            except ValueError:
                return None
            number = data.get("sequence_number") if isinstance(data, dict) else None
            return number if isinstance(number, int) else None
    return None
