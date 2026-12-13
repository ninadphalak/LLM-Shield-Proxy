"""LiteLLM "Generic Guardrail API" shim for LLM Shield Proxy.

LiteLLM can call *any* guardrail over HTTP using its built-in Generic Guardrail
API, so this needs no PR to LiteLLM and changes no file LiteLLM staff edit. This
module translates LiteLLM's contract onto the guard API LLM Shield already
exposes (``/v1/guard/redact`` and ``/v1/guard/rehydrate``), so nothing new reaches
the vault or the crypto.

It is a shim, not a second gateway: it keeps no vault, no state, and no credential
beyond the one Shield virtual key it uses to call the Shield.

Run it beside the Shield, on a loopback or private interface::

    export SHIELD_BASE_URL=http://127.0.0.1:8000
    export SHIELD_API_KEY=<a virtual key configured on the Shield>
    export LITELLM_GUARDRAIL_SHIM_KEY=<the key LiteLLM sends as x-api-key>
    uvicorn litellm_guardrail_shim:app --host 127.0.0.1 --port 8100

Security posture. This endpoint sits on the request path and speaks about PII, so:

- **Fail closed.** A missing or mismatched ``x-api-key`` is 401, and any Shield
  failure becomes ``BLOCKED`` rather than ``NONE``. Returning ``NONE`` would let
  the request continue and hand the provider exactly the data the guardrail exists
  to withhold.
- **Constant-time key comparison** (``hmac.compare_digest``), matching the Shield's
  own ``/v1/guard`` surface.
- **The shim key is mandatory.** With it unset every request is refused rather than
  the app running open.
- **Bounds mirror the Shield's default** guard-API ceilings: 4096 texts and 8,000,000
  characters. On the request side each tool call counts as one entry, with arguments or
  without, and its arguments count toward the characters. Before 1.11.0 the shim used 256
  and 1,000,000. If you raise ``GUARD_MAX_TEXTS_PER_REQUEST`` or
  ``GUARD_MAX_TOTAL_TEXT_CHARS`` on the Shield, raise the two constants below to the same
  values; never set them above the Shield's.
  Invariant 1 applies to this surface exactly as it does to the proxy.
- **No request or response body is ever logged**, and no text is echoed into an
  error message. Invariant 4.
- **Session scope.** The Shield scopes a vault by ``(session_id, virtual_key_id)``,
  and every caller of this shim shares one virtual key, so the session id is what
  keeps LiteLLM users apart. It is an HMAC, keyed with the shim key, of the LiteLLM
  caller's ``request_data.user_api_key_hash`` and ``litellm_call_id``: a request
  that reuses another user's call id under a different LiteLLM key gets a different
  vault. Only when LiteLLM sends no caller identity (a proxy with no auth) does it
  fall back to ``litellm-<call id>``, which is as strong as the call id is secret.
  Use a **dedicated** Shield virtual key for the shim, and treat the shim key as
  equivalent in power to that Shield key.

Tool calls. On the request side the shim redacts the ``arguments`` of every tool call it
receives, in the same batch as the texts. If no argument holds a value the Shield redacts,
the answer is the same as without tool calls. If one does, the shim answers ``BLOCKED`` by
default: LiteLLM 1.105.0 and older ignore tool calls a guardrail returns, and the shim
cannot know whether the LiteLLM and the route that call it write them back. Set
``SHIM_TOOL_CALL_WRITE_BACK=true`` only on a LiteLLM that writes them back (1.113.3 does on
``/v1/chat/completions``); the shim then returns the redacted ``tool_calls``. On the reply
side tool calls are not touched: their arguments reach the client as the model wrote them.

Streaming restoration is available, and off unless you ask for it. Set
``SHIM_STREAMING_REHYDRATION=true`` -- and only if LiteLLM's guardrail config also
sets ``streaming_transform_mode: incremental_diff``, since LiteLLM's default
(``block_only``) silently discards a rewriting guardrail's output on the streaming
path. The flag exists because LiteLLM's request body carries no "am I streaming"
field, so the shim cannot tell the two apart; and applying a holdback to a
non-streaming response would withhold a tail that never receives a flush, losing
the value rather than protecting it.

The mapping, validated against ``SSERehydrationBuffer`` in
``tests/integrations/litellm/test_generic_guardrail_shim.py``:

- The Shield's ``/v1/guard/rehydrate/stream`` is called once per round with the
  whole accumulated text and an empty carry, so this shim keeps no per-stream
  state. The buffer's own ``content_buffer`` is the withheld tail, so re-feeding
  the accumulated text reproduces it deterministically.
- It answers ``{"text": emitted, "carry": withheld}``; the shim returns
  ``texts = [emitted + carry]`` with ``stream_holdback_chars = len(carry)``.
- LiteLLM then emits ``text[len(already_emitted) : len(text) - holdback]``, which
  is the newly-safe prefix and never the withheld tail.

That composition is what makes the framework's forward-extension precondition
hold: the withheld region stays raw until it completes, and because it was never
emitted, the restored text that replaces it is still a forward extension of what
the client has already seen.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
from typing import Any, Literal, Optional

import httpx
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

logger = logging.getLogger("llm_shield.litellm_guardrail_shim")

SHIELD_BASE_URL: str = os.environ.get("SHIELD_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
# Virtual key on the Shield. Give the shim its own, so its vault namespace is
# separate from every other client of the Shield.
SHIELD_API_KEY: str = os.environ.get("SHIELD_API_KEY", "")
# What LiteLLM sends as x-api-key (config: litellm_params.api_key).
SHIM_API_KEY: str = os.environ.get("LITELLM_GUARDRAIL_SHIM_KEY", "")

_REDACT_PATH = "/v1/guard/redact"
_REHYDRATE_PATH = "/v1/guard/rehydrate"
_REHYDRATE_STREAM_PATH = "/v1/guard/rehydrate/stream"

# Opt-in. LiteLLM's request body has no streaming flag, and a holdback applied to a
# non-streaming response withholds a tail that never gets flushed -- so this cannot be
# inferred, only configured alongside `streaming_transform_mode: incremental_diff`.
STREAMING_REHYDRATION: bool = os.environ.get("SHIM_STREAMING_REHYDRATION", "false").strip().lower() == "true"

# Opt-in. With it off, a request whose tool-call arguments hold a redactable value is
# blocked, because an older LiteLLM drops returned tool_calls and sends the originals.
TOOL_CALL_WRITE_BACK: bool = os.environ.get("SHIM_TOOL_CALL_WRITE_BACK", "false").strip().lower() == "true"

_TOOL_CALL_BLOCKED_REASON = (
    "LLM Shield: a tool call in this request has a value to redact in its arguments, and this "
    "LiteLLM wiring may send the arguments unredacted. Blocking the request. For tool calls use "
    "LiteLLM's built-in llm_shield_proxy guardrail (LiteLLM 1.106.0 and later) or the in-process "
    "guardrail litellm_guardrail.py (older LiteLLM)."
)

# Mirror llm_shield_proxy.api.guard_router's ceilings. Duplicated deliberately: a
# bound that lives only in the thing being called is not a bound on the caller.
MAX_TEXTS_PER_REQUEST = 4096
MAX_TOTAL_TEXT_CHARS = 8_000_000
# Bound before the value is used to build a header.
MAX_SESSION_ID_CHARS = 200

_TIMEOUT_SECONDS = 10.0


class GuardrailRequest(BaseModel):
    """The subset of LiteLLM's request this shim acts on.

    Extra fields (``images``, ``tools``, ``request_headers``, ...) are accepted and
    ignored, matching LiteLLM's own lenient parsing. ``tool_calls`` is read on the
    request side only: see the module docstring.
    """

    texts: list[str] = Field(default_factory=list)
    tool_calls: Optional[list[Any]] = None
    input_type: Literal["request", "response"]
    litellm_call_id: Optional[str] = None
    # LiteLLM's caller metadata (user_api_key_hash, team id, ...). Only the key hash is
    # read: it is what LiteLLM authenticated, and it is the same on both hooks of a call.
    request_data: Optional[dict[str, Any]] = None


class GuardrailResponse(BaseModel):
    action: Literal["BLOCKED", "NONE", "GUARDRAIL_INTERVENED"]
    blocked_reason: Optional[str] = None
    texts: Optional[list[str]] = None
    # One entry per text, in order: LiteLLM reads this as a per-choice list
    # (`GenericGuardrailAPIResponse.stream_holdback_chars: list[int]`) and drops any other
    # shape, which then emits the stream with no holdback at all.
    stream_holdback_chars: Optional[list[int]] = None
    # The request's tool calls, in order, with redacted arguments. LiteLLM 1.113.3 writes
    # them back; older versions ignore the field.
    tool_calls: Optional[list[Any]] = None


app = FastAPI(title="LLM Shield Proxy - LiteLLM generic guardrail shim")


def _tool_call_arguments(tool_calls: Optional[list[Any]]) -> Optional[list[Optional[str]]]:
    """The ``function.arguments`` string of each tool call, None where a call has none.

    Returns None when an ``arguments`` value is not a string: it cannot be redacted as
    text, so the caller blocks rather than let it through unread.
    """
    found: list[Optional[str]] = []
    for call in tool_calls or []:
        function = call.get("function") if isinstance(call, dict) else None
        arguments = function.get("arguments") if isinstance(function, dict) else None
        if arguments is not None and not isinstance(arguments, str):
            return None
        found.append(arguments)
    return found


def _with_arguments(tool_calls: list[Any], arguments: list[Optional[str]]) -> list[Any]:
    """Each tool call as sent, with its ``function.arguments`` replaced where it had one."""
    rewritten: list[Any] = []
    for call, value in zip(tool_calls, arguments):
        if value is not None:
            call = {**call, "function": {**call["function"], "arguments": value}}
        rewritten.append(call)
    return rewritten


def _authorized(candidate: Optional[str]) -> bool:
    """Constant-time check against the configured shim key.

    Fails closed when no key is configured: an unset secret must never mean
    "open", which is how this kind of shim usually ends up exposed.
    """
    if not SHIM_API_KEY:
        return False
    return hmac.compare_digest(candidate or "", SHIM_API_KEY)


def _caller_identity(request_data: Optional[dict[str, Any]]) -> Optional[str]:
    """The LiteLLM key the call was authenticated with, as LiteLLM's hash of it, or None."""
    if not isinstance(request_data, dict):
        return None
    key_hash = request_data.get("user_api_key_hash")
    if not isinstance(key_hash, str) or not key_hash or len(key_hash) > MAX_SESSION_ID_CHARS:
        return None
    return key_hash


def _session_id(call_id: Optional[str], identity: Optional[str] = None) -> Optional[str]:
    """Namespaces a LiteLLM call id into a Shield session id, bound to the caller.

    With a caller identity the id is ``litellm_u_`` plus HMAC-SHA256(shim key, identity,
    call id) -- a prefix the fallback below can never produce -- so another LiteLLM user who learns or reuses this call id lands in a
    different vault, and nobody without the shim key can compute the id. Without one
    (LiteLLM running with no auth sends none) it falls back to ``litellm-<call id>``:
    then the call id is the only secret, and a caller who can choose or learn another
    caller's call id can read that caller's restored values. The prefix keeps this
    surface's vaults from colliding with any other client of the same virtual key.
    """
    if not call_id or len(call_id) > MAX_SESSION_ID_CHARS:
        return None
    if identity:
        message = f"{len(identity)}:{identity}|{call_id}".encode("utf-8")
        return "litellm_u_" + hmac.new(SHIM_API_KEY.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return f"litellm-{call_id}"


async def _call_shield(path: str, session_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Calls one Shield guard endpoint. Raises on any transport or status error."""
    headers = {
        "Authorization": f"Bearer {SHIELD_API_KEY}",
        "Content-Type": "application/json",
        "X-Session-ID": session_id,
    }
    async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS) as client:
        response = await client.post(f"{SHIELD_BASE_URL}{path}", headers=headers, json=payload)
        response.raise_for_status()
        result = response.json()
    if not isinstance(result, dict):
        raise ValueError("Shield returned a non-object payload")
    return result


def _blocked_on_failure(exc: Exception, call: str) -> GuardrailResponse:
    """Fail closed, and never log the payload: it is the text under inspection.

    A Shield that answered with an error status (for example 413 when a batch is over
    its guard limits) is reachable, so say which status it gave.
    """
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        logger.warning("LLM Shield shim: call to %s returned %s", call, status)
        return GuardrailResponse(
            action="BLOCKED",
            blocked_reason=f"LLM Shield returned {status}; blocking the request.",
        )
    logger.warning("LLM Shield shim: call to %s failed", call)
    return GuardrailResponse(
        action="BLOCKED",
        blocked_reason="LLM Shield is unreachable; blocking the request.",
    )


async def _restore_streaming(request: GuardrailRequest, session_id: str) -> GuardrailResponse:
    """Restores one round of an accumulated streaming reply.

    LiteLLM hands over the accumulated text each round and emits
    ``text[len(already_emitted) : len(text) - holdback]`` from whatever we return.
    The Shield's stream endpoint answers ``emitted`` plus the ``carry`` it withheld,
    so returning their concatenation as the text, with ``len(carry)`` as the
    holdback, hands LiteLLM exactly the newly-safe prefix and nothing more.
    """
    restored: list[str] = []
    holdbacks: list[int] = []

    for text in request.texts:
        try:
            # Two calls per round, and the reason is the final flush. LiteLLM forces
            # holdback to 0 on the last round, so whatever is withheld at that point is
            # emitted verbatim -- which means the withheld region has to be the RESTORED
            # text, not the raw token, or every stream ends with the user looking at a
            # placeholder. The stream call supplies the withheld length; the
            # complete-text call supplies the restored text.
            carried = await _call_shield(
                _REHYDRATE_STREAM_PATH,
                session_id,
                {"text": text, "carry": "", "final": False},
            )
            complete = await _call_shield(_REHYDRATE_PATH, session_id, {"texts": [text]})
        except Exception as exc:
            return _blocked_on_failure(exc, "rehydrate")

        carry = carried.get("carry")
        restored_texts = complete.get("texts")
        if (
            not isinstance(carry, str)
            or not isinstance(restored_texts, list)
            or len(restored_texts) != 1
            or not isinstance(restored_texts[0], str)
        ):
            logger.warning("LLM Shield shim: rehydrate returned an unusable payload shape")
            return GuardrailResponse(
                action="BLOCKED",
                blocked_reason="LLM Shield returned an unexpected payload; blocking the request.",
            )

        restored.append(restored_texts[0])
        # The withheld length is measured on the raw text, so applying it to the restored
        # text can only ever withhold MORE than strictly necessary -- which delays a
        # value but never emits one early. LiteLLM applies the holdback per choice, from a
        # list aligned with `texts`; a scalar is not a list and is ignored, so the stream
        # would go out with no holdback and end truncated once the restored text is
        # shorter than what was already emitted.
        holdbacks.append(len(carry))

    if restored == request.texts and not any(holdbacks):
        return GuardrailResponse(action="NONE")
    return GuardrailResponse(action="GUARDRAIL_INTERVENED", texts=restored, stream_holdback_chars=holdbacks)


@app.post("/beta/litellm_basic_guardrail_api")
async def basic_guardrail_api(
    request: GuardrailRequest,
    x_api_key: Optional[str] = Header(None, alias="x-api-key"),
) -> Any:
    """LiteLLM's Generic Guardrail API contract.

    ``input_type == "request"`` redacts; anything else restores. Both go through the
    Shield's existing endpoints, so the PII boundary is unchanged by this shim.
    """
    if not _authorized(x_api_key):
        return JSONResponse(status_code=401, content={"detail": "Invalid API key"})

    # Bounds before the payload is copied, forwarded, or used to build a header. The
    # request's tool calls are read only on the request side, and each one counts as an
    # entry, with arguments or without, before any of them is walked or copied. The same
    # count bounds the tool_calls returned with SHIM_TOOL_CALL_WRITE_BACK on: the shim
    # returns the calls it was sent, one for one.
    tool_calls = (request.tool_calls or []) if request.input_type == "request" else []
    if len(request.texts) > MAX_TEXTS_PER_REQUEST:
        return JSONResponse(
            status_code=413,
            content={"detail": f"texts exceeds {MAX_TEXTS_PER_REQUEST} entries"},
        )
    if len(request.texts) + len(tool_calls) > MAX_TEXTS_PER_REQUEST:
        return JSONResponse(
            status_code=413,
            content={"detail": f"texts and tool_calls together exceed {MAX_TEXTS_PER_REQUEST} entries"},
        )

    # Tool-call arguments travel in the request's redact batch, after the texts.
    arguments = _tool_call_arguments(tool_calls)
    if arguments is None:
        logger.warning("LLM Shield shim: a tool call has arguments that are not a string")
        return GuardrailResponse(
            action="BLOCKED",
            blocked_reason="LLM Shield: a tool call's arguments are not a string; blocking the request.",
        )
    batch = request.texts + [value for value in arguments if value is not None]
    if sum(len(text) for text in batch) > MAX_TOTAL_TEXT_CHARS:
        return JSONResponse(
            status_code=413,
            content={"detail": f"texts exceeds {MAX_TOTAL_TEXT_CHARS} characters"},
        )

    session_id = _session_id(request.litellm_call_id, _caller_identity(request.request_data))
    if session_id is None:
        # Without a call id the reply cannot be restored, and answering NONE would
        # send the caller placeholders. Block, and say why.
        logger.warning("LLM Shield shim: request without a usable litellm_call_id")
        return GuardrailResponse(
            action="BLOCKED",
            blocked_reason=(
                "LLM Shield: no litellm_call_id on the request, so redaction cannot be "
                "correlated with the reply. Blocking rather than returning placeholders."
            ),
        )

    if request.input_type != "request" and STREAMING_REHYDRATION:
        return await _restore_streaming(request, session_id)

    path = _REDACT_PATH if request.input_type == "request" else _REHYDRATE_PATH
    try:
        result = await _call_shield(path, session_id, {"texts": batch})
    except Exception as exc:
        return _blocked_on_failure(exc, path)

    replaced = result.get("texts")
    if (
        not isinstance(replaced, list)
        or len(replaced) != len(batch)
        or not all(isinstance(item, str) for item in replaced)
    ):
        # LiteLLM replaces `texts` wholesale, so a length or type change has no
        # safe mapping. Refuse rather than guess.
        logger.warning("LLM Shield shim: %s returned an unusable payload shape", path)
        return GuardrailResponse(
            action="BLOCKED",
            blocked_reason="LLM Shield returned an unexpected payload; blocking the request.",
        )

    texts_out = replaced[: len(request.texts)]
    if replaced[len(request.texts) :] != batch[len(request.texts) :]:
        if not TOOL_CALL_WRITE_BACK:
            logger.warning("LLM Shield shim: blocked a request with a value to redact in tool-call arguments")
            return GuardrailResponse(action="BLOCKED", blocked_reason=_TOOL_CALL_BLOCKED_REASON)
        redacted = iter(replaced[len(request.texts) :])
        new_arguments = [None if value is None else next(redacted) for value in arguments]
        return GuardrailResponse(
            action="GUARDRAIL_INTERVENED",
            texts=texts_out,
            tool_calls=_with_arguments(tool_calls, new_arguments),
        )

    if texts_out == request.texts:
        # Nothing moved. NONE keeps LiteLLM's logs honest about whether the
        # guardrail actually intervened.
        return GuardrailResponse(action="NONE")

    return GuardrailResponse(action="GUARDRAIL_INTERVENED", texts=texts_out)


if __name__ == "__main__":  # pragma: no cover - convenience entry point only
    import uvicorn

    uvicorn.run(
        app,
        host=os.environ.get("SHIM_HOST", "127.0.0.1"),
        port=int(os.environ.get("SHIM_PORT", "8100")),
    )
