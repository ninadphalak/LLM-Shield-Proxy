"""
title: LLM Shield Proxy
author: Ninad Phalak
author_url: https://llmshieldproxy.com
description: Replaces personal data in each chat request with made-up values before it goes to the model, and puts the real values back in the reply. Needs a running LLM Shield Proxy.
version: 0.1.0
license: Apache-2.0
required_open_webui_version: 0.14.3
"""

import copy
import hashlib
import json
import re
import secrets
from typing import Literal

import httpx
from pydantic import BaseModel, Field

# The fields of a message, an output item or a Responses event that hold readable text.
TEXT_KEYS = {"content", "text", "arguments", "output", "refusal", "reasoning", "reasoning_content", "thinking"}
SKIP_KEYS = {"image_url", "input_audio", "file"}
THINKING_KEYS = ("reasoning_content", "reasoning", "thinking")
STATE = "llm_shield_proxy"
TEXTS_PER_CALL = 4000  # the proxy takes 4096 by default
BACKGROUND = {"title": "titles", "tags": "tags", "follow_up": "follow-up questions", "autocomplete": "autocomplete"}


class ShieldError(Exception):
    pass


class ShieldUnreachable(ShieldError):
    pass


def text_slots(node):
    """Every (container, key) under `node` whose value is a text to send to the proxy."""
    if isinstance(node, list):
        for item in node:
            yield from text_slots(item)
    elif isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, str):
                if key in TEXT_KEYS and value:
                    yield node, key
            elif key not in SKIP_KEYS:
                yield from text_slots(value)


def json_leaves(node):
    """The strings, keys and whole numbers of a JSON value, in a fixed order."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from json_leaves(value)
    elif isinstance(node, list):
        for value in node:
            yield from json_leaves(value)
    elif isinstance(node, str) or (isinstance(node, int) and not isinstance(node, bool)):
        yield str(node)


def with_leaves(node, new):
    """The same JSON value with its leaves taken from the iterator `new`."""
    if isinstance(node, dict):
        return {next(new): with_leaves(value, new) for value in node.values()}
    if isinstance(node, list):
        return [with_leaves(value, new) for value in node]
    if isinstance(node, str):
        return next(new)
    if isinstance(node, int) and not isinstance(node, bool):
        text = next(new)
        return int(text) if re.fullmatch(r"-?\d+", text) else text
    return node


def parse_json(text):
    """The object or list that `text` holds, or None."""
    text = text.strip()
    if text[:1] + text[-1:] not in ("{}", "[]"):
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def open_json_escapes(text):
    """In a JSON text, turns the escapes \\n, \\r and \\t into the real characters.

    Compact JSON holds none of these characters, so `close_json_escapes` can undo it. Without
    this, the "n" of an escape is read as the first letter of the value behind it.
    """
    if text[:1] not in ("{", "[") or "\\" not in text:
        return text, False
    try:
        compact = json.dumps(json.loads(text), ensure_ascii=False)
    except ValueError:
        return text, False
    real = {"n": "\n", "r": "\r", "t": "\t"}
    return re.sub(r"\\(.)", lambda m: real.get(m[1], m[0]), compact), True


def close_json_escapes(text):
    return text.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


class Filter:
    class Valves(BaseModel):
        proxy_url: str = Field(
            "http://host.docker.internal:8000",
            description="Root address of LLM Shield Proxy as Open WebUI sees it, without /v1.",
        )
        api_key: str = Field(
            "",
            description="One of the proxy's VALID_VIRTUAL_KEYS.",
            json_schema_extra={"input": {"type": "password"}},
        )
        when_unreachable: Literal["block", "send unprotected"] = Field(
            "block",
            description="Block, because sending anyway would give the provider the real values with no one noticing.",
        )
        timeout_seconds: float = Field(10, gt=0, description="Longest wait for one call to the proxy.")
        warn_about_background_tasks: bool = Field(
            True,
            description="Tell administrators in the chat when titles, tags or similar go to the model unprotected.",
        )
        priority: int = Field(1000, description="Filters run from low to high. Keep this one last.")

    def __init__(self):
        self.valves = self.Valves()
        self.client = None

    # The proxy's three calls

    async def _call(self, path, state, body):
        valves = self.valves
        if self.client is None:
            # These calls hold the real values: never send them through an HTTP proxy named in the environment.
            # The Shield closes an idle connection after 5 seconds, so drop it before that.
            self.client = httpx.AsyncClient(trust_env=False, limits=httpx.Limits(keepalive_expiry=2))
        headers = {"X-Session-ID": state["session"]}
        if valves.api_key:
            headers["Authorization"] = f"Bearer {valves.api_key}"
        url = f"{valves.proxy_url.strip().rstrip('/')}/v1/guard/{path}"
        try:
            reply = await self.client.post(url, json=body, headers=headers, timeout=valves.timeout_seconds)
        except (httpx.TransportError, httpx.InvalidURL) as error:
            raise ShieldUnreachable(
                f"LLM Shield Proxy cannot be reached ({type(error).__name__}). An administrator can check that it "
                "is running and that the filter's proxy_url is right."
            ) from None
        if reply.status_code != 200:
            hint = {
                401: "The filter's api_key is not one of the proxy's VALID_VIRTUAL_KEYS.",
                404: "The filter's proxy_url must be the proxy's root address, without /v1.",
                413: "The request is over one of the proxy's size limits. The proxy's log names it.",
                429: "The proxy's rate limit was reached.",
            }.get(reply.status_code, "The proxy's log has the reason.")
            raise ShieldError(f"LLM Shield Proxy refused the request (status {reply.status_code}). {hint}")
        try:
            return reply.json()
        except ValueError:
            raise ShieldError("LLM Shield Proxy sent an answer that is not JSON. Check the filter's proxy_url.") from None

    async def _batch(self, path, state, texts):
        answers = []
        for start in range(0, len(texts), TEXTS_PER_CALL):
            part = texts[start : start + TEXTS_PER_CALL]
            answer = (await self._call(path, state, {"texts": part})).get("texts")
            if not isinstance(answer, list) or len(answer) != len(part):
                raise ShieldError("LLM Shield Proxy sent an unexpected answer. Check the filter's proxy_url.")
            answers += answer
        return answers

    async def _restore_slots(self, state, slots, any_json=False):
        """Restores texts in place. Tool arguments, and with `any_json` every JSON text, are restored value by
        value, because a real value with a line break or a quote in it would break the JSON around it."""
        slots = list(slots)
        parsed = [parse_json(node[key]) if any_json or key == "arguments" else None for node, key in slots]
        groups = [
            [node[key]] if value is None else list(json_leaves(value)) for (node, key), value in zip(slots, parsed)
        ]
        restored = iter(await self._batch("rehydrate", state, [text for group in groups for text in group]))
        for (node, key), value, group in zip(slots, parsed, groups):
            new = [next(restored) for _ in group]
            if new != group:
                node[key] = (
                    new[0] if value is None else json.dumps(with_leaves(value, iter(new)), ensure_ascii=False)
                )

    async def _step(self, state, channel, text, final):
        """Restores one piece of a stream. The proxy says which end to hold back until the next piece."""
        carries = state["carry"]
        carry = carries.get(channel, "")
        if not text and not carry:
            return text
        if state["failed"]:
            carries.pop(channel, None)
            return carry + text
        try:
            answer = await self._call(
                "rehydrate/stream", state, {"text": text, "carry": carry, "final": final}
            )
            text, carry = answer["text"], answer["carry"]
        except (ShieldError, KeyError):
            # Made-up values are safe to show. `outlet` tries again on the finished reply.
            state["failed"] = True
            text, carry = carry + text, ""
        carries[channel] = carry
        if text:
            state["space"][channel] = text[len(text.rstrip()) :]
        return text

    async def _arguments(self, state, channel, text, final):
        """Holds the arguments of a tool call until their JSON is whole, then restores them.

        The opening bracket is sent at once. If the stream breaks off, the call is left with a bare "{", which
        Open WebUI reports as an error. Empty arguments would run the tool without them.
        """
        held = state["arguments"].pop(channel, "")
        if not held:
            text = text.lstrip()
        text = held + text
        if parse_json(text) is None and not final:
            if text:
                state["arguments"][channel] = text
            return "" if held else text[:1]
        call = {"arguments": text}
        if text and not state["failed"]:
            try:
                await self._restore_slots(state, [(call, "arguments")])
            except ShieldError:
                state["failed"] = True
        return call["arguments"][1:] if held else call["arguments"]

    # State of one reply. It lives in Open WebUI's own per-request dict, so nothing is shared
    # between chats and nothing is left behind when a reply is cut off.

    def _state(self, metadata, user):
        metadata = metadata if metadata is not None else {}
        state = metadata.get(STATE)
        if state is None:
            chat = metadata.get("chat_id")
            who = (user or {}).get("id") or metadata.get("user_id")
            name = json.dumps([who, chat]) if chat and who else secrets.token_hex(16)
            state = metadata[STATE] = {
                "session": "owui-" + hashlib.sha256(name.encode()).hexdigest(),
                "replaced": False,
                "failed": False,
                "told": False,
                "carry": {},
                "space": {},
                "tool_calls": {},
                "arguments": {},
            }
        return state

    # Requests

    async def _redact(self, body, metadata, user, emitter):
        state = self._state(metadata, user)
        # Each call to the model starts a new stream. A copy, so the saved chat is never touched.
        state.update(failed=False, carry={}, space={}, tool_calls={}, arguments={})
        messages = copy.deepcopy(body.get("messages") or [])
        slots = list(text_slots(messages))
        try:
            if state["replaced"]:
                # Text that already holds made-up values gets its real values back first.
                # Redacting it twice would replace the made-up values with new ones.
                await self._restore_slots(state, slots, any_json=True)
            opened = [open_json_escapes(node[key]) for node, key in slots]
            redacted = await self._batch("redact", state, [text for text, _ in opened])
        except ShieldUnreachable as error:
            if self.valves.when_unreachable == "block":
                raise ShieldError(f"Message not sent. {error}") from None
            if not state["told"]:
                state["told"] = True
                await self._tell(emitter, "Sent without protection: LLM Shield Proxy cannot be reached.")
            return body
        except ShieldError as error:
            raise ShieldError(f"Message not sent. {error}") from None
        for (node, key), (text, was_json), new in zip(slots, opened, redacted):
            if new != text:
                node[key] = close_json_escapes(new) if was_json else new
                state["replaced"] = True
        body["messages"] = messages
        return body

    async def inlet(self, body: dict, __metadata__=None, __user__=None, __event_emitter__=None) -> dict:
        """The user's message, before Open WebUI searches the web or files with it."""
        await self._warn_about_background_tasks(__user__, __event_emitter__)
        return await self._redact(body, __metadata__, __user__, __event_emitter__)

    async def request(
        self, body: dict, __metadata__=None, __user__=None, __event_emitter__=None, __features__=None
    ) -> dict:
        """Every call to the model, with the file text, search results and tool results added since."""
        # Open WebUI adds the user's saved memories after this step, where no filter sees them, and later sends the
        # chat to the model to find new memories. Both ask this switch. The model's memory tools are set up already
        # and stay: what they return passes here.
        for features in (__features__, (__metadata__ or {}).get("features")):
            if isinstance(features, dict) and features.get("memory"):
                features["memory"] = False
        return await self._redact(body, __metadata__, __user__, __event_emitter__)

    # Replies

    async def stream(self, event: dict, __metadata__=None, __user__=None) -> dict:
        state = self._state(__metadata__, __user__)
        if not state["replaced"] or not isinstance(event, dict):
            return event
        if str(event.get("type", "")).startswith("response."):
            return await self._responses_event(event, state)
        for choice in event.get("choices") or []:
            if isinstance(choice, dict):
                await self._chat_choice(choice, state)
        return event

    async def _chat_choice(self, choice, state):
        delta = choice.get("delta")
        if not isinstance(delta, dict):
            delta = choice["delta"] = {}
        index = choice.get("index", 0)
        finished = bool(choice.get("finish_reason"))
        calls = merge_tool_calls(state["tool_calls"].pop(index, []), delta.get("tool_calls") or [])

        # Thinking ends where the answer starts, and the answer ends where a tool call starts.
        for key in THINKING_KEYS:
            text = delta.get(key) if isinstance(delta.get(key), str) else ""
            text = await self._step(state, f"{index}:{key}", text, bool(finished or delta.get("content") or calls))
            if text or key in delta:
                delta[key] = text
        text = delta.get("content") if isinstance(delta.get("content"), str) else ""
        text = await self._step(state, f"{index}:content", text, bool(finished or calls))
        if text or isinstance(delta.get("content"), str):
            delta["content"] = text

        if calls and text and not finished:
            # Open WebUI places the tool call of an event before its text. Send the text first.
            state["tool_calls"][index] = calls
            delta.pop("tool_calls", None)
            return
        for call in calls:
            function = call.get("function") or {}
            if isinstance(function.get("arguments"), str):
                channel = f"{index}:{call.get('index', 0)}"
                function["arguments"] = await self._arguments(state, channel, function["arguments"], False)
        if finished:
            for channel in [c for c in state["arguments"] if c.startswith(f"{index}:")]:
                text = await self._arguments(state, channel, "", True)
                if text:
                    tail = {"index": int(channel.rsplit(":", 1)[1]), "function": {"arguments": text}}
                    calls = merge_tool_calls(calls, [tail])
        if calls:
            delta["tool_calls"] = calls

    async def _responses_event(self, event, state):
        """A Responses API connection: deltas as above; the later events repeat the whole text."""
        kind = event["type"]
        family, _, ending = kind.rpartition(".")
        place = event.get("content_index", event.get("summary_index", 0))
        channel = f"{event.get('output_index', 0)}:{family}:{place}"
        step = self._arguments if family == "response.function_call_arguments" else self._step
        if ending == "delta":
            if isinstance(event.get("delta"), str):
                event["delta"] = await step(state, channel, event["delta"], False)
            return event
        if ending == "done" and (state["carry"].get(channel) or state["arguments"].get(channel)):
            # A program that calls Open WebUI's API reads the deltas only, so the held end goes out as one more
            # delta in place of this event. The events after this one repeat the whole text.
            same = {k: v for k, v in event.items() if k not in TEXT_KEYS and k != "name"}
            return {**same, "type": f"{family}.delta", "delta": await step(state, channel, "", True)}
        whole = [
            {key: event[key] for key in TEXT_KEYS if isinstance(event.get(key), str)},
            event.get("part"),
            event.get("item"),
            (event.get("response") or {}).get("output"),
        ]
        if not state["failed"]:
            try:
                await self._restore_slots(state, text_slots(whole))
                event.update(whole[0])
            except ShieldError:
                state["failed"] = True
        # Open WebUI now holds the whole text, so the held-back ends are no longer needed.
        if kind == "response.output_item.done":
            done = f"{event.get('output_index', 0)}:"
            state["carry"] = {c: text for c, text in state["carry"].items() if not c.startswith(done)}
        elif whole[3]:
            state["carry"] = {}
        return event

    async def outlet(self, body: dict, __metadata__=None, __user__=None, __event_emitter__=None) -> dict:
        """The finished reply: the only step for a reply that was not streamed, and a second check for one that was."""
        state = self._state(__metadata__, __user__)
        messages = body.get("messages") or []
        reply = next((m for m in reversed(messages) if m.get("id") == body.get("id")), None)
        if reply is None and messages and messages[-1].get("role") == "assistant":
            reply = messages[-1]
        if not state["replaced"] or reply is None:
            return body
        self._append_held_text(reply, state)
        shown = {"content": reply.get("content")}
        try:
            await self._restore_slots(state, text_slots([shown, reply.get("output")]))
            reply["content"] = shown["content"]
        except ShieldError:
            await self._tell(
                __event_emitter__,
                "This reply may hold made-up values: LLM Shield Proxy did not answer while they were being put back.",
            )
        return body

    def _append_held_text(self, reply, state):
        """A stream that broke off never said it was finished. Its held-back end goes back here."""
        for channel, text in state["carry"].items():
            if not text:
                continue
            text = state["space"].get(channel, "") + text  # Open WebUI has trimmed the end of the reply
            thinking = "reasoning" in channel or "thinking" in channel
            wanted = "reasoning" if thinking else "message"
            for item in reversed(reply.get("output") or []):
                parts = item.get("content") if item.get("type") == wanted else None
                if parts and isinstance(parts[-1].get("text"), str):
                    parts[-1]["text"] = parts[-1]["text"].rstrip() + text
                    break
            if not thinking and isinstance(reply.get("content"), str):
                reply["content"] = reply["content"].rstrip() + text
        state["carry"] = {}

    # Messages to the person in the chat

    async def _tell(self, emitter, text):
        if emitter:
            await emitter({"type": "status", "data": {"description": text, "done": True}})

    async def _warn_about_background_tasks(self, user, emitter):
        """Open WebUI runs no filter on these calls, so an administrator should know they are on."""
        if not self.valves.warn_about_background_tasks or (user or {}).get("role") != "admin":
            return
        try:
            from open_webui.models.config import Config

            on = [name for key, name in BACKGROUND.items() if await Config.get(f"system_model.{key}.enable")]
        except Exception:
            return  # Another version of Open WebUI keeps these settings elsewhere.
        if on:
            await self._tell(
                emitter,
                f"Not protected: Open WebUI sends chat text for {', '.join(on)} to the model without filters. "
                "Turn them off, or see this filter's set-up steps.",
            )


def merge_tool_calls(first, second):
    """Joins the pieces of tool calls, so that each call appears once."""
    merged = copy.deepcopy(first)
    for call in second:
        same = next((c for c in merged if c.get("index") == call.get("index")), None)
        if same is None:
            merged.append(copy.deepcopy(call))
            continue
        function, new = same.setdefault("function", {}), call.get("function") or {}
        function["arguments"] = (function.get("arguments") or "") + (new.get("arguments") or "")
        if new.get("name"):
            function["name"] = new["name"]
    return merged
