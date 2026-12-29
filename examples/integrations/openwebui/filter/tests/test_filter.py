"""Runs without Docker: a fake guard API that holds back the tail as the real one does."""

import asyncio
import copy
import json
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parents[1]))
from llm_shield_proxy_filter import Filter  # noqa: E402

REAL = {"jane@example.com": "amy77@example.org", "+1 415 555 0134": "+1 673 517 1101"}
FAKE = {v: k for k, v in REAL.items()}


class FakeGuard:
    def __init__(self):
        self.calls, self.sessions, self.down, self.status = [], {}, False, 200

    def __call__(self, request):
        path = request.url.path.removeprefix("/v1/guard/")
        body, session = json.loads(request.content), request.headers["x-session-id"]
        self.calls.append((path, session, body))
        if self.down:
            raise httpx.ConnectError("refused")
        if self.status != 200:
            return httpx.Response(self.status, json={"error": {}})
        if len(body.get("texts", [])) > 4096:
            return httpx.Response(413, json={"error": {}})
        known = self.sessions.setdefault(session, {})
        if path == "redact":
            return httpx.Response(200, json={"texts": [self.redact(t, known) for t in body["texts"]]})
        if path == "rehydrate":
            return httpx.Response(200, json={"texts": [self.restore(t, known) for t in body["texts"]]})
        text = self.restore(body["carry"] + body["text"], known)
        held = 0
        if not body["final"]:
            for fake in known:
                for size in range(1, len(fake)):
                    if text.endswith(fake[:size]):
                        held = max(held, size)
        cut = len(text) - held
        return httpx.Response(200, json={"text": text[:cut], "carry": text[cut:]})

    @staticmethod
    def redact(text, known):
        for fake in FAKE:  # a second redact replaces made-up values too, as the real one does
            assert fake not in text, "made-up value redacted twice"
        for real, fake in REAL.items():
            if real in text:
                known[fake] = real
                text = text.replace(real, fake)
        return text

    @staticmethod
    def restore(text, known):
        for fake, real in known.items():
            text = text.replace(fake, real)
        return text


@pytest.fixture
def guard():
    return FakeGuard()


@pytest.fixture
def shield(guard):
    f = Filter()
    f.client = httpx.AsyncClient(transport=httpx.MockTransport(guard))
    return f


USER = {"id": "u1", "role": "user"}


def meta(chat="c1", message="m1"):
    return {"chat_id": chat, "message_id": message}


async def ask(f, m, text="Mail jane@example.com or +1 415 555 0134"):
    body = await f.inlet({"messages": [{"role": "user", "content": text}]}, m, USER)
    return await f.request(body, m, USER)


def chunk(content=None, finish=None, **delta):
    if content is not None:
        delta["content"] = content
    return {"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}


async def play(f, m, events):
    return [copy.deepcopy(await f.stream(e, m, USER)) for e in events]


def text_of(events, key="content"):
    return "".join(c["delta"].get(key) or "" for e in events for c in e["choices"])


def run(coro):
    return asyncio.run(coro)


def reply_of(text):
    return {
        "id": "m1",
        "role": "assistant",
        "content": text,
        "output": [{"type": "message", "content": [{"type": "output_text", "text": text}]}],
    }


def test_request_is_redacted_once_and_the_callers_message_is_untouched(shield):
    m, original = meta(), {"role": "user", "content": "Mail jane@example.com"}

    async def go():
        body = await shield.inlet({"messages": [original]}, m, USER)
        body["messages"].append({"role": "tool", "content": "found +1 415 555 0134"})
        return await shield.request(body, m, USER)

    body = run(go())
    assert body["messages"][0]["content"] == "Mail amy77@example.org"
    assert body["messages"][1]["content"] == "found +1 673 517 1101"
    assert original["content"] == "Mail jane@example.com"


def test_parts_and_tool_arguments_are_redacted_and_images_are_not_sent(shield, guard):
    parts = [{"type": "text", "text": "jane@example.com"}, {"type": "image_url", "image_url": {"url": "data:xyz"}}]
    function = {"name": "f", "arguments": '{"a": "x\\njane@example.com"}'}
    messages = [
        {"role": "user", "content": parts},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "t", "function": function}]},
    ]
    body = run(shield.inlet({"messages": messages}, meta(), USER))
    assert body["messages"][0]["content"][0]["text"] == "amy77@example.org"
    arguments = body["messages"][1]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(arguments) == {"a": "x\namy77@example.org"}
    assert "xyz" not in json.dumps(guard.calls)
    assert "x\njane@example.com" in guard.calls[0][2]["texts"][1]  # no letter glued to the value


@pytest.mark.parametrize("cuts", [[], [5], [3, 9], [1, 2, 3, 4], list(range(1, 17))])
def test_stand_in_cut_anywhere_is_restored(shield, cuts):
    async def go():
        m = meta()
        await ask(shield, m)
        fake = "amy77@example.org"
        points = [0, *cuts, len(fake)]
        pieces = [fake[a:b] for a, b in zip(points, points[1:])]
        return await play(shield, m, [chunk("Mail "), *map(chunk, pieces), chunk(" now."), chunk(finish="stop")])

    events = run(go())
    assert text_of(events) == "Mail jane@example.com now."
    assert "amy77" not in json.dumps(events)


def test_held_tail_is_sent_with_the_finish_event(shield):
    async def go():
        m = meta()
        await ask(shield, m)
        return await play(shield, m, [chunk("Try amy7"), chunk(finish="stop")])

    events = run(go())
    assert text_of(events[:1]) == "Try "
    assert text_of(events) == "Try amy7"
    assert events[-1]["choices"][0]["finish_reason"] == "stop"


def test_stream_that_breaks_off_gets_its_tail_back_in_outlet(shield):
    async def go():
        m = meta()
        await ask(shield, m)
        shown = text_of(await play(shield, m, [chunk("Mail amy77@exa")]))
        out = await shield.outlet({"id": "m1", "messages": [reply_of(shown.rstrip())]}, m, USER)
        return shown, out["messages"][0]

    shown, reply = run(go())
    assert shown == "Mail "
    assert reply["content"] == reply["output"][0]["content"][0]["text"] == "Mail amy77@exa"


def test_two_chats_at_once_do_not_mix(shield, guard):
    async def go():
        a, b = meta("a"), meta("b")
        await ask(shield, a, "jane@example.com")
        await ask(shield, b, "+1 415 555 0134")
        out = {"a": [], "b": []}
        for x, y in zip(["amy77@", "example.org"], ["+1 673", " 517 1101"]):
            out["a"] += await play(shield, a, [chunk(x)])
            out["b"] += await play(shield, b, [chunk(y)])
        return text_of(out["a"]), text_of(out["b"])

    assert run(go()) == ("jane@example.com", "+1 415 555 0134")
    assert len({session for _, session, _ in guard.calls}) == 2


def test_calls_without_a_chat_id_get_a_session_each(shield, guard):
    async def go():
        await ask(shield, {"chat_id": ""})
        await ask(shield, {"chat_id": ""})

    run(go())
    assert len({session for _, session, _ in guard.calls}) == 2


def test_nothing_replaced_means_no_call_per_chunk(shield, guard):
    async def go():
        m = meta()
        await ask(shield, m, "Hello")
        before = len(guard.calls)
        events = await play(shield, m, [chunk("Hi"), chunk(finish="stop")])
        return text_of(events), len(guard.calls) - before

    assert run(go()) == ("Hi", 0)


def test_thinking_and_answer_have_separate_tails(shield):
    async def go():
        m = meta()
        await ask(shield, m)
        events = [chunk(reasoning_content="so amy7"), chunk("Mail amy77@"), chunk("example.org"), chunk(finish="stop")]
        return await play(shield, m, events)

    events = run(go())
    assert text_of(events, "reasoning_content") == "so amy7"
    assert events[1]["choices"][0]["delta"]["reasoning_content"] == "amy7"
    assert text_of(events) == "Mail jane@example.com"


def test_tool_arguments_are_restored_and_text_goes_before_the_call(shield):
    def call(arguments, **first):
        return {"index": 0, **first, "function": {"arguments": arguments, **({"name": "send"} if first else {})}}

    async def go():
        m = meta()
        await ask(shield, m)
        events = [
            chunk("I will mail amy77@example."),
            chunk(tool_calls=[call("", id="t1")]),
            chunk(tool_calls=[call('{"to":"amy77@')]),
            chunk(tool_calls=[call('example.org"}')]),
            chunk(finish="tool_calls"),
        ]
        return await play(shield, m, events)

    deltas = [e["choices"][0]["delta"] for e in run(go())]
    assert "tool_calls" not in deltas[1] and deltas[1]["content"] == "amy77@example."
    calls = [c for d in deltas for c in d.get("tool_calls") or []]
    assert calls[0]["id"] == "t1" and calls[0]["function"]["name"] == "send"
    assert json.loads("".join(c["function"]["arguments"] for c in calls)) == {"to": "jane@example.com"}


def test_responses_events_are_restored_everywhere(shield):
    full = "Mail amy77@example.org"
    part = {"type": "output_text", "text": full}
    item = {"type": "message", "id": "i", "content": [part]}

    def delta(text):
        return {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": text}

    source = [
        delta("Mail amy77@"),
        delta("example.org"),
        {"type": "response.output_text.done", "output_index": 0, "text": full},
        {"type": "response.content_part.done", "output_index": 0, "part": part},
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": {"id": "r", "output": [item], "usage": {"total_tokens": 1}}},
    ]

    async def go():
        m = meta()
        await ask(shield, m)
        return await play(shield, m, copy.deepcopy(source)), m

    events, m = run(go())
    assert "amy77" not in json.dumps(events)
    assert "".join(e.get("delta", "") for e in events) == "Mail jane@example.com"
    assert events[3]["part"]["text"] == "Mail jane@example.com"
    assert events[-1]["response"]["usage"] == {"total_tokens": 1}
    assert m["llm_shield_proxy"]["carry"] == {}


def test_outlet_restores_a_reply_that_was_not_streamed(shield):
    async def go():
        m = meta()
        await ask(shield, m)
        return await shield.outlet({"id": "m1", "messages": [reply_of("Mail amy77@example.org")]}, m, USER)

    assert run(go())["messages"] == [reply_of("Mail jane@example.com")]


def test_unreachable_blocks_by_default_and_can_be_allowed(shield, guard):
    guard.down = True
    with pytest.raises(Exception, match="Message not sent. LLM Shield Proxy cannot be reached"):
        run(ask(shield, meta()))
    shield.valves.when_unreachable = "send unprotected"
    said = []

    async def emitter(event):
        said.append(event["data"]["description"])

    body = run(shield.inlet({"messages": [{"role": "user", "content": "jane@example.com"}]}, meta(), USER, emitter))
    assert body["messages"][0]["content"] == "jane@example.com"
    assert said == ["Sent without protection: LLM Shield Proxy cannot be reached."]


@pytest.mark.parametrize("status", [401, 404, 413, 500])
def test_a_refusal_always_blocks(shield, guard, status):
    guard.status = status
    shield.valves.when_unreachable = "send unprotected"
    with pytest.raises(Exception, match=f"Message not sent.*{status}"):
        run(ask(shield, meta()))


def test_proxy_lost_in_mid_reply_keeps_the_text_and_stops_asking(shield, guard):
    async def go():
        m = meta()
        await ask(shield, m)
        first = await play(shield, m, [chunk("Mail amy77@")])
        guard.down = True
        before = len(guard.calls)
        rest = await play(shield, m, [chunk("exam"), chunk("ple.org"), chunk(finish="stop")])
        return text_of(first + rest), len(guard.calls) - before

    assert run(go()) == ("Mail amy77@example.org", 1)


def test_responses_end_of_reply_leaves_as_a_delta(shield):
    """An API caller of Open WebUI gets the deltas only, and the proxy holds a value that ends the reply."""
    at = {"output_index": 0, "content_index": 0, "item_id": "i"}
    source = [
        {"type": "response.output_text.delta", **at, "delta": "Mail amy7"},
        {"type": "response.output_text.done", **at, "sequence_number": 7, "text": "Mail amy7"},
    ]

    async def go():
        m = meta()
        await ask(shield, m)
        return await play(shield, m, source)

    events = run(go())
    assert [e["delta"] for e in events] == ["Mail ", "amy7"]
    assert events[1] == {"type": "response.output_text.delta", **at, "sequence_number": 7, "delta": "amy7"}


@pytest.mark.parametrize("value", ["-----BEGIN KEY-----\nabc\n-----END KEY-----", 'say "hi" \\ there'])
def test_a_value_that_needs_escaping_keeps_tool_arguments_valid(shield, monkeypatch, value):
    monkeypatch.setitem(REAL, value, "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setitem(FAKE, "AKIAIOSFODNN7EXAMPLE", value)
    pieces = ['{"key": "AKIAIOSF', 'ODNN7EXAMPLE", "n": 1', ', "ok": true}']

    async def go():
        m = meta()
        await ask(shield, m, "Store " + value)
        events = await play(shield, m, [chunk(tool_calls=[{"index": 0, "function": {"arguments": p}}]) for p in pieces])
        reply = {**reply_of("x"), "output": [{"type": "function_call", "arguments": "".join(pieces)}]}
        return events, (await shield.outlet({"id": "m1", "messages": [reply]}, m, USER))["messages"][0]["output"]

    events, output = run(go())
    streamed = "".join(e["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"] for e in events)
    assert json.loads(streamed) == json.loads(output[0]["arguments"]) == {"key": value, "n": 1, "ok": True}


def test_unfinished_tool_arguments_leave_with_the_finish_event(shield):
    async def go():
        m = meta()
        await ask(shield, m)
        call = {"index": 0, "id": "t", "function": {"name": "f", "arguments": '{"to": "amy77@example.org"'}}
        return await play(shield, m, [chunk(tool_calls=[call]), chunk(finish="length")])

    events = run(go())
    last = events[1]["choices"][0]["delta"]["tool_calls"]
    # The opening bracket goes out at once: a stream that breaks off here leaves arguments that do not parse.
    assert events[0]["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"] == "{"
    assert last == [{"index": 0, "function": {"arguments": '"to": "jane@example.com"'}}]


def test_memories_are_switched_off_after_the_tools_are_set_up(shield):
    async def go():
        features = {"memory": True, "web_search": True}
        m = {**meta(), "features": features}
        body = await shield.inlet({"messages": [{"role": "user", "content": "hi"}], "features": features}, m, USER)
        kept = dict(features)
        await shield.request(body, m, USER, __features__=features)
        return kept, features

    assert run(go()) == ({"memory": True, "web_search": True}, {"memory": False, "web_search": True})


def test_two_users_with_the_same_chat_id_do_not_share_values(shield, guard):
    async def go():
        for user in ("u1", "u2"):
            await shield.inlet({"messages": [{"role": "user", "content": "hi"}]}, meta(), {"id": user})

    run(go())
    assert len({session for _, session, _ in guard.calls}) == 2


def test_key_and_timeout_are_used_and_no_environment_proxy(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    seen = {}

    async def go():
        async def answer(reader, writer):
            seen["head"] = (await reader.readuntil(b"\r\n\r\n")).decode()
            await asyncio.sleep(2)
            writer.close()

        server = await asyncio.start_server(answer, "127.0.0.1", 0)
        f = Filter()
        f.valves = f.Valves(
            proxy_url=f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/", api_key="k1", timeout_seconds=0.3
        )
        with pytest.raises(Exception, match=r"cannot be reached \(ReadTimeout\)"):
            await f.inlet({"messages": [{"role": "user", "content": "hi"}]}, meta(), USER)
        await f.client.aclose()
        server.close()

    run(go())
    assert seen["head"].startswith("POST /v1/guard/redact HTTP/1.1")
    assert "authorization: bearer k1" in seen["head"].lower()


def test_notice_when_the_values_could_not_be_put_back(shield, guard):
    said = []

    async def emitter(event):
        said.append(event["data"]["description"])

    async def go():
        m = meta()
        await ask(shield, m)
        guard.down = True
        return await shield.outlet({"id": "m1", "messages": [reply_of("Mail amy77@example.org")]}, m, USER, emitter)

    assert run(go())["messages"] == [reply_of("Mail amy77@example.org")]
    assert said and said[0].startswith("This reply may hold made-up values")


def test_a_large_json_tool_result_is_restored_in_several_calls(shield, guard):
    rows = [{"id": i, "name": f"n{i}", "mail": "jane@example.com", "city": "Oslo"} for i in range(1500)]

    async def go():
        m = meta()
        await ask(shield, m)
        for _ in range(2):  # the next call has the result in its history
            body = await shield.request({"messages": [{"role": "tool", "content": json.dumps(rows)}]}, m, USER)
        return json.loads(body["messages"][0]["content"])

    assert run(go()) == [{**row, "mail": "amy77@example.org"} for row in rows]


def test_responses_stream_broken_inside_arguments_never_leaves_them_empty(shield):
    async def go():
        m = meta()
        await ask(shield, m)
        kind = "response.function_call_arguments.delta"
        return await play(shield, m, [{"type": kind, "output_index": 0, "delta": d} for d in ("", '{"to": "am', "y77")])

    left = "".join(e["delta"] for e in run(go()))
    assert left == "{"
    with pytest.raises(ValueError):
        json.loads(left)


def test_memories_are_switched_off_in_each_place_alone(shield):
    async def go():
        argument, metadata = {"memory": True}, {"memory": True}
        await shield.request({"messages": []}, meta(), USER, __features__=argument)
        await shield.request({"messages": []}, {**meta(), "features": metadata}, USER)
        return argument, metadata

    assert run(go()) == ({"memory": False}, {"memory": False})


def test_parallel_tool_calls_with_mixed_pieces_stay_apart(shield):
    def piece(*parts):
        return chunk(tool_calls=[{"index": i, "function": {"arguments": a}} for i, a in parts])

    async def go():
        m = meta()
        await ask(shield, m)
        source = [piece((0, '{"to": "amy7')), piece((1, '{"call": "+1 673')), piece((0, '7@example.org"}'), (1, ' 517 1101"}'))]
        return await play(shield, m, source)

    got = {0: "", 1: ""}
    for event in run(go()):
        for call in event["choices"][0]["delta"]["tool_calls"]:
            got[call["index"]] += call["function"]["arguments"]
    assert {k: json.loads(v) for k, v in got.items()} == {0: {"to": "jane@example.com"}, 1: {"call": "+1 415 555 0134"}}
