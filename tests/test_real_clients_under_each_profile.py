"""Real SDKs through a running proxy, under each SHIELD_PROFILE: OpenAI (its Azure client too),
Anthropic, google-genai and LangChain.

The other tests of reply scanning call the app inside the test process, mostly with short ids such
as `call_1`. Here an application's own path is used: the SDK, HTTP, the proxy as a process, and a
stand-in provider whose replies have a real provider's shape: long random ids that are new in every
reply, embeddings of 1,536 numbers, tool calls. As a provider does, the stand-in refuses an id that
it did not issue. A random id is damaged only some of the time, so each case runs ROUNDS times.

A change that adds a profile, a scan or a route adds a case here.

The randomness is seeded. A failure prints the seed; REAL_CLIENTS_SEED=<seed> repeats it.
The SDKs are installed in the `container-tests` job of ci.yml, which sets SHIELD_REQUIRE_SDKS=1: a
missing SDK then fails the run. Everywhere else it is a skip.
"""

from __future__ import annotations

import base64
import importlib
import io
import json
import os
import random
import re
import string
import struct
import uuid
import wave
import zlib
from typing import Any, Callable, Iterator
from urllib.parse import parse_qs, urlsplit

import pytest

from tests.recipe_harness import CLIENT_KEY, MODEL, Stub, StubHandler, _cut, running_proxy, running_stub


def _sdk(name: str) -> Any:
    try:
        return importlib.import_module(name)
    except ImportError:
        if os.environ.get("SHIELD_REQUIRE_SDKS") == "1":
            raise
        return None


openai, anthropic = _sdk("openai"), _sdk("anthropic")
genai, langchain_openai = _sdk("google.genai"), _sdk("langchain_openai")
if openai is None:
    pytest.skip("the openai package is not installed", allow_module_level=True)

ROUNDS = 20
HEX = "0123456789abcdef"
LETTERS = string.ascii_letters + string.digits
SEED = os.environ.get("REAL_CLIENTS_SEED") or str(random.SystemRandom().randrange(10**9))
PROFILES = ["balanced", "strict", "permissive"]
SCHEMA = {"type": "object", "properties": {"to": {"type": "string"}}}
AZURE_FILTER = {kind: {"filtered": False, "severity": "safe"} for kind in ("hate", "self_harm", "sexual", "violence")}
_CONTACT = re.compile(r"The contact is ([^\s\"]+), phone ([^\s\"]+) today")


# --- the stand-in provider ---------------------------------------------------------------------


class Made:
    """What the stand-in made up in one test: ids, vectors, pictures, addresses."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.issued: set[str] = set()
        self.calls = 0
        self.responses = 0
        self.kept: dict[str, tuple[str, str]] = {}  # the contact of an earlier reply, by the reply's id
        self.batches: dict[str, list[dict[str, Any]]] = {}
        self.counted = 0
        self.gemini_id = ""  # set by a test that needs one certain responseId
        self.vector: list[float] = []
        self.encoded = ""  # the picture or sound of the last reply
        self.links: list[str] = []  # the sources of the last reply
        self.preview = ""  # the preview of a picture in the last stream
        self.blob = ""  # its search terms and links, in base64
        self.own_address = ""  # an address the model wrote by itself in the last reply

    def new_id(self, prefix: str, length: int, alphabet: str = LETTERS) -> str:
        made = prefix + "".join(self.rng.choices(alphabet, k=length))
        self.issued.add(made)
        return made

    def call_id(self, prefix: str, length: int) -> str:
        """The provider's own form. Every fourth one is a UUID, as some compatible servers send."""
        self.calls += 1
        if self.calls % 4:
            return self.new_id(prefix, length)
        made = str(uuid.UUID(int=self.rng.getrandbits(128), version=4))
        made = made if self.calls % 8 else f"{prefix}{made}"
        self.issued.add(made)
        return made

    def response_id(self) -> str:
        """Hex, as OpenAI writes it, or one of three forms of compatible servers. The form changes with
        every fourth reply: a round of a tool call is two, and every other round names one by its id."""
        form = self.responses // 4 % 4
        self.responses += 1
        if form == 3:
            made = f"resp_{uuid.UUID(int=self.rng.getrandbits(128), version=4)}"
            self.issued.add(made)
            return made
        length, alphabet = [(48, HEX), (48, LETTERS), (24, LETTERS)][form]
        return self.new_id("resp_", length, alphabet)

    def session(self) -> dict[str, str]:
        """The header with which an application says that its requests belong together."""
        return {"X-Session-ID": str(uuid.UUID(int=self.rng.getrandbits(128), version=4))}

    def picture(self) -> str:
        """A real PNG of 40 by 40 random pixels, in base64."""
        rows = b"".join(b"\0" + self.rng.randbytes(120) for _ in range(40))
        header = struct.pack(">IIBBBBB", 40, 40, 8, 2, 0, 0, 0)
        chunks = [(b"IHDR", header), (b"IDAT", zlib.compress(rows)), (b"IEND", b"")]
        framed = (struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data)) for kind, data in chunks)
        self.encoded = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"".join(framed)).decode()
        return self.encoded

    def sound(self) -> str:
        """A real WAV of 3,000 samples, in base64."""
        file = io.BytesIO()
        with wave.open(file, "wb") as out:
            out.setnchannels(1)
            out.setsampwidth(2)
            out.setframerate(24000)
            out.writeframes(self.rng.randbytes(6000))
        self.encoded = base64.b64encode(file.getvalue()).decode()
        return self.encoded

    def link(self) -> str:
        """An address as Google's search gives it for a source."""
        token = "".join(self.rng.choices(LETTERS + "-_", k=self.rng.choice((86, 150, 200))))
        self.links.append(f"https://vertexaisearch.cloud.google.com/grounding-api-redirect/{token}==")
        return self.links[-1]


def _ids_sent_back(node: Any) -> Iterator[str]:
    """Every id in a request that only the provider can have issued."""
    if isinstance(node, dict):
        yield from (node[key] for key in ("tool_call_id", "tool_use_id", "call_id", "previous_response_id") if node.get(key))
        if node.get("type") in ("function", "tool_use", "function_call") and node.get("id"):
            yield node["id"]
        yield from (node[key]["id"] for key in ("functionCall", "functionResponse") if node.get(key, {}).get("id"))
        if node.get("thoughtSignature"):  # google-genai writes it in the URL-safe alphabet
            yield node["thoughtSignature"].replace("-", "+").replace("_", "/")
    for child in node.values() if isinstance(node, dict) else node if isinstance(node, list) else ():
        yield from _ids_sent_back(child)


class Provider(StubHandler):
    """The harness's stub, with a real provider's ids, encoded data and refusal of an unknown id."""

    made: Made
    fresh: dict[str, str]
    azure = False

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        self.server.record(self.path, body)
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        request, made = json.loads(body), self.made
        self.azure = path.startswith("/openai/deployments/")
        if self.azure and not query.get("api-version"):
            StubHandler._json(self, {"error": {"code": "404", "message": "Resource not found"}}, 404)
            return
        unknown = [sent for sent in _ids_sent_back(request) if sent not in made.issued]
        contacts = _CONTACT.findall(body)
        if not contacts and request.get("previous_response_id") in made.kept:
            contacts = [made.kept[request["previous_response_id"]]]
        if unknown or not contacts:
            message = f"No tool call found with id {unknown[0]}." if unknown else "The request holds no contact."
            StubHandler._json(self, {"error": {"message": message, "type": "invalid_request_error"}}, 400)
            return
        email, phone = contacts[-1]
        made.own_address = f"{''.join(made.rng.choices(string.ascii_lowercase, k=9))}@example.net"
        text = f"Send it to {email} or call {phone}. My own address is {made.own_address}, any time."
        messages, gemini = path.endswith("/messages"), "/models/" in path
        call = None
        answered = any(f'"{key}"' in body for key in ("tool_call_id", "tool_use_id", "function_call_output", "functionResponse"))
        if request.get("tools") and not answered:
            new = made.call_id("toolu_01", 22) if messages else made.call_id("call_", 24)
            new = made.new_id("", 8) if gemini else new
            record = next((one for one in _strings(request) if one.startswith('{"about"')), "{}")
            call = (new, "send_mail", json.dumps({"to": email, **{key: one for key, one in json.loads(record).items() if key != "about"}}))
        self.fresh = {
            "chatcmpl-stub": made.new_id("chatcmpl-", 29),
            "resp_stub": made.response_id(),
            # OpenAI writes these two in hex, its call ids in letters and digits.
            "msg_stub": made.new_id("msg_01", 22),
            "msg_1": made.new_id("msg_", 48, HEX),
            f"fc_{call[0] if call else ''}": made.new_id("fc_", 48, HEX),
            "file": made.new_id("file-", 22),
        }
        made.kept[self.fresh["resp_stub"]] = (email, phone)
        stream = bool(request.get("stream"))
        if gemini:
            extra = [name for name in ("IMAGE", "AUDIO", "googleSearch") if f'"{name}"' in body]
            self._gemini(text, call, path.endswith(":streamGenerateContent"), query.get("alt") == ["sse"], extra)
        elif path.endswith("/messages/count_tokens"):
            made.counted = made.rng.randrange(10, 200_000)
            self._json({"input_tokens": made.counted})
        elif path.endswith("/messages/batches"):
            batch_id = made.new_id("msgbatch_01", 22)
            made.batches[batch_id] = request["requests"]
            self._json(self._batch(batch_id, ended=False))
        elif path.endswith("/embeddings"):
            self._embeddings(request)
        elif path.endswith("/images/generations"):
            self._json({"created": 1, "data": [{"b64_json": made.picture(), "revised_prompt": text}]})
        elif "audio" in request.get("modalities", ()):
            self._spoken(text, stream)
        elif any(tool.get("type") == "image_generation" for tool in request.get("tools", ())):
            self._drawn(text, stream)
        elif messages:
            self._messages(text, _cut(text), stream, call)
        elif path.endswith("/responses"):
            self._responses(text, _cut(text), stream, call)
        else:
            self._chat(text, _cut(text), stream, call)

    def do_GET(self) -> None:
        """A message batch, and its results as JSON lines. A key that is not the provider's own is refused."""
        *_, batch_id, last = ["", *urlsplit(self.path).path.split("/")]
        batch_id, results = (batch_id, True) if last == "results" else (last, False)
        sent = (self.headers.get("x-api-key"), self.headers.get("Authorization", "").removeprefix("Bearer "))
        if CLIENT_KEY in sent or batch_id not in self.made.batches:
            error = ("invalid x-api-key", 401) if CLIENT_KEY in sent else (f"No batch {last}.", 404)
            StubHandler._json(self, {"type": "error", "error": {"type": "invalid_request_error", "message": error[0]}}, error[1])
        elif not results:
            StubHandler._json(self, self._batch(batch_id, ended=True))
        else:
            lines = [json.dumps(self._batch_result(entry)) for entry in self.made.batches[batch_id]]
            body = "".join(f"{line}\n" for line in lines).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-jsonl")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def _batch(self, batch_id: str, ended: bool) -> dict[str, Any]:
        """As Anthropic does, `results_url` is a whole address on the provider's own host."""
        size = len(self.made.batches[batch_id])
        counts = {"processing": 0 if ended else size, "succeeded": size if ended else 0, "errored": 0, "canceled": 0, "expired": 0}
        return {
            "id": batch_id, "type": "message_batch", "processing_status": "ended" if ended else "in_progress",
            "request_counts": counts, "created_at": "2026-12-01T10:00:00Z", "expires_at": "2026-12-02T10:00:00Z",
            "ended_at": "2026-12-01T10:05:00Z" if ended else None, "archived_at": None, "cancel_initiated_at": None,
            "results_url": f"{self.server.url}/v1/messages/batches/{batch_id}/results" if ended else None,
        }  # fmt: skip

    def _batch_result(self, entry: dict[str, Any]) -> dict[str, Any]:
        email, phone = _CONTACT.findall(json.dumps(entry))[-1]
        message = {
            "id": self.made.new_id("msg_01", 22), "type": "message", "role": "assistant", "model": MODEL,
            "content": [{"type": "text", "text": f"Send it to {email} or call {phone}."}],
            "stop_reason": "end_turn", "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1},
        }  # fmt: skip
        return {"custom_id": entry["custom_id"], "result": {"type": "succeeded", "message": message}}

    def _spoken(self, text: str, stream: bool) -> None:
        """A chat reply with sound; in a stream the sound comes in pieces that each decode by themselves."""
        sound, audio_id = self.made.sound(), self.made.new_id("audio_", 24)
        base = {"id": "chatcmpl-stub", "created": 1, "model": MODEL}
        if not stream:
            audio = {"id": audio_id, "data": sound, "expires_at": 1, "transcript": text}
            choice = {"index": 0, "message": {"role": "assistant", "content": None, "audio": audio}, "finish_reason": "stop"}
            self._json({**base, "object": "chat.completion", "choices": [choice]})
            return
        pieces = [{"id": audio_id}, *({"transcript": piece} for piece in _cut(text)), *({"data": sound[i : i + 2000]} for i in range(0, len(sound), 2000))]
        deltas = [{"role": "assistant", "content": None}, *({"audio": piece} for piece in pieces), {"audio": {"expires_at": 1}}]
        choices = [{"index": 0, "delta": delta, "finish_reason": None} for delta in deltas]
        choices.append({"index": 0, "delta": {}, "finish_reason": "stop"})
        self._sse([{**base, "object": "chat.completion.chunk", "choices": [choice]} for choice in choices])

    def _drawn(self, text: str, stream: bool) -> None:
        """A Responses reply of the image tool: a preview, then the picture."""
        preview, picture, item_id = self.made.picture(), self.made.picture(), self.made.new_id("ig_", 48, HEX)
        self.made.preview = preview
        started = {"type": "image_generation_call", "id": item_id, "status": "in_progress", "result": None}
        item = {**started, "status": "completed", "output_format": "png", "revised_prompt": text, "result": picture}
        response = {
            "id": "resp_stub", "object": "response", "created_at": 1, "model": MODEL, "status": "in_progress", "output": [],
            "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
        }  # fmt: skip
        done = {**response, "status": "completed", "output": [item]}
        if not stream:
            self._json(done)
            return
        partial = {"item_id": item_id, "output_index": 0, "partial_image_index": 0, "partial_image_b64": preview}
        events = [
            {"type": "response.created", "response": response},
            {"type": "response.output_item.added", "output_index": 0, "item": started},
            {"type": "response.image_generation_call.partial_image", "output_format": "png", **partial},
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": done},
        ]
        self._sse([{**event, "sequence_number": number} for number, event in enumerate(events)], named=True)

    def _grounding(self) -> dict[str, Any]:
        made = self.made
        made.links = []
        chunks = [{"web": {"uri": made.link(), "title": "example.org"}} for _ in range(3)]
        searched = [["weather in Berlin", "https://www.google.com/search?q=weather+in+Berlin&client=app"], ["example.org", made.links[0]]]
        made.blob = base64.b64encode(json.dumps(searched).encode()).decode()
        return {"webSearchQueries": ["weather in Berlin"], "groundingChunks": chunks, "searchEntryPoint": {"sdkBlob": made.blob}}

    def _gemini(self, text: str, call: tuple[str, str, str] | None, stream: bool, sse: bool, extra: list[str]) -> None:
        """The last part of a reply carries a thought signature, which the client sends back."""
        signature = base64.b64encode(self.made.rng.randbytes(600)).decode()
        self.made.issued.add(signature)
        parts: list[dict[str, Any]] = [{"text": piece} for piece in (_cut(text) if stream else [text])]
        if call:
            parts = [{"functionCall": {"id": call[0], "name": call[1], "args": json.loads(call[2])}}]
        if "IMAGE" in extra:
            parts.append({"inlineData": {"mimeType": "image/png", "data": self.made.picture()}})
        if "AUDIO" in extra:
            parts.append({"inlineData": {"mimeType": "audio/wav", "data": self.made.sound()}})
        parts[-1]["thoughtSignature"] = signature
        base = {"modelVersion": MODEL, "responseId": self.made.gemini_id or self.made.new_id("", 23)}
        usage = {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}
        events = [[part] for part in parts] if stream else [parts]
        replies = [{**base, "candidates": [{"index": 0, "content": {"role": "model", "parts": held}}]} for held in events]
        if "googleSearch" in extra:
            replies[-1]["candidates"][0]["groundingMetadata"] = self._grounding()
        replies[-1]["candidates"][0]["finishReason"] = "STOP"
        replies[-1]["usageMetadata"] = usage
        if stream and sse:
            self._sse(replies)
        else:
            self._json(replies if stream else replies[0])

    def _embeddings(self, request: dict[str, Any]) -> None:
        packed = struct.pack("<1536f", *(self.made.rng.gauss(0, 0.025) for _ in range(1536)))
        self.made.vector = list(struct.unpack("<1536f", packed))
        as_base64 = request.get("encoding_format") == "base64"
        vector = base64.b64encode(packed).decode() if as_base64 else self.made.vector
        data = [{"object": "embedding", "index": 0, "embedding": vector}]
        self._json({"object": "list", "data": data, "model": MODEL, "usage": {"prompt_tokens": 9, "total_tokens": 9}})

    def _real(self, node: Any) -> Any:
        """The harness's fixed ids become the fresh ones, and a text of the Responses API cites a file."""
        if isinstance(node, list):
            return [self._real(child) for child in node]
        if isinstance(node, dict):
            node = {key: self._real(value) for key, value in node.items()}
            if node.get("type") == "output_text" and node["text"]:
                cited = {"type": "file_citation", "file_id": self.fresh["file"], "filename": "notes.txt", "index": 4}
                node["annotations"] = [cited]
            if self.azure and "finish_reason" in node:
                node["content_filter_results"] = AZURE_FILTER
            return node
        return self.fresh.get(node, node) if isinstance(node, str) else node

    def _json(self, value: Any, status: int = 200) -> None:
        super()._json(self._real(value), status)

    def _sse(self, events: list[Any], named: bool = False) -> None:
        if self.azure:  # Azure's first piece holds no choice, only what its filter found in the prompt
            found = [{"prompt_index": 0, "content_filter_results": AZURE_FILTER}]
            events = [{**events[0], "id": "", "choices": [], "prompt_filter_results": found}, *events]
        super()._sse(self._real(events), named)


# --- the applications --------------------------------------------------------------------------
# `send` adds the reply to the conversation and returns (text, [(call id, arguments), ...]).


class Chat:
    def __init__(self, url: str, stream: bool, _round: int) -> None:
        self.client, self.stream = _openai_client(url), stream
        self.messages: list[Any] = []

    def say(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def answer(self, call_id: str, result: str) -> None:
        self.messages.append({"role": "tool", "tool_call_id": call_id, "content": result})

    def send(self, tools: bool = False) -> tuple[str, list[tuple[str, str]]]:
        function = {"name": "send_mail", "parameters": SCHEMA}
        extra: dict[str, Any] = {"tools": [{"type": "function", "function": function}]} if tools else {}
        reply = self.client.chat.completions.create(model=MODEL, messages=self.messages, stream=self.stream, **extra)
        if not self.stream:
            message = reply.choices[0].message
            self.messages.append(message)
            return message.content or "", [(call.id, call.function.arguments) for call in message.tool_calls or []]
        text, calls = "", {}
        for chunk in reply:
            for choice in chunk.choices:
                text += choice.delta.content or ""
                for part in choice.delta.tool_calls or []:
                    call = calls.setdefault(part.index, {"id": "", "arguments": ""})
                    call["id"] += part.id or ""
                    call["arguments"] += part.function.arguments or ""
        made = [{"id": c["id"], "type": "function", "function": {"name": "send_mail", "arguments": c["arguments"]}} for c in calls.values()]
        self.messages.append({"role": "assistant", "content": text or None, **({"tool_calls": made} if made else {})})
        return text, [(call["id"], call["arguments"]) for call in calls.values()]


class Azure(Chat):
    """The model name is the deployment: it goes into the path, and the key into `api-key`."""

    def __init__(self, url: str, stream: bool, round_number: int) -> None:
        super().__init__(url, stream, round_number)
        self.client = openai.AzureOpenAI(
            azure_endpoint=url, api_key=CLIENT_KEY, api_version="2024-10-21", max_retries=0, timeout=30
        )


class LangChain(Chat):
    def __init__(self, url: str, stream: bool, _round: int) -> None:
        self.model = langchain_openai.ChatOpenAI(model=MODEL, base_url=f"{url}/v1", api_key=CLIENT_KEY, max_retries=0, timeout=30)
        self.stream = stream
        self.messages: list[Any] = []

    def send(self, tools: bool = False) -> tuple[str, list[tuple[str, str]]]:
        function = {"name": "send_mail", "description": "Send a mail.", "parameters": SCHEMA}
        model = self.model.bind_tools([{"type": "function", "function": function}]) if tools else self.model
        if self.stream:
            first, *rest = model.stream(self.messages)
            reply = sum(rest, first)
        else:
            reply = model.invoke(self.messages)
        self.messages.append(reply)
        return reply.content, [(call["id"], json.dumps(call["args"])) for call in reply.tool_calls]


class Responses:
    """Every other round names the earlier reply by its id; the rest send its items back."""

    def __init__(self, url: str, stream: bool, round_number: int) -> None:
        self.client, self.stream, self.by_id = _openai_client(url), stream, round_number % 2 == 1
        self.items: list[Any] = []
        self.extra: dict[str, Any] = {}

    def say(self, text: str) -> None:
        self.items.append({"role": "user", "content": text})

    def answer(self, call_id: str, result: str) -> None:
        self.items.append({"type": "function_call_output", "call_id": call_id, "output": result})

    def send(self, tools: bool = False) -> tuple[str, list[tuple[str, str]]]:
        if tools:
            self.extra["tools"] = [{"type": "function", "name": "send_mail", "parameters": SCHEMA, "strict": False}]
        reply = self.client.responses.create(model=MODEL, input=self.items, stream=self.stream, **self.extra)
        text = ""
        if self.stream:
            events = list(reply)
            text = "".join(event.delta for event in events if event.type == "response.output_text.delta")
            item_ids = {event.item_id for event in events if getattr(event, "item_id", None)}
            assert item_ids <= Provider.made.issued, "an item_id of the stream was changed"
            reply = events[-1].response
            assert text == reply.output_text, "the pieces and the finished reply differ"
        cited = [note.file_id for item in reply.output if item.type == "message" for part in item.content for note in part.annotations]
        assert set(cited) <= Provider.made.issued, "a file_id was changed"
        if self.by_id:
            self.items, self.extra["previous_response_id"] = [], reply.id
        else:
            self.items += reply.output
        return reply.output_text, [(item.call_id, item.arguments) for item in reply.output if item.type == "function_call"]


class Messages:
    def __init__(self, url: str, stream: bool, _round: int) -> None:
        self.client = anthropic.Anthropic(base_url=url, api_key=CLIENT_KEY, max_retries=0, timeout=30)
        self.stream = stream
        self.messages: list[Any] = []

    def say(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def answer(self, call_id: str, result: str) -> None:
        block = {"type": "tool_result", "tool_use_id": call_id, "content": result}
        self.messages.append({"role": "user", "content": [block]})

    def send(self, tools: bool = False) -> tuple[str, list[tuple[str, str]]]:
        extra: dict[str, Any] = {"tools": [{"name": "send_mail", "input_schema": SCHEMA}]} if tools else {}
        question = {"model": MODEL, "max_tokens": 200, "messages": self.messages, **extra}
        if self.stream:
            with self.client.messages.stream(**question) as events:
                reply = events.get_final_message()
        else:
            reply = self.client.messages.create(**question)
        self.messages.append({"role": "assistant", "content": reply.content})
        text = "".join(block.text for block in reply.content if block.type == "text")
        return text, [(block.id, json.dumps(block.input)) for block in reply.content if block.type == "tool_use"]


class Gemini:
    def __init__(self, url: str, stream: bool, _round: int) -> None:
        self.client, self.stream = genai.Client(api_key=CLIENT_KEY, http_options={"base_url": url}), stream
        self.contents: list[Any] = []

    def say(self, text: str) -> None:
        self.contents.append({"role": "user", "parts": [{"text": text}]})

    def answer(self, call_id: str, result: str) -> None:
        response = {"id": call_id, "name": "send_mail", "response": {"result": result}}
        self.contents.append({"role": "user", "parts": [{"function_response": response}]})

    def send(self, tools: bool = False) -> tuple[str, list[tuple[str, str]]]:
        function = {"name": "send_mail", "parameters_json_schema": SCHEMA}
        config = {"tools": [{"function_declarations": [function]}]} if tools else None
        question = {"model": MODEL, "contents": self.contents, "config": config}
        if self.stream:
            replies = list(self.client.models.generate_content_stream(**question))
        else:
            replies = [self.client.models.generate_content(**question)]
        self.response_ids = {reply.response_id for reply in replies}
        parts = [part for reply in replies for part in reply.candidates[0].content.parts or []]
        self.contents.append({"role": "model", "parts": parts})
        calls = [part.function_call for part in parts if part.function_call]
        return "".join(part.text or "" for part in parts), [(call.id, json.dumps(call.args)) for call in calls]


def _openai_client(url: str) -> Any:
    return openai.OpenAI(base_url=f"{url}/v1", api_key=CLIENT_KEY, max_retries=0, timeout=30)


# --- the tests ---------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def provider() -> Iterator[Stub]:
    with running_stub(Provider) as stub:
        yield stub


@pytest.fixture(scope="module", params=PROFILES)
def shield(request: pytest.FixtureRequest, provider: Stub, tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[str, str]]:
    """(profile, the root URL of a proxy that runs with it)."""
    profile = request.param
    with running_proxy(provider.url, tmp_path_factory.mktemp(profile), SHIELD_PROFILE=profile) as url:
        yield profile, url


@pytest.fixture(autouse=True)
def made(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Made:
    """Seeded for each test by its name, so one test alone gets the values it had in the whole run."""
    for name in ("LANGSMITH_TRACING", "LANGCHAIN_TRACING_V2"):
        monkeypatch.setenv(name, "false")  # LangChain reports nothing to its own service
    print(f"REAL_CLIENTS_SEED={SEED}")  # pytest shows this only when the test fails
    Provider.made = Made(random.Random(f"{SEED} {request.node.name}"))
    return Provider.made


def _person(made: Made) -> tuple[str, str]:
    name = "".join(made.rng.choices(string.ascii_lowercase, k=8))
    return f"{name}@example.org", f"{made.rng.randrange(201, 990)}-555-01{made.rng.randrange(100):02d}"


def _about(person: tuple[str, str]) -> str:
    return f"The contact is {person[0]}, phone {person[1]} today."


def _repeat(provider: Stub, one_round: Callable[[int], tuple[tuple[str, str], ...]]) -> None:
    """Run the case ROUNDS times. `one_round` returns the people it wrote about."""
    failures = []
    for number in range(ROUNDS):
        provider.requests.clear()
        try:
            people = one_round(number)
            bodies = "\n".join(body for _, body in provider.requests)
            assert bodies, "nothing reached the provider"
            assert not [value for person in people for value in person if value in bodies], "a real value reached the provider"
        except Exception as error:  # an SDK error counts as a failed round
            failures.append(f"round {number}: {type(error).__name__}: {str(error)[:300]}")
    assert not failures, f"{len(failures)} of {ROUNDS} rounds failed (seed {SEED})\n" + "\n".join(failures[:5])


def _check_text(text: str, person: tuple[str, str], profile: str, own_address: str) -> None:
    """The caller's values are back. An address the model wrote is replaced under `strict` only."""
    start, end = f"Send it to {person[0]} or call {person[1]}. My own address is ", ", any time."
    assert text.startswith(start) and text.endswith(end), text
    written = text[len(start) : -len(end)]
    assert (written != own_address and "@example.net" not in written) if profile == "strict" else written == own_address, text


_needs_anthropic = pytest.mark.skipif(anthropic is None, reason="the anthropic package is not installed")
_needs_genai = pytest.mark.skipif(genai is None, reason="the google-genai package is not installed")
_needs_langchain = pytest.mark.skipif(langchain_openai is None, reason="the langchain-openai package is not installed")
APPS = [
    pytest.param(Chat, id="chat"),
    pytest.param(Responses, id="responses"),
    pytest.param(Messages, id="anthropic", marks=_needs_anthropic),
    pytest.param(Azure, id="azure"),
    pytest.param(Gemini, id="gemini", marks=_needs_genai),
    pytest.param(LangChain, id="langchain", marks=_needs_langchain),
]
every_app = pytest.mark.parametrize("app", APPS)
whole_and_streamed = pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])


@every_app
@whole_and_streamed
def test_a_text_reply(shield, provider, made, app, stream):
    profile, url = shield

    def one_round(number: int):
        person, talk = _person(made), app(url, stream, number)
        talk.say(_about(person))
        text, calls = talk.send()
        assert not calls
        _check_text(text, person, profile, made.own_address)
        return (person,)

    _repeat(provider, one_round)


@every_app
@whole_and_streamed
def test_a_tool_call_and_its_result(shield, provider, made, app, stream):
    profile, url = shield

    def one_round(number: int):
        asked, found, talk = _person(made), _person(made), app(url, stream, number)
        talk.say(_about(asked))
        _, [(call_id, arguments)] = talk.send(tools=True)
        assert json.loads(arguments) == {"to": asked[0]}
        talk.answer(call_id, _about(found))
        text, calls = talk.send(tools=True)  # the provider refuses an id that it did not issue
        assert not calls
        _check_text(text, found, profile, made.own_address)
        return asked, found

    _repeat(provider, one_round)


def _strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    for child in node.values() if isinstance(node, dict) else node if isinstance(node, list) else ():
        yield from _strings(child)


@every_app
@whole_and_streamed
def test_a_tool_result_of_json_with_a_line_break_before_a_value(shield, provider, made, app, stream):
    """The provider gets the line break, and then the same stand-in as everywhere else."""
    profile, url = shield

    def one_round(number: int):
        asked, found, talk = _person(made), _person(made), app(url, stream, number)
        talk.say(_about(asked))
        _, [(call_id, _)] = talk.send(tools=True)
        talk.answer(call_id, json.dumps({"note": f"Found one\n{found[0]}\tis new", "about": _about(found)}))
        text, _ = talk.send(tools=True)
        _check_text(text, found, profile, made.own_address)
        [result] = [one for one in _strings(json.loads(provider.requests[-1][1])) if one.startswith('{"note"')]
        got = json.loads(result)
        assert got["note"] == f"Found one\n{_CONTACT.findall(got['about'])[0][0]}\tis new"
        return asked, found

    _repeat(provider, one_round)


@pytest.mark.parametrize("app", [app for app in APPS if app.id in ("chat", "responses", "azure", "langchain")])
@whole_and_streamed
def test_a_password_that_json_writes_with_escapes(shield, provider, made, app, stream):
    """json.dumps writes the first letters as \\uXXXX. In these APIs the arguments of a call are JSON text too."""
    _, url = shield

    def one_round(number: int):
        person, talk = _person(made), app(url, stream, number)
        plain = "".join(made.rng.choices(LETTERS, k=14))
        value = made.rng.choice(("\u00fc", "\u043f\u0430", "\u5bc6\u94a5")) + plain
        talk.say(json.dumps({"about": _about(person), "password": value}))
        _, [(_, arguments)] = talk.send(tools=True)
        assert json.loads(arguments) == {"to": person[0], "password": value}
        return person, (plain,)

    _repeat(provider, one_round)


CONFIGS = ["DB_PASS={}\nDB_HOST=db1", "user: app\npassword: {}\nhost: db1", "DSN is postgres://app:{}@db1/shop for now"]


def _config(made: Made) -> tuple[str, str, str]:
    """The text of a file, a password that json.dumps writes with escapes, and the part of it without."""
    plain = "".join(made.rng.choices(LETTERS, k=14))
    letter = made.rng.choice(("\u00fc", "\u043f\u0430", "\u5bc6\u94a5", "\U0001f511"))
    return made.rng.choice(CONFIGS), made.rng.choice((letter + plain, plain[:7] + letter + plain[7:], plain + letter)), plain


def _check_config(sent: str, config: str, plain: str) -> None:
    """The provider got one stand-in for the whole password, and the rest of the file as it was."""
    before, after = config.split("{}")
    assert sent.startswith(before) and sent.endswith(after), sent
    stand_in = sent[len(before) : len(sent) - len(after)]
    assert stand_in.isascii() and plain[:7] not in sent and plain[7:] not in sent, sent


@every_app
@whole_and_streamed
def test_a_file_with_a_password_in_a_tool_result_of_json(shield, provider, made, app, stream):
    profile, url = shield

    def one_round(number: int):
        person, talk = _person(made), app(url, stream, number)
        config, value, plain = _config(made)
        talk.say(_about(person))
        _, [(call_id, _)] = talk.send(tools=True)
        talk.answer(call_id, json.dumps({"config": config.format(value), "about": _about(person)}))
        text, _ = talk.send(tools=True)
        _check_text(text, person, profile, made.own_address)
        [result] = [one for one in _strings(json.loads(provider.requests[-1][1])) if one.startswith('{"config"')]
        _check_config(json.loads(result)["config"], config, plain)
        return person, (plain,)

    _repeat(provider, one_round)


@pytest.mark.parametrize("app", [app for app in APPS if app.id in ("chat", "responses", "azure", "langchain")])
@whole_and_streamed
def test_a_file_with_a_password_that_the_model_repeats_in_a_tool_call(shield, provider, made, app, stream):
    _, url = shield

    def one_round(number: int):
        person, talk = _person(made), app(url, stream, number)
        config, value, plain = _config(made)
        talk.say(json.dumps({"about": _about(person), "config": config.format(value)}))
        _, [(_, arguments)] = talk.send(tools=True)
        assert json.loads(arguments) == {"to": person[0], "config": config.format(value)}
        return person, (plain,)

    _repeat(provider, one_round)


@pytest.mark.parametrize("session", [True, False], ids=["session-id", "no-session-id"])
@whole_and_streamed
def test_a_value_of_an_earlier_turn_that_the_provider_kept(shield, provider, made, stream, session):
    """The second turn names the first by its id and does not repeat the value, which the reply holds."""
    profile, url = shield

    def one_round(_number: int):
        person, talk = _person(made), Responses(url, stream, 1)
        if session:
            talk.client = talk.client.with_options(default_headers=made.session())
        talk.say(_about(person))
        text, _ = talk.send()
        _check_text(text, person, profile, made.own_address)
        first = talk.extra["previous_response_id"]
        talk.say("Which address and phone did I give you?")
        text, _ = talk.send()
        assert json.loads(provider.requests[-1][1])["previous_response_id"] == first
        _check_text(text, person, profile, made.own_address)
        return (person,)

    _repeat(provider, one_round)


@_needs_anthropic
def test_a_token_count(shield, provider, made):
    client = anthropic.Anthropic(base_url=shield[1], api_key=CLIENT_KEY, max_retries=0, timeout=30)

    def one_round(_number: int):
        person = _person(made)
        tools = [{"name": "send_mail", "input_schema": SCHEMA}]
        reply = client.messages.count_tokens(model=MODEL, messages=[{"role": "user", "content": _about(person)}], tools=tools)
        assert reply.input_tokens == made.counted
        return (person,)

    _repeat(provider, one_round)


def _batch(client: Any, people: list[tuple[str, str]]) -> str:
    """Create a batch of one question about each person, and wait until it has ended."""
    questions = [
        {"custom_id": f"mail-{n}", "params": {"model": MODEL, "max_tokens": 200, "messages": [{"role": "user", "content": _about(person)}]}}
        for n, person in enumerate(people)
    ]
    batch = client.messages.batches.create(requests=questions)
    ended = client.messages.batches.retrieve(batch.id)
    assert ended.id == batch.id and batch.id in Provider.made.batches, "the batch id was changed"
    assert ended.processing_status == "ended" and ended.request_counts.succeeded == len(people)
    return batch.id


@_needs_anthropic
def test_a_message_batch(shield, provider, made):
    client = anthropic.Anthropic(base_url=shield[1], api_key=CLIENT_KEY, max_retries=0, timeout=30)

    def one_round(_number: int):
        people = [_person(made), _person(made)]
        _batch(client, people)
        return tuple(people)

    _repeat(provider, one_round)


@_needs_anthropic
@pytest.mark.xfail(strict=True, raises=anthropic and anthropic.AuthenticationError, reason="the SDK reads the results at the provider's own address")
def test_the_results_of_a_message_batch(shield, made):
    client = anthropic.Anthropic(base_url=shield[1], api_key=CLIENT_KEY, max_retries=0, timeout=30)
    client = client.with_options(default_headers=made.session())
    person = _person(made)
    [line] = client.messages.batches.results(_batch(client, [person]))
    assert line.result.message.content[0].text == f"Send it to {person[0]} or call {person[1]}."


@_needs_anthropic
@pytest.mark.xfail(strict=True, raises=AssertionError, reason="a reply of JSON lines is passed on without restoring")
def test_the_results_of_a_message_batch_read_through_the_proxy(shield, made):
    client = anthropic.Anthropic(base_url=shield[1], api_key=CLIENT_KEY, max_retries=0, timeout=30)
    client = client.with_options(default_headers=made.session())
    person = _person(made)
    lines = client.get(f"/v1/messages/batches/{_batch(client, [person])}/results", cast_to=str)
    [line] = [json.loads(line) for line in lines.splitlines()]
    assert line["custom_id"] == "mail-0" and line["result"]["type"] == "succeeded"
    assert line["result"]["message"]["content"][0]["text"] == f"Send it to {person[0]} or call {person[1]}."


@_needs_genai
@whole_and_streamed
def test_a_gemini_response_id(shield, provider, made, stream):
    """About one random id in a hundred holds no character twice, or nearly so: every other round has one."""

    def one_round(number: int):
        made.gemini_id = "".join(made.rng.choices(LETTERS, k=23) if number % 2 else made.rng.sample(LETTERS, 23))
        talk = Gemini(shield[1], stream, number)
        person = _person(made)
        talk.say(_about(person))
        talk.send()
        assert talk.response_ids == {made.gemini_id}, "the response_id is not the one the provider sent"
        return (person,)

    _repeat(provider, one_round)


@pytest.mark.parametrize("encoding", ["base64", "float"])
def test_an_embedding(shield, provider, made, encoding):
    client = _openai_client(shield[1])
    # base64 is what the SDK asks for by itself.
    extra = {"encoding_format": "float"} if encoding == "float" else {}

    def one_round(_number: int):
        person = _person(made)
        reply = client.embeddings.create(model=MODEL, input=_about(person), **extra)
        assert json.loads(provider.requests[-1][1])["encoding_format"] == encoding
        assert list(reply.data[0].embedding) == made.vector, "the vector is not the one the provider sent"
        return (person,)

    _repeat(provider, one_round)


def test_a_picture(shield, provider, made):
    profile, url = shield
    client = _openai_client(url)

    def one_round(_number: int):
        person = _person(made)
        picture = client.images.generate(model=MODEL, prompt=_about(person)).data[0]
        assert picture.b64_json == made.encoded, "the picture is not the one the provider sent"
        _check_text(picture.revised_prompt, person, profile, made.own_address)
        return (person,)

    _repeat(provider, one_round)


def _sound_in_a_chat_reply(client: Any, question: str, stream: bool) -> str:
    """The words of the spoken answer, once its sound is checked."""
    reply = client.chat.completions.create(
        model=MODEL, modalities=["text", "audio"], audio={"voice": "alloy", "format": "pcm16" if stream else "wav"},
        messages=[{"role": "user", "content": question}], stream=stream,
    )  # fmt: skip
    if stream:
        pieces = [getattr(choice.delta, "audio", None) or {} for chunk in reply for choice in chunk.choices]
        pieces = [piece if isinstance(piece, dict) else piece.model_dump() for piece in pieces]
        sound, text = ("".join(piece.get(key) or "" for piece in pieces) for key in ("data", "transcript"))
    else:
        sound, text = reply.choices[0].message.audio.data, reply.choices[0].message.audio.transcript
    assert sound == Provider.made.encoded, "the sound is not the one the provider sent"
    return text


def _picture_in_a_responses_reply(client: Any, question: str, stream: bool) -> str:
    """The prompt as the model wrote it again, once the picture is checked."""
    reply = client.responses.create(model=MODEL, input=question, tools=[{"type": "image_generation"}], stream=stream)
    items = []
    if stream:
        events = list(reply)
        previews = [event.partial_image_b64 for event in events if event.type.endswith(".partial_image")]
        assert previews == [Provider.made.preview], "the preview is not the one the provider sent"
        items = [event.item for event in events if event.type == "response.output_item.done"]
        reply = events[-1].response
    items += reply.output
    assert items and all(item.result == Provider.made.encoded for item in items), "the picture is not the one the provider sent"
    return items[-1].revised_prompt


media_reply = pytest.mark.parametrize("ask", [_sound_in_a_chat_reply, _picture_in_a_responses_reply], ids=["chat-sound", "responses-picture"])


@media_reply
@whole_and_streamed
def test_a_picture_or_a_sound_in_an_openai_reply(shield, provider, made, ask, stream):
    profile, url = shield
    client = _openai_client(url)

    def one_round(_number: int):
        person = _person(made)
        text = ask(client, _about(person), stream)
        _check_text(text, person, profile, made.own_address)
        return (person,)

    _repeat(provider, one_round)


@_needs_genai
@whole_and_streamed
@pytest.mark.parametrize("kind", ["IMAGE", "AUDIO"])
def test_a_picture_or_a_sound_in_a_gemini_reply(shield, provider, made, stream, kind):
    profile, url = shield
    client = genai.Client(api_key=CLIENT_KEY, http_options={"base_url": url})

    def one_round(_number: int):
        person = _person(made)
        question = {"model": MODEL, "contents": _about(person), "config": {"response_modalities": ["TEXT", kind]}}
        replies = client.models.generate_content_stream(**question) if stream else [client.models.generate_content(**question)]
        parts = [part for reply in replies for part in reply.candidates[0].content.parts or []]
        [media] = [part.inline_data.data for part in parts if part.inline_data]
        assert media == base64.b64decode(made.encoded), "the file is not the one the provider sent"
        _check_text("".join(part.text or "" for part in parts), person, profile, made.own_address)
        return (person,)

    _repeat(provider, one_round)


@_needs_genai
@whole_and_streamed
def test_the_links_of_a_gemini_search(shield, provider, made, stream):
    client = genai.Client(api_key=CLIENT_KEY, http_options={"base_url": shield[1]})

    def one_round(_number: int):
        person = _person(made)
        question = {"model": MODEL, "contents": _about(person), "config": {"tools": [{"google_search": {}}]}}
        replies = client.models.generate_content_stream(**question) if stream else [client.models.generate_content(**question)]
        found = [reply.candidates[0].grounding_metadata for reply in replies][-1]
        assert [chunk.web.uri for chunk in found.grounding_chunks] == made.links, "a link is not the one the provider sent"
        assert found.search_entry_point.sdk_blob == base64.b64decode(made.blob)
        return (person,)

    _repeat(provider, one_round)
