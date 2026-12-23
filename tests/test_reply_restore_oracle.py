"""The generic reply restore against the shape restore it replaced (the oracle).

`tests/reference/shape_reply_restore.py` keeps the restore of non-streamed replies as it was:
a list of known shapes. For every reply below, both run on the same input and vault, and the
outputs must be equal leaf by leaf, except where:

- the old restore left a stand-in that the new one restores (a field outside the old list);
- the old restore broke a string that is JSON text (a value with a quote, a backslash or a line
  break put back unescaped) and the new one keeps it parseable;
- a sealed string (`encrypted_content`, a thinking `signature`, encrypted reasoning, ... see
  `streaming.sealed_keys`) that the old restore rewrote on the non-POST path, which restored
  every string. The new restore passes every sealed string on as sent (checked against the
  input, byte for byte). Inside a tool call's decoded arguments nothing is sealed: those keys
  are the caller's argument names, and both restores restore every string there.

Anything else is a failure: a changed structure, a field restored before and not now, a sealed
string that changed by one byte. The replies are those the test suite and the SDK matrix sent
through the proxy (recorded once, in `fixtures/reply_restore_oracle.json`) and generated ones.
"""

from __future__ import annotations

import copy
import json
import random
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from llm_shield_proxy.api.main import MAX_REHYDRATED_REPLY_BYTES, _rehydrate_json_response, _RehydrateBudget
from llm_shield_proxy.core import jsonio
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.native_formats import restore_native_reply
from llm_shield_proxy.streaming.reply_restore import TOOL_ARGUMENT_KEYS, restore_reply
from llm_shield_proxy.streaming.streaming import _is_sealed_reasoning, sealed_keys
from tests.reference import shape_reply_restore as reference

FIXTURE = Path(__file__).parent / "fixtures" / "reply_restore_oracle.json"

NEWLY_RESTORED = "newly restored"
JSON_KEPT_PARSEABLE = "JSON text kept parseable"
SEALED_KEPT = "sealed string passed on as sent"


def _vault(record: Dict[str, Any]) -> Vault:
    vault = Vault(synthetic=record.get("synthetic", False))
    vault.load_state(copy.deepcopy(record["vault"]))
    return vault


def old_restore(record: Dict[str, Any], vault: Vault) -> Any:
    root = copy.deepcopy(record["root"])
    if record["kind"] == "get":
        return reference.rehydrate_decoded_leaves(root, vault)
    if record["kind"] == "native":
        return reference.restore_native_reply(record["fmt"], root, vault, record["redact"], None, MAX_REHYDRATED_REPLY_BYTES)
    return reference.rehydrate_json_response(root, vault)


def new_restore(record: Dict[str, Any], vault: Vault) -> Any:
    root = copy.deepcopy(record["root"])
    if record["kind"] == "get":
        return restore_reply(root, vault, _RehydrateBudget())
    if record["kind"] == "native":
        return restore_native_reply(record["fmt"], root, vault, record["redact"], None, _RehydrateBudget())
    return _rehydrate_json_response(root, vault)


def _parses(text: str) -> Tuple[bool, Any]:
    try:
        return True, jsonio.loads(text)
    except jsonio.JSONDecodeError:
        return False, None


def _label(path: Tuple[Any, ...]) -> str:
    return "".join("[]" if isinstance(step, int) else f".{step}" for step in path) or "(root)"


def compare(
    old: Any, new: Any, vault: Vault, native: bool, path: Tuple[Any, ...] = (), parent: Any = None, args: bool = False
) -> List[Tuple[str, str]]:
    """(category, path) for each leaf where `new` differs from `old`; category "VIOLATION" fails.

    A sealed string that differs is SEALED_KEPT: `sealed_unchanged` proves the new one is the
    input. On a Gemini or Ollama reply the old restore never touched one, so there it fails.
    """
    found: List[Tuple[str, str]] = []
    sealed_category = "VIOLATION" if native else SEALED_KEPT
    if type(old) is not type(new):
        return [("VIOLATION", _label(path) + " type")]
    if isinstance(old, dict):
        if list(old) != list(new):
            return [("VIOLATION", _label(path) + " keys")]
        if not args and _is_sealed_reasoning(new):
            return [(sealed_category, _label(path))] if old != new else []
        for key in old:
            found += compare(old[key], new[key], vault, native, path + (key,), new, args or key in TOOL_ARGUMENT_KEYS)
        return found
    if isinstance(old, list):
        if len(old) != len(new):
            return [("VIOLATION", _label(path) + " length")]
        for index, (a, b) in enumerate(zip(old, new)):
            found += compare(a, b, vault, native, path + (index,), new, args)
        return found
    if old == new:
        return found
    if not isinstance(old, str):
        return [("VIOLATION", _label(path) + " value")]
    tokens = vault.token_to_original
    key = path[-1] if path else None
    if not args and isinstance(parent, dict) and key in sealed_keys(parent):
        return [(sealed_category, _label(path))]
    if any(token in old for token in tokens):
        return [(NEWLY_RESTORED, _label(path))]
    new_ok, new_value = _parses(new)
    old_ok, old_value = _parses(old)
    if new_ok and (not old_ok or old_value != new_value):
        return [(JSON_KEPT_PARSEABLE, _label(path))]
    return [("VIOLATION", _label(path) + " value")]


def sealed_unchanged(source: Any, out: Any, args: bool = False) -> bool:
    """Every sealed string of `source` is in `out` byte for byte (same structure)."""
    if isinstance(source, dict) and isinstance(out, dict):
        if not args and _is_sealed_reasoning(source):
            return source == out
        sealed = frozenset() if args else sealed_keys(source)
        return all(
            (out.get(key) == value)
            if (key in sealed and isinstance(value, str))
            else sealed_unchanged(value, out.get(key), args or key in TOOL_ARGUMENT_KEYS)
            for key, value in source.items()
        )
    if isinstance(source, list) and isinstance(out, list):
        return all(sealed_unchanged(a, b, args) for a, b in zip(source, out))
    return True


def oracle(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts: Counter = Counter()
    paths: Dict[str, Counter] = {}
    for record in records:
        vault = _vault(record)
        old = old_restore(record, vault)
        new = new_restore(record, vault)
        counts["replies"] += 1
        if record["kind"] != "native" and not sealed_unchanged(record["root"], new):
            paths.setdefault("VIOLATION", Counter())["sealed field changed: " + record.get("test", "")] += 1
        for category, label in compare(old, new, vault, record["kind"] == "native"):
            counts[category] += 1
            paths.setdefault(category, Counter())[f"{record['kind']} {label}"] += 1
        counts["changed replies" if old != new else "identical replies"] += 1
    return {"counts": counts, "paths": paths}


def _records() -> List[Dict[str, Any]]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- generated replies

EMAIL = "jane.doe.4821@example.com"
QUOTED = 'O"Brien \\ C:\\new'
LINES = "line one\nline two"


def generated_vault() -> Tuple[Vault, Dict[str, str]]:
    vault = Vault(synthetic=False)
    tokens = {
        "email": vault.get_or_create_token(EMAIL, "EMAIL"),
        "phone": vault.get_or_create_token("+1 628 214 7730", "PHONE_NUMBER"),
        "quoted": vault.get_or_create_token(QUOTED, "PERSON"),
        "lines": vault.get_or_create_token(LINES, "ADDRESS"),
        "one_way": vault.get_or_create_one_way_token("ops@corp.example", "EMAIL"),
    }
    return vault, tokens


def _text(rng: random.Random, tokens: Dict[str, str]) -> str:
    words = ["Mail", "call", "ok", "to", "for", "the", "note:", "ref"]
    parts = [rng.choice(words) for _ in range(rng.randint(0, 4))]
    for _ in range(rng.randint(0, 3)):
        parts.insert(rng.randint(0, len(parts)), rng.choice(list(tokens.values())))
    return " ".join(parts)


def _json_text(rng: random.Random, tokens: Dict[str, str]) -> str:
    return json.dumps({"to": rng.choice(list(tokens.values())), "body": _text(rng, tokens), "n": rng.randint(0, 9)})


def generated_replies(count: int, seed: int = 7) -> List[Dict[str, Any]]:
    """Replies of every shape the proxy meets, stand-ins in every kind of field."""
    rng = random.Random(seed)
    vault, tokens = generated_vault()
    state = vault.dump_state()
    t = lambda: _text(rng, tokens)  # noqa: E731
    j = lambda: _json_text(rng, tokens)  # noqa: E731
    sig = lambda: "Eq" + "".join(rng.choice("ABCDEFabcdef0123456789+/") for _ in range(40)) + "=="  # noqa: E731
    shapes = {
        "chat": lambda: {"id": "chatcmpl-1", "object": "chat.completion", "model": "gpt-4o-mini", "choices": [
            {"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": rng.choice([t(), j(), None]), "refusal": rng.choice([None, t()]),
                "reasoning_content": t(), "annotations": [{"type": "url_citation", "url_citation": {"title": t(), "url": "https://x.example/" + t()}}],
                "reasoning_details": [{"type": "reasoning.text", "text": t(), "signature": sig()},
                                      {"type": "reasoning.encrypted", "data": sig() + rng.choice(list(tokens.values()))}],
                "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "send", "arguments": j()}}],
                "function_call": {"name": "legacy", "arguments": j()}}}],
            "usage": {"prompt_tokens": 3}, "x_extra": {"note": t()}},
        "completions": lambda: {"object": "text_completion", "choices": [{"index": 0, "text": t(), "logprobs": None}]},
        "anthropic": lambda: {"id": "msg_1", "type": "message", "role": "assistant", "stop_sequence": rng.choice([None, t()]), "content": [
            {"type": "thinking", "thinking": t(), "signature": sig()},
            {"type": "redacted_thinking", "data": sig()},
            {"type": "text", "text": t(), "citations": [{"type": "char_location", "cited_text": t(), "document_title": t(),
                                                       "start_char_index": 0, "end_char_index": 5}]},
            {"type": "tool_use", "id": "toolu_1", "name": "send", "input": {"to": t(), "nested": [{"deep": t()}], "raw": j()}},
            {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {"query": t()}},
            {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": [
                {"type": "web_search_result", "title": t(), "url": "https://x.example", "encrypted_content": sig()}]}]},
        "responses": lambda: {"id": "resp_1", "object": "response", "output_text": t(), "instructions": t(), "output": [
            {"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": t()}], "encrypted_content": sig()},
            {"type": "message", "id": "msg_1", "content": [{"type": "output_text", "text": t(), "annotations": [{"type": "url_citation", "title": t()}]},
                                                       {"type": "refusal", "refusal": t()}]},
            {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "send", "arguments": j()},
            {"type": "custom_tool_call", "id": "ctc_1", "name": "patch", "input": rng.choice([t(), j()])},
            {"type": "local_shell_call", "id": "lsc_1", "action": {"type": "exec", "command": ["echo", t()]}},
            {"type": "web_search_call", "id": "ws_1", "action": {"type": "search", "query": t()}},
            {"type": "file_search_call", "id": "fs_1", "queries": [t()], "results": [{"text": t(), "filename": t()}]}]},
        "cohere": lambda: {"id": "c1", "finish_reason": "COMPLETE", "message": {"role": "assistant",
            "content": [{"type": "text", "text": t()}], "tool_plan": t(),
            "tool_calls": [{"id": "tc_1", "type": "function", "function": {"name": "send", "arguments": j()}}],
            "citations": [{"start": 0, "end": 4, "text": t(), "sources": [{"type": "document", "id": "d1", "document": {"snippet": t()}}]}]}},
        "bedrock": lambda: {"output": {"message": {"role": "assistant", "content": [
            {"text": t()}, {"toolUse": {"toolUseId": "t1", "name": "send", "input": {"to": t(), "raw": j()}}},
            {"reasoningContent": {"reasoningText": {"text": t(), "signature": sig()}}}]}},
            "stopReason": "end_turn", "usage": {"inputTokens": 3}},
        "mistral": lambda: {"id": "m1", "object": "chat.completion", "choices": [{"index": 0, "message": {"role": "assistant",
            "content": [{"type": "text", "text": t()}, {"type": "thinking", "thinking": [{"type": "text", "text": t()}]}],
            "tool_calls": [{"id": "a1", "function": {"name": "send", "arguments": j()}}]}}]},
        "unknown": lambda: {"result": {"answer": t(), "items": [t(), {"deep": {"er": [t(), 3, None, True]}}]}, "json_blob": j(), "list_blob": json.dumps([t(), t()])},
        "array": lambda: [t(), {"text": t()}, [j()]],
        "string": lambda: t(),
        "sealed-in-arguments": lambda: {"content": [{"type": "tool_use", "id": "toolu_2", "name": "store",
                                                    "input": {"encrypted_content": t(), "plain": t()}}]},
    }
    records: List[Dict[str, Any]] = []
    for index in range(count):
        name = list(shapes)[index % len(shapes)]
        kind = "get" if index % 3 == 0 else "post"
        records.append({"kind": kind, "fmt": None, "redact": False, "root": shapes[name](), "vault": state,
                        "synthetic": False, "test": "generated " + name})
    for index in range(max(count // 10, 4)):  # Gemini arrays and Ollama replies, stand-ins cut across chunks
        text = "Answer " + t() + " done"
        width = rng.randint(1, 9)
        chunks = [{"candidates": [{"content": {"parts": [{"text": text[i : i + width]}], "role": "model"}, "index": 0}],
                   "usageMetadata": {"totalTokenCount": 3}} for i in range(0, len(text), width)]
        chunks[-1]["candidates"][0]["finishReason"] = "STOP"
        chunks[-1]["candidates"][0]["citationMetadata"] = {"citationSources": [{"uri": "https://x.example", "title": t()}]}
        chunks[0]["candidates"][0]["content"]["parts"].append(
            {"functionCall": {"name": "send", "args": {"to": t(), t(): "key holds a stand-in"}}, "thoughtSignature": sig()})
        records.append({"kind": "native", "fmt": "gemini", "redact": False, "root": chunks, "vault": state, "test": "generated gemini"})
        records.append({"kind": "native", "fmt": "ollama", "redact": False, "test": "generated ollama", "vault": state, "root": {
            "model": "llama3.2", "done": True, "message": {"role": "assistant", "content": t(), "thinking": t(),
                                                           "tool_calls": [{"function": {"name": "send", "arguments": {"to": t()}}}]},
            "x_extra": t()}})
    return records


# ---------------------------------------------------------------- the tests


def test_recorded_replies_match_the_old_restore_except_where_it_left_a_stand_in():
    records = _records()
    assert len(records) > 250
    result = oracle(records)
    assert "VIOLATION" not in result["paths"], result["paths"].get("VIOLATION")
    assert result["counts"]["identical replies"] > 0


@pytest.mark.parametrize("seed", [7, 11])
def test_generated_replies_match_the_old_restore_except_where_it_left_a_stand_in(seed):
    result = oracle(generated_replies(600, seed))
    assert "VIOLATION" not in result["paths"], result["paths"].get("VIOLATION")
    newly = result["paths"][NEWLY_RESTORED]
    # Fields the shape list did not know now come back, on every route.
    for path in (".message.content[].text", ".message.citations[].text", ".output.message.content[].text",
                 ".result.answer", ".content[].content[].title"):
        assert any(label.endswith(path) for label in newly), path
    assert result["paths"][JSON_KEPT_PARSEABLE]
    # Only the non-POST path rewrote sealed strings before; inside tool arguments nothing is sealed.
    assert all(label.startswith("get") for label in result["paths"].get(SEALED_KEPT, {})), result["paths"][SEALED_KEPT]


def test_nothing_is_left_with_a_restorable_stand_in_outside_sealed_fields():
    vault, tokens = generated_vault()
    restorable = [token for name, token in tokens.items() if name != "one_way"]
    for record in generated_replies(300, 3):
        out = new_restore(record, vault)

        def walk(node: Any, parent: Any = None, key: Any = None, args: bool = False) -> None:
            if isinstance(node, dict):
                if not args and _is_sealed_reasoning(node):
                    return
                for k, v in node.items():
                    if args or not (k in sealed_keys(node) and isinstance(v, str)):
                        walk(v, node, k, args or k in TOOL_ARGUMENT_KEYS)
            elif isinstance(node, list):
                for item in node:
                    walk(item, args=args)
            elif isinstance(node, str):
                outside_urls = re.sub(r"(?:\w+:)?//\S+", "", node)  # inside one a stand-in stays
                assert not any(token in outside_urls for token in restorable), (record["test"], key, node)

        walk(out)
        assert "ops@corp.example" not in json.dumps(out)
