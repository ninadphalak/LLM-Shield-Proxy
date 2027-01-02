"""Restores the caller's values in a whole (non-streamed) JSON reply, in every string it holds.

One walk for every provider: OpenAI chat and Responses, Anthropic, Cohere, Bedrock, Mistral, a
retrieval on the non-POST path, and a provider or field this proxy does not know. It does not
follow a list of known shapes, so a field a provider adds is restored like the others.

- Every string value of any JSON root (object, array or string) is restored. Object keys are not.
- A sealed string (a signature, encrypted reasoning, `redacted_thinking` data; see
  `streaming.sealed_keys`, and here a citation's `encrypted_index` and Bedrock's reasoning
  `signature` and `redactedContent`) goes back exactly as the provider sent it. Inside a tool call's
  decoded arguments (`input`, `args`, `arguments`) the keys are the caller's own argument names,
  so nothing there is sealed and every string is restored, as before.
- A string that is JSON text (`arguments` and `partial_json` by name, and any other string that
  starts with `{` or `[` and parses as JSON) is restored with the values escaped for a JSON
  string, so the client can still parse it. Every other string gets the values as they are.
- A whole number in a tool call's decoded arguments that is a stand-in is restored as a number:
  `{"customer_id": 9841867543}` in the caller's text reaches the provider with another number, and
  the model passes that one on as a number, not as a string.
- Log probabilities repeat the text token by token: where a restore changes the text, the token
  list beside it is dropped (see `logprobs.py`).
- Every restore draws on one budget, so a reply that repeats one short stand-in cannot grow
  without bound. Past it the budget raises and the caller answers 502. A string that holds no
  stand-in and no Markdown image (whose address is checked) is passed on as it is, without a
  call: a long base64 image or audio string is not charged to the budget.
- A reply nested deeper than MAX_REPLY_DEPTH is not walked: `restore_reply` raises
  ReplyTooDeep, and the caller restores the reply's raw text instead, as it does for a reply it
  cannot read as JSON. The depth is checked before any restore, whenever the session holds a
  value to restore, also for a reply that holds none of them. In a session with no value the
  reply is passed on as it is, without being read.

Response redaction (ENABLE_RESPONSE_PII_REDACTION) runs before this walk, so a restored value
is never scanned as the model's own text. Streamed replies are restored event by event
elsewhere (`streaming.py`, `responses_api.py`, `native_formats.py`).
"""

from __future__ import annotations

import json
from typing import AbstractSet, Any, Dict, List, Optional, Protocol, Tuple

from llm_shield_proxy.core import jsonio
from llm_shield_proxy.engines.json_text import FILE_TEXT_KEYS
from llm_shield_proxy.streaming.logprobs import match_text
from llm_shield_proxy.streaming.streaming import (
    _is_sealed,
    _is_sealed_reasoning,
    json_escaped_vault,
    sealed_keys,
    vault_for_tool_input,
)

# Bounds the walk so a crafted reply cannot make it unbounded. The walk counts from the root:
# an Anthropic tool input sits three levels down, and the walk that restored it before counted
# 40 levels below that, so this bound restores everything that one did. An object or array at
# depth MAX_REPLY_DEPTH is walked; one below it makes the reply too deep.
MAX_REPLY_DEPTH = 48


class ReplyTooDeep(Exception):
    """A reply nests objects or arrays deeper than MAX_REPLY_DEPTH. The message names no content."""


# Fields whose string value is JSON text by name, even when it does not parse yet.
_JSON_TEXT_KEYS = frozenset({"arguments", "partial_json"})
# Fields that hold a tool call's decoded arguments: the caller's names, never a provider seal.
TOOL_ARGUMENT_KEYS = frozenset({"input", "args", "arguments"})
# Sealed in a reply, beside `streaming.sealed_keys`: an Anthropic citation's `encrypted_index`
# anywhere, and in Bedrock Converse reasoning (which has no `type`) by the key that holds it.
_REPLY_SEALED_KEYS = frozenset({"encrypted_index"})
_SEALED_BY_PARENT = {
    "reasoningText": frozenset({"signature"}),
    "reasoningContent": frozenset({"redactedContent"}),
}
# A whole number below this is no stand-in: those have four digits or more, and most numbers of a reply are small.
_NUMBERS_FROM = 1000
# Strings at least this long are searched one by one, not joined into one text.
_JOIN_BELOW = 4096
# Values with nothing to restore, passed on without a call (an embedding is a long list of them).
_PLAIN = frozenset({int, float, bool, type(None)})

# (id of a container, key or index) pairs another restorer already handled; key None marks the
# whole container. Read only while the containers are alive, so an id cannot be reused.
Handled = AbstractSet[Tuple[int, Any]]


class RestoreBudget(Protocol):
    """What the walk needs from the reply's output budget (`api.main._RehydrateBudget`)."""

    def rehydrate(self, vault: Any, text: str) -> str: ...


def _is_json_text(value: str) -> bool:
    if value.lstrip()[:1] not in ("{", "["):
        return False
    try:
        jsonio.loads(value)
    except jsonio.JSONDecodeError:
        return False
    return True


def _strings_of(root: Any) -> Tuple[List[str], List[str]]:
    """The strings of `root`: those shorter than _JOIN_BELOW, and the others.

    Read level by level, with no recursion, so a reply nested past any depth is read the same
    way. ReplyTooDeep when an object or array sits deeper than MAX_REPLY_DEPTH.
    """
    short: List[str] = []
    long_strings: List[str] = []
    level, depth = [root], 0
    while level:
        below: List[Any] = []
        for node in level:
            if node.__class__ in _PLAIN:  # most values of a logprobs or embedding reply
                if node.__class__ is int and abs(node) >= _NUMBERS_FROM:
                    short.append(str(node))
                continue
            if isinstance(node, str):
                (short if len(node) < _JOIN_BELOW else long_strings).append(node)
            elif isinstance(node, (dict, list)):
                if depth > MAX_REPLY_DEPTH:
                    raise ReplyTooDeep(f"Reply nesting exceeded {MAX_REPLY_DEPTH} levels")
                below.extend(node.values() if isinstance(node, dict) else node)
        level, depth = below, depth + 1
    return short, long_strings


def check_reply_depth(root: Any) -> None:
    """ReplyTooDeep when an object or array of `root` sits deeper than MAX_REPLY_DEPTH."""
    _strings_of(root)


def _stand_ins(root: Any, vault: Any) -> Optional[Tuple[str, ...]]:
    """The vault's stand-ins that occur in a string of `root`, and the start of a Markdown image,
    whose address is checked. None for a vault that finds its own (STATELESS_CRYPTO): then every
    string is checked. ReplyTooDeep when `root` nests deeper than MAX_REPLY_DEPTH and the vault
    holds a value to restore.

    One search of the reply's strings per stand-in, not one per string and stand-in: a reply
    of many short strings (logprobs) in a session with many values stays fast.
    """
    tokens = getattr(vault, "token_to_original", None)
    if not isinstance(tokens, dict):
        check_reply_depth(root)
        return None
    lock = getattr(vault, "_lock", None)
    if lock is None:
        listed = tuple(tokens)
    else:
        with lock:  # another request of the session may add a value while this runs
            listed = tuple(tokens)
    if not listed:
        return listed  # nothing to restore: the reply is passed on as it is, not read
    listed += ("![",)
    short, long_strings = _strings_of(root)
    # Short strings are searched as one text (a match across two of them only adds a stand-in
    # to look for, never one less); a long one (an image) is searched where it is, not copied.
    text = "\n".join(short)
    found = tuple(token for token in listed if token in text or any(token in value for value in long_strings))
    other_layouts_in = getattr(vault, "other_layouts_in", None)
    if other_layouts_in is None:
        return found
    return found + tuple({written for part in (text, *long_strings) for written in other_layouts_in(part)})


def restored_number(number: Any, vault: Any) -> Any:
    """`number`, a value in a tool call's arguments, or the one it stands for when it is a stand-in: as a
    number too, or as the text it was when it cannot be one ("0612345678")."""
    if number.__class__ is not int or abs(number) < _NUMBERS_FROM:
        return number
    tokens = getattr(vault, "token_to_original", None)
    value = tokens.get(str(number)) if isinstance(tokens, dict) else None
    if value is None:
        return number
    return int(value) if value.isascii() and value.isdigit() and value[0] != "0" else value


class _Walk:
    def __init__(self, vault: Any, budget: RestoreBudget, handled: Handled, stand_ins: Optional[Tuple[str, ...]]) -> None:
        self.vault = vault
        self.json_vault = json_escaped_vault(vault)
        # A field that only happens to hold JSON: a client may show it as text, so its URLs are
        # read as in text.
        self.escaping_vault = json_escaped_vault(vault, json_text=False)
        self.input_vault = vault_for_tool_input(vault)
        self.escaping_input_vault = json_escaped_vault(self.input_vault, json_text=False)
        self.budget = budget
        self.handled = handled
        # A vault with no restorable value restores nothing: no string is parsed as JSON.
        self.restorable = bool(getattr(vault, "token_to_original", True))
        # Only a vault with a token map can restore escaped. A STATELESS_CRYPTO vault decrypts
        # its tokens as it finds them, so a string that only parses as JSON gets the plain
        # restore, as before; `arguments` by name keeps what it had (see json_escaped_vault).
        self.escapable = hasattr(vault, "token_to_original")
        # A string that holds none of these is passed on without a call (None: every string).
        self.stand_ins = stand_ins
        # The stand-ins of values that are held as JSON text writes them.
        written = getattr(vault, "json_written", None)
        self.json_written = [token for token in stand_ins or () if written and vault.token_to_original.get(token) in written]

    def argument(self, value: str, key: str) -> str:
        """A string of a tool's arguments that came as an object. With a value held as JSON text writes
        it, it is restored as in arguments that came as JSON text."""
        if not any(token in value for token in self.json_written):
            return self.string(value, key in _JSON_TEXT_KEYS, tool_input=True)
        name = f'"{key}"' if f'"{key}"' in FILE_TEXT_KEYS else '""'  # another name says nothing, and is not restored
        restored = self.string("{" + name + ": " + json.dumps(value, ensure_ascii=False) + "}", True)
        return json.loads(restored).popitem()[1]

    def string(self, value: str, json_text: bool, tool_input: bool = False) -> str:
        if not self.restorable:
            return value
        stand_ins = self.stand_ins
        if stand_ins is not None and not any(token in value for token in stand_ins):
            return value
        if json_text:
            vault = self.json_vault
        else:
            escaped = self.escapable and _is_json_text(value)
            if tool_input:
                vault = self.escaping_input_vault if escaped else self.input_vault
            else:
                vault = self.escaping_vault if escaped else self.vault
        return self.budget.rehydrate(vault, value)

    def node(self, node: Any, in_arguments: bool = False, parent: Any = None) -> Any:
        if isinstance(node, str):
            return self.argument(node, "") if in_arguments else self.string(node, False)
        if not isinstance(node, (dict, list)):
            return restored_number(node, self.vault) if in_arguments else node
        handled = self.handled
        if handled and (id(node), None) in handled:
            return node
        if isinstance(node, list):
            if not handled:
                plain = frozenset() if in_arguments else _PLAIN
                return [item if item.__class__ in plain else self.node(item, in_arguments) for item in node]
            return [
                item if (id(node), index) in handled else self.node(item, in_arguments)
                for index, item in enumerate(node)
            ]
        if in_arguments:
            sealed: frozenset = frozenset()
        elif _is_sealed_reasoning(node):
            return node
        else:
            sealed = sealed_keys(node) | _REPLY_SEALED_KEYS | _SEALED_BY_PARENT.get(parent, frozenset())
        out: Dict[Any, Any] = {}
        for key, value in node.items():
            if in_arguments and value.__class__ is int:
                out[key] = restored_number(value, self.vault)
            elif value.__class__ in _PLAIN or _is_sealed(key, value, sealed) or (handled and (id(node), key) in handled):
                out[key] = value
            elif isinstance(value, str):
                is_input = key == "input" and node.get("type") == "custom_tool_call"
                out[key] = self.argument(value, key) if in_arguments else self.string(value, key in _JSON_TEXT_KEYS, is_input)
            else:
                out[key] = self.node(value, in_arguments or key in TOOL_ARGUMENT_KEYS, key)
        if not in_arguments and (node.get("logprobs") or node.get("logprobsResult")):
            match_text(out, out != node, lambda text: self.string(text, False))
        return out


def restore_reply(root: Any, vault: Any, budget: RestoreBudget, handled: Handled = frozenset()) -> Any:
    """`root` with the caller's values restored in every string, as a new value, or `root`
    itself when it holds no stand-in and no Markdown image.

    `root` itself is not changed. `handled` names places another restorer already restored
    (the text channels of a Gemini or Ollama reply), which are passed on as they are.
    The budget raises when the restored output passes its limit. ReplyTooDeep, before any
    restore, when `root` nests deeper than MAX_REPLY_DEPTH: the caller restores its raw text.
    """
    stand_ins = _stand_ins(root, vault)
    if stand_ins == ():
        return root
    return _Walk(vault, budget, handled, stand_ins).node(root)
