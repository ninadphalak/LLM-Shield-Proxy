"""Log probabilities repeat the reply's text token by token.

Once the proxy changes a text, the tokens beside it are not the tokens of that text any more, and a
value cut across tokens matches no detector and no stand-in one token at a time. So the token list
is removed with the text it repeats: the `logprobs` of an OpenAI chat or completions choice, of a
Responses text part and of an Ollama reply, and the `logprobsResult` of a Gemini candidate. Every
member of such an object is read as tokens, whatever its name.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

LOGPROB_KEYS = ("logprobs", "logprobsResult")
# Keys that hold a tool call's decoded arguments: a `logprobs` in there is the caller's own name.
_ARGUMENT_PATHS = (".input", ".args", ".arguments")


def _spell(node: Any, apart: List[str]) -> str:
    """The text the tokens of `node` spell in a row. What is not in that row goes to `apart`."""
    if isinstance(node, str):
        return node
    if isinstance(node, list):
        return "".join(_spell(item, apart) for item in node)
    if not isinstance(node, dict):
        return ""
    token = node.get("token", node.get("text"))  # Cohere names a token's text `text`
    if isinstance(token, str):
        return token
    for key, value in node.items():
        # A number under a key: the legacy completions format has the tokens as keys, which no walk reads.
        apart.append(_spell(value, apart) if isinstance(value, (str, list, dict)) else str(key))
    return ""


def token_text(value: Any) -> Optional[str]:
    """The text a `logprobs` value spells, or None when it holds nothing but numbers, booleans
    and null.

    Every member counts, whatever its name: a provider adds lists (DeepSeek's
    `reasoning_content`), and a new one must not leave the proxy unread. Each member's text
    stands on its own, and so does each alternative of the legacy completions format.
    """
    members = list(value.values()) if isinstance(value, dict) else [value]
    if not isinstance(value, (dict, list)) or not any(isinstance(m, (str, list, dict)) and m for m in members):
        return None
    texts: List[str] = []
    for member in members:
        texts.append(_spell(member, texts))
    return "\n~\n".join(text for text in texts if text)


def in_arguments(path: str) -> bool:
    """True when a stream scan's `path` (`.message.tool_calls[p0].function.arguments`) is inside
    a tool call's decoded arguments."""
    return any(f"{name}." in path or f"{name}[" in path or path.endswith(name) for name in _ARGUMENT_PATHS)


def drop_logprobs(node: Dict[str, Any]) -> bool:
    """Empties the token lists of `node`, in place: null, or [] where the format has a list."""
    dropped = False
    for key in LOGPROB_KEYS:
        if token_text(node.get(key)) is not None:
            node[key] = [] if isinstance(node[key], list) else None
            dropped = True
    return dropped


def without_logprobs(node: Dict[str, Any]) -> Dict[str, Any]:
    """`node`, or a copy with its token lists emptied."""
    copy = dict(node)
    return copy if drop_logprobs(copy) else node


def match_text(node: Dict[str, Any], changed: bool, change: Callable[[str], str]) -> None:
    """Drops the token lists of `node` when its text was `changed`, or when `change` (the scan,
    or the restore) changes the text the tokens spell together."""
    texts = [text for text in (token_text(node.get(key)) for key in LOGPROB_KEYS) if text is not None]
    if texts and (changed or any(text and change(text) != text for text in texts)):
        drop_logprobs(node)
