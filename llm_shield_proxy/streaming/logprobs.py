"""Log probabilities repeat the reply's text token by token.

Once the proxy changes a text, the tokens beside it are not the tokens of that text any more, and a
value cut across tokens matches no detector and no stand-in one token at a time. So the token list
is removed with the text it repeats: the `logprobs` of an OpenAI chat or completions choice, of a
Responses text part and of an Ollama reply, and the `logprobsResult` of a Gemini candidate.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

LOGPROB_KEYS = ("logprobs", "logprobsResult")
# Lists of tokens inside the object: OpenAI chat, OpenAI completions, Gemini.
_TOKEN_LISTS = ("content", "refusal", "tokens", "chosenCandidates")


def _tokens(items: Any) -> Optional[List[str]]:
    if not isinstance(items, list) or not items:
        return None
    # Cohere names a token's text `text`.
    texts = [item if isinstance(item, str) else (item.get("token") or item.get("text") or "") if isinstance(item, dict) else ""
             for item in items]
    return [text for text in texts if isinstance(text, str)]


def token_text(value: Any) -> Optional[str]:
    """The text a `logprobs` value spells, or None when it holds no list of tokens.

    The alternatives of the legacy completions format are object keys, which no walk reads: they
    follow the text, each on its own.
    """
    if isinstance(value, list):
        tokens = _tokens(value)
        return None if tokens is None else "".join(tokens)
    if not isinstance(value, dict):
        return None
    found = [tokens for tokens in (_tokens(value.get(key)) for key in _TOKEN_LISTS) if tokens is not None]
    if not found:
        return None
    text = "".join("".join(tokens) for tokens in found)
    alternatives = value.get("top_logprobs")
    for entry in alternatives if isinstance(alternatives, list) else ():
        if isinstance(entry, dict):
            text += "".join(f"\n~\n{key}" for key in entry)
    return text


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
    texts = [text for text in (token_text(node.get(key)) for key in LOGPROB_KEYS) if text]
    if texts and (changed or any(change(text) != text for text in texts)):
        drop_logprobs(node)
