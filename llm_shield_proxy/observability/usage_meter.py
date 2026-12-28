"""Reads the token counts a provider reports in a reply, and records them once per reply.

The format is decided by the route the client called and by whether the proxy converted the
request, never by the reply's JSON. In a stream the counts are running totals (some servers send
them on every event), so the last count of each field is kept and nothing is added up over events.

`prompt` is everything the provider read and `completion` everything the model wrote, as OpenAI
counts them. Anthropic reports input read from and written to its cache beside `input_tokens`, and
Gemini reports thinking beside the answer: those fields are added.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, Optional, Tuple

from llm_shield_proxy.observability.metrics import token_count

logger = logging.getLogger(__name__)

# format -> (prompt fields, completion fields, the field of the total or None)
_FIELDS: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...], Optional[str]]] = {
    "openai": (("prompt_tokens",), ("completion_tokens",), "total_tokens"),
    "responses": (("input_tokens",), ("output_tokens",), "total_tokens"),
    "anthropic": (
        ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"),
        ("output_tokens",),
        None,
    ),
    "gemini": (
        ("promptTokenCount", "toolUsePromptTokenCount"),
        ("candidatesTokenCount", "thoughtsTokenCount"),
        "totalTokenCount",
    ),
    "ollama": (("prompt_eval_count",), ("eval_count",), None),
}


def usage_format(client_format: str, path: str, converted_to_anthropic: bool = False) -> str:
    """The format of the provider's reply. `client_format`: "gemini", "ollama", "anthropic" or "openai"."""
    if converted_to_anthropic:
        return "anthropic"
    if client_format == "openai" and f"/{path.strip('/')}".endswith(("/responses", "/responses/compact")):
        return "responses"
    return client_format


def _sum(usage: Dict[str, Any], names: Tuple[str, ...]) -> Optional[int]:
    """The valid counts of these fields added up. 0 when none was sent, None when none is a count."""
    sent = [token_count(usage[name]) for name in names if name in usage]
    counts = [count for count in sent if count is not None]
    return sum(counts) if counts or not sent else None


class UsageMeter:
    """The usage of one reply: `read` each event (or the whole reply), then `write` once."""

    def __init__(
        self, fmt: str, virtual_key_id: str, session_id: Optional[str], applied_role_name: str = "global_env"
    ) -> None:
        self._fmt = fmt
        self._who = (session_id, virtual_key_id)
        self._role = applied_role_name
        self._model: Any = None
        self._usage: Dict[str, Any] = {}

    def read(self, event: Any) -> None:
        """Keeps the counts of one decoded event or whole reply. Changes nothing in it, never raises."""
        if not isinstance(event, dict):
            return
        holder: Any = event
        kind = event.get("type")
        if self._fmt == "anthropic" and kind == "message_start":
            holder = event.get("message")
        elif self._fmt == "responses" and kind is not None:  # a stream event; a whole reply has no type
            holder = event.get("response")
        elif self._fmt == "ollama" and event.get("done") is not True:
            return  # only the last line has the counts
        if not isinstance(holder, dict):
            return
        self._model = self._model or holder.get("modelVersion" if self._fmt == "gemini" else "model")
        usage = holder if self._fmt == "ollama" else holder.get("usageMetadata" if self._fmt == "gemini" else "usage")
        if not isinstance(usage, dict):
            return
        prompt, completion, total = _FIELDS[self._fmt]
        for name in (*prompt, *completion, *((total,) if total else ())):
            # A value that is no count does not replace an earlier one that is.
            if name in usage and (name not in self._usage or token_count(usage[name]) is not None):
                self._usage[name] = usage[name]

    def _counts(self) -> Tuple[Optional[int], Optional[int], Optional[int]]:
        names, completion_names, total_name = _FIELDS[self._fmt]
        prompt, completion = _sum(self._usage, names), _sum(self._usage, completion_names)
        if total_name in self._usage:
            return prompt, completion, token_count(self._usage[total_name])
        return prompt, completion, None if prompt is None or completion is None else prompt + completion

    @property
    def has_usage(self) -> bool:
        return bool(self._usage) and self._counts()[2] != 0

    def write(self) -> None:
        """Adds the counts to the metric and writes the audit record."""
        prompt, completion, total = self._counts()
        session_id, key = self._who
        try:
            from llm_shield_proxy.observability.metrics import llm_shield_tokens_total

            llm_shield_tokens_total.labels(virtual_key_id=key, model=self._model, type="prompt").inc(prompt)
            llm_shield_tokens_total.labels(virtual_key_id=key, model=self._model, type="completion").inc(completion)
        except Exception as e:
            logger.error("Failed to record token metrics (%s)", type(e).__name__)
        from llm_shield_proxy.observability.audit import AuditLogger

        AuditLogger.log_finops_metered(
            session_id, key, self._model, prompt, completion, total, applied_role_name=self._role
        )

    def stream_ended(self) -> None:
        """Writes what the stream reported, off the event loop. For a stream cut short, what came until then."""
        if self.has_usage:
            from llm_shield_proxy.api.main import app_state

            app_state.spawn_background_task(asyncio.to_thread(self.write))
