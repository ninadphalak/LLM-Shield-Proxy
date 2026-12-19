"""Per-request bookkeeping for the request metrics of the proxy route.

`begin()` opens an observation for one request on the catch-all proxy route. Code deeper
in the request (the upstream client in api/upstream_io.py) adds to it through a context
variable, and `finish()` writes the request's metrics once it has its answer:

* llm_shield_requests_total and llm_shield_latency_seconds, labelled by route family and
  provider;
* llm_shield_requests_refused_total, when the proxy answered with an error before any
  attempt to the provider;
* llm_shield_stream_ttfb_seconds, when the first byte of a streamed reply goes out.

llm_shield_upstream_latency_seconds is observed by upstream_io itself, once per attempt.

The observation object is shared, not copied: a child task that the upstream client runs
in sees the same object, so what it notes is seen by `finish()`. Recording a metric never
raises into the request: a failure is logged by its type only.
"""

from __future__ import annotations

import contextvars
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Optional

from llm_shield_proxy.observability import metric_labels

logger = logging.getLogger(__name__)


@dataclass
class RequestObservation:
    route: str
    started: float = field(default_factory=time.perf_counter)
    provider: str = "none"
    upstream_attempts: int = 0
    upstream_answered: bool = False


_current: contextvars.ContextVar[Optional[RequestObservation]] = contextvars.ContextVar(
    "llm_shield_request_observation", default=None
)


def begin(path: Optional[str]) -> tuple[RequestObservation, contextvars.Token]:
    """Opens the observation of one proxied request; pass the token to `end()`."""
    observation = RequestObservation(route=metric_labels.route_family(path))
    return observation, _current.set(observation)


def end(token: contextvars.Token) -> None:
    try:
        _current.reset(token)
    except ValueError:
        # Reset from another context (a streamed body finishing elsewhere): nothing to undo.
        pass


def current() -> Optional[RequestObservation]:
    return _current.get()


def note_provider(host: Optional[str]) -> None:
    """The upstream host this request is bound for, once the proxy has chosen it."""
    observation = _current.get()
    if observation is not None and observation.provider == "none":
        observation.provider = metric_labels.provider_class(host)


def observe_upstream_attempt(host: Optional[str], status_code: Optional[int], seconds: float) -> None:
    """One attempt to the provider: its latency until headers, or until it failed."""
    observation = _current.get()
    route = observation.route if observation is not None else "other"
    status = metric_labels.status_class(status_code)
    try:
        from llm_shield_proxy.observability.metrics import llm_shield_upstream_latency_seconds

        llm_shield_upstream_latency_seconds.labels(
            provider=metric_labels.provider_class(host), route=route, status_class=status
        ).observe(max(seconds, 0.0))
    except Exception as exc:
        logger.debug("Could not record upstream latency (%s)", type(exc).__name__)
    if observation is not None:
        observation.upstream_attempts += 1
        if status != "error":
            observation.upstream_answered = True


def count_refusal(reason: str, path: Optional[str]) -> None:
    """Counts a refusal the proxy decided after the provider answered (the canary tripwire
    on a reply or a stream), which `finish()` does not count."""
    try:
        from llm_shield_proxy.observability.metrics import llm_shield_requests_refused_total

        llm_shield_requests_refused_total.labels(
            reason=metric_labels.known_refusal_reason(reason), route=metric_labels.route_family(path)
        ).inc()
    except Exception as exc:
        logger.debug("Could not record a refusal (%s)", type(exc).__name__)


def _error_type(response: Any) -> Optional[str]:
    """The `type` of a JSON error body the proxy wrote, or None. Reads at most 4 KiB."""
    body = getattr(response, "body", None)
    if not isinstance(body, (bytes, bytearray)) or not body or len(body) > 4096:
        return None
    try:
        content = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(content, dict):
        return None
    error = content.get("error")
    if isinstance(error, dict) and isinstance(error.get("type"), str):
        return error["type"]
    if isinstance(error, str):
        return error
    if isinstance(content.get("type"), str) and content["type"] != "error":
        return content["type"]
    return None


def finish(observation: RequestObservation, status_code: int, response: Any = None) -> None:
    """Writes the request's metrics. `response` is read for the refusal reason only."""
    try:
        from llm_shield_proxy.observability.metrics import (
            llm_shield_latency_seconds_bucket,
            llm_shield_requests_refused_total,
            llm_shield_requests_total,
        )

        labels = {"route": observation.route, "provider": observation.provider}
        llm_shield_requests_total.labels(status_code=status_code, **labels).inc()
        llm_shield_latency_seconds_bucket.labels(**labels).observe(time.perf_counter() - observation.started)
        # Refused: answered with an error before any attempt reached the provider. A provider's
        # own error, or a failed attempt answered 502/504, is not a refusal.
        if status_code >= 400 and observation.upstream_attempts == 0:
            reason = metric_labels.refusal_reason(_error_type(response), status_code)
            llm_shield_requests_refused_total.labels(reason=reason, route=observation.route).inc()
    except Exception as exc:
        logger.debug("Could not record request metrics (%s)", type(exc).__name__)


async def time_to_first_byte(observation: RequestObservation, body: AsyncIterator[Any]) -> AsyncIterator[Any]:
    """`body`, observing llm_shield_stream_ttfb_seconds when its first non-empty piece goes out."""
    seen = False
    try:
        async for piece in body:
            if not seen and piece:
                seen = True
                try:
                    from llm_shield_proxy.observability.metrics import llm_shield_stream_ttfb_seconds

                    llm_shield_stream_ttfb_seconds.labels(
                        route=observation.route, provider=observation.provider
                    ).observe(time.perf_counter() - observation.started)
                except Exception as exc:
                    logger.debug("Could not record stream time to first byte (%s)", type(exc).__name__)
            yield piece
    finally:
        # Closed early (the client went away): close the wrapped body now, as Starlette would
        # have, so its own cleanup (stream gauges, the provider connection) runs at once.
        aclose = getattr(body, "aclose", None)
        if aclose is not None:
            await aclose()


def instrument_stream(observation: RequestObservation, response: Any) -> None:
    """Wraps a StreamingResponse's body so its first byte is timed. Leaves anything else."""
    iterator = getattr(response, "body_iterator", None)
    if iterator is None:
        return
    response.body_iterator = time_to_first_byte(observation, iterator)
