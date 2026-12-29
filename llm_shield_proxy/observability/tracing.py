"""Lightweight OpenTelemetry Tracing Engine.

Configures OTel Tracing using BatchSpanProcessor on a background thread to prevent
event loop starvation and caps memory usage to strictly adhere to the < 60 MB RSS limit.
"""

import inspect
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Optional

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator


class ErrorTypeTracer:
    """Starts spans that record an error by its type, never by its message or traceback.

    OpenTelemetry's own spans add an event holding the message and the traceback of an
    exception that leaves them, and put the message in the span's status. An exception
    message can quote request or reply text, so a span here gets the ERROR status with the
    type name and the `error.type` attribute instead. Every span in this package is started
    through this class.
    """

    def __init__(self, tracer: trace.Tracer) -> None:
        self._tracer = tracer

    def start_span(self, name: str, context: Optional[Context] = None) -> trace.Span:
        return self._tracer.start_span(
            name, context=context, record_exception=False, set_status_on_exception=False
        )

    @contextmanager
    def start_as_current_span(self, name: str, context: Optional[Context] = None) -> Iterator[trace.Span]:
        with self._tracer.start_as_current_span(
            name, context=context, record_exception=False, set_status_on_exception=False
        ) as span:
            try:
                yield span
            except Exception as exc:
                error_type = type(exc).__name__
                span.set_attribute("error.type", error_type)
                span.set_status(trace.Status(trace.StatusCode.ERROR, error_type))
                raise


def framework_telemetry_off(app_class: type) -> Dict[str, Any]:
    """The arguments that turn off the telemetry built into FastAPI, {} where it has none.

    Newer FastAPI releases record every request once a provider is configured: spans with
    the raw path and query, and log records with exception messages. `auto_configure` is
    given as well because FASTAPI_OTEL_AUTO_CONFIGURE sets it when it is left out. The base
    classes are searched too: an instrumentation package can put a subclass that only
    takes **kwargs in place of FastAPI.
    """
    inits = (vars(base).get("__init__") for base in app_class.__mro__ if base is not object)
    if not any("telemetry" in inspect.signature(init).parameters for init in inits if init):
        return {}
    signals = ("tracing", "metrics", "logs", "operation_spans", "auto_configure")
    return {"telemetry": dict.fromkeys(signals, False)}


def _init_tracing() -> trace.Tracer:
    """Initializes and returns the global tracer instance with constrained memory limits."""
    from llm_shield_proxy.core.config import LOADED_FOR_PYTHON_CALL, settings

    if LOADED_FOR_PYTHON_CALL:
        # In somebody else's program (python_call.py): the global provider can be set only once and is
        # theirs to set. No span is made at all, so none of ours turns up in their traces.
        return trace.NoOpTracer()

    # Check if a TracerProvider is already configured to avoid duplicate providers in testing
    current_provider = trace.get_tracer_provider()
    if isinstance(current_provider, TracerProvider):
        return trace.get_tracer("llm-shield-proxy")

    provider = TracerProvider()

    # Use BatchSpanProcessor on a background daemon thread to prevent ASGI event loop starvation.
    # We strictly bound the queue size and export batch size to prevent unbounded memory bloat.
    if settings.TELEMETRY_ENABLED and settings.TELEMETRY_ENDPOINT_URL:
        headers = {}
        if settings.TELEMETRY_API_KEY:
            headers["Authorization"] = settings.TELEMETRY_API_KEY

        # Move import inside the guard to prevent OTLP SDK registration side-effects
        # when the exporter is not configured. Without this guard, OTLPSpanExporter(endpoint=None)
        # silently falls back to http://localhost:4318, causing connection-refused errors.
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        exporter = OTLPSpanExporter(endpoint=settings.TELEMETRY_ENDPOINT_URL, headers=headers)
        processor = BatchSpanProcessor(
            exporter,
            max_queue_size=256,
            schedule_delay_millis=500,
            max_export_batch_size=64,
        )
        provider.add_span_processor(processor)

    trace.set_tracer_provider(provider)

    return trace.get_tracer("llm-shield-proxy")


tracer = ErrorTypeTracer(_init_tracing())
propagator = TraceContextTextMapPropagator()
