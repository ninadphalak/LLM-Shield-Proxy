"""Lightweight OpenTelemetry Tracing Engine.

Configures OTel Tracing using BatchSpanProcessor on a background thread to prevent
event loop starvation and caps memory usage to strictly adhere to the < 60 MB RSS limit.
"""

from contextlib import contextmanager
from typing import Iterator, Optional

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


def _init_tracing() -> trace.Tracer:
    """Initializes and returns the global tracer instance with constrained memory limits."""
    # Check if a TracerProvider is already configured to avoid duplicate providers in testing
    current_provider = trace.get_tracer_provider()
    if isinstance(current_provider, TracerProvider):
        return trace.get_tracer("llm-shield-proxy")

    provider = TracerProvider()

    # Use BatchSpanProcessor on a background daemon thread to prevent ASGI event loop starvation.
    # We strictly bound the queue size and export batch size to prevent unbounded memory bloat.
    from llm_shield_proxy.core.config import settings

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
