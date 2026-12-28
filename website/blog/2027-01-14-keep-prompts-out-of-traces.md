---
slug: keep-prompts-out-of-traces
title: "Keep personal data in prompts out of your LLM traces"
description: Turn off prompt capture in OpenTelemetry, or scrub spans before export, with the exported span before and after, and a gap that error messages leave.
authors: [ninad]
tags: [tracing]
date: 2027-01-14
---

At the end of this article you can switch off prompt text in OpenTelemetry traces, or scrub it before a
span is exported. You also see the exported span before and after, and one place where prompt text still
gets through.

{/* truncate */}

A tracing library works inside your application. It copies the prompt when your code calls the model. A
redacting proxy sees the request later, after it has left your application. So a proxy alone does not
keep prompts out of these traces. The fix belongs in the tracing setup.

The commands are for bash on Linux or macOS. On Windows, use Git Bash. We used invented data, no real
provider and no tracing account.

## 1. See what your span holds

Start with a server that takes the provider's place. It repeats the prompt in its reply. For the model
name `wrong-model` it returns an error that quotes the prompt.

```python title="provider.py"
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Provider(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        text = body["messages"][-1]["content"]
        print("Received:", text, flush=True)
        if body["model"] == "wrong-model":
            status, reply = 400, {"error": {"message": f"Cannot process: {text}"}}
        else:
            message = {"role": "assistant", "content": "Noted: " + text}
            status, reply = 200, {
                "id": "stub", "object": "chat.completion", "created": 0, "model": "stub",
                "choices": [{"index": 0, "finish_reason": "stop", "message": message}]}
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(reply).encode())


HTTPServer(("127.0.0.1", 8162), Provider).serve_forever()
```

Run `python provider.py` in one terminal and leave it running.

The application makes one call and prints each span to the terminal, as an exporter would send it. Step 3
adds the file for `--scrub`:

```python title="app.py"
import sys

from openai import OpenAI
from opentelemetry import trace
from opentelemetry.instrumentation.openai import OpenAIInstrumentor
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import ConsoleSpanExporter, SimpleSpanProcessor

exporter = ConsoleSpanExporter()
if "--scrub" in sys.argv:
    from scrub import ScrubbingExporter
    exporter = ScrubbingExporter(exporter)
provider = TracerProvider()
provider.add_span_processor(SimpleSpanProcessor(exporter))
trace.set_tracer_provider(provider)
OpenAIInstrumentor().instrument()

model = "wrong-model" if "--fail" in sys.argv else "gpt-4o-mini"
text = "Write to Ana Ruiz, ana.ruiz@example.com, 415-555-0123."
try:
    OpenAI().chat.completions.create(model=model, messages=[{"role": "user", "content": text}])
except Exception as error:
    print("Call failed:", type(error).__name__)
```

It uses the OpenAI instrumentation of [OpenLLMetry](https://github.com/traceloop/openllmetry). In a second
terminal:

```bash
pip install "openai==3.76.1" "opentelemetry-sdk==1.46.2" "opentelemetry-instrumentation-openai==0.64.2"
export OPENAI_BASE_URL=http://127.0.0.1:8162/v1
export OPENAI_API_KEY=not-a-real-key
python app.py
```

These two lines are in the span, among others:

```text
"gen_ai.input.messages": "[{\"role\": \"user\", \"parts\": [{\"content\": \"Write to Ana Ruiz, ana.ruiz@example.com, 415-555-0123.\", \"type\": \"text\"}]}]",
"gen_ai.output.messages": "[{\"role\": \"assistant\", \"parts\": [{\"content\": \"Noted: Write to Ana Ruiz, ana.ruiz@example.com, 415-555-0123.\", ...
```

## 2. Switch the content off

This package records content by default, and its
[README](https://github.com/traceloop/openllmetry/tree/main/packages/opentelemetry-instrumentation-openai#privacy)
names the switch:

```bash
TRACELOOP_TRACE_CONTENT=false python app.py
```

Both lines are gone. These are all the attributes that remain:

```text
"gen_ai.operation.name": "chat",
"gen_ai.provider.name": "openai",
"gen_ai.request.model": "gpt-4o-mini",
"gen_ai.is_streaming": false,
"gen_ai.openai.api_base": "http://127.0.0.1:8162/v1/",
"gen_ai.response.model": "stub",
"gen_ai.response.id": "stub",
"gen_ai.response.finish_reasons": ["stop"]
```

You keep the timing, the model name and the reason why the reply ended.

OpenTelemetry has its own package,
[opentelemetry-instrumentation-openai-v2](https://pypi.org/project/opentelemetry-instrumentation-openai-v2/).
There content is off by default. The variable `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT` turns it
on, so search your deployment files for it. We ran version 2.4b0, with `opentelemetry-util-genai` 1.1b0, in
a separate environment. By default the span held no messages. With the value `span_only` and
`OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_latest_experimental`, it held the full prompt.

### Check a failed call too

The switch covers messages. It does not cover error text. Run the call that fails:

```bash
TRACELOOP_TRACE_CONTENT=false python app.py --fail
```

```text
"description": "Error code: 400 - Cannot process: Write to Ana Ruiz, ana.ruiz@example.com, 415-555-0123."
```

The provider quoted the prompt in its error. The error became the status of the span, and also an
`exception` event with a stack trace. The other package recorded the same status text. Whether your
provider quotes input in its errors depends on the provider and the error.

## 3. Scrub what is left

If you need the content for debugging, or want to cover errors, scrub each span before it is exported. A
finished span is read-only, so this wrapper builds a cleaned copy and passes it on:

```python title="scrub.py"
import re

from opentelemetry.sdk.trace import Event, ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter
from opentelemetry.trace import Status

PATTERNS = {
    "[EMAIL]": re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
    "[PHONE]": re.compile(r"\b\d{3}-\d{3}-\d{4}\b"),
}


def clean(value):
    if isinstance(value, str):
        for label, pattern in PATTERNS.items():
            value = pattern.sub(label, value)
    elif isinstance(value, (list, tuple)):
        value = [clean(item) for item in value]
    return value


def clean_all(attributes):
    return {key: clean(value) for key, value in (attributes or {}).items()}


def clean_span(span):
    return ReadableSpan(
        name=span.name, context=span.context, parent=span.parent, resource=span.resource,
        attributes=clean_all(span.attributes),
        events=[Event(e.name, clean_all(e.attributes), e.timestamp) for e in span.events],
        links=span.links, kind=span.kind,
        status=Status(span.status.status_code, clean(span.status.description)),
        start_time=span.start_time, end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


class ScrubbingExporter(SpanExporter):
    def __init__(self, inner):
        self.inner = inner

    def export(self, spans):
        return self.inner.export([clean_span(span) for span in spans])

    def shutdown(self):
        self.inner.shutdown()

    def force_flush(self, timeout_millis=30000):
        return self.inner.force_flush(timeout_millis)
```

Run `python app.py --scrub`, then `python app.py --scrub --fail`. The same fields now read:

```text
"gen_ai.input.messages": "[{\"role\": \"user\", \"parts\": [{\"content\": \"Write to Ana Ruiz, [EMAIL], [PHONE].\", \"type\": \"text\"}]}]",
"description": "Error code: 400 - Cannot process: Write to Ana Ruiz, [EMAIL], [PHONE]."
```

The exception event and its stack trace were cleaned too. The name stayed, because a pattern does not
know a name. That is the weakness of scrubbing: it removes what you wrote a pattern for. The switch
removes everything in its fields. The safest setup uses both.

In your application, wrap the exporter you already have in the same way. Wrap every one, because a
second exporter gets the original span.

## 4. LangSmith and Langfuse

We did not test these two. This is what their documentation said on 28 December 2026:

- **LangSmith.** `LANGSMITH_HIDE_INPUTS=true` and `LANGSMITH_HIDE_OUTPUTS=true` hide all inputs and
  outputs. To mask only parts, build an anonymizer with `create_anonymizer` and pass it to the client.
  Metadata has a separate option, `hide_metadata`. See
  [its masking page](https://docs.langchain.com/langsmith/mask-inputs-outputs).
- **Langfuse.** For new Python setups the page recommends the hook `mask_otel_spans`, which changes span
  attributes before the Langfuse client exports them. The older `mask` option covers only data set
  through the Langfuse SDK, not attributes that another instrumentation wrote. See
  [its masking page](https://langfuse.com/docs/observability/features/masking).

For either one, send an invented address through a call that works and a call that fails. Then search for it
in the trace.

## 5. Where a proxy helps

A proxy helps with traces that are made after it, for example by a gateway between the proxy and the provider.
LLM-Shield-Proxy is the open-source project behind this site. In a third terminal:

```bash
pip install "llm-shield-proxy==1.15.0"
export VALID_VIRTUAL_KEYS=sk-local-test
export UPSTREAM_BASE_URL=http://127.0.0.1:8162
export UPSTREAM_API_KEY=not-a-real-key
llm-shield-proxy --host 127.0.0.1 --port 8163
```

Then run the application through it, from the second terminal:

```bash
OPENAI_BASE_URL=http://127.0.0.1:8163/v1 OPENAI_API_KEY=sk-local-test python app.py
```

The span still holds `ana.ruiz@example.com`, because it was made in the application. The provider's
terminal shows what everything behind the proxy gets:

```text
Received: Write to Ana Ruiz, waltersjessica@example.net, 782-297-2098.
```

A trace made there can hold only the made-up address and number. The name is real, because the proxy
does not replace names by default.

## Limits

- **Old traces stay.** None of this changes what your tracing tool has already stored. Delete it there, or
  wait for its retention period to end.
- **Traces are one copy.** Application logs, error trackers and metrics labels need their own check.
- **Your own attributes.** The switch covers the instrumentation, not a span attribute that your code sets.
  The scrubber does see those.
- **The proxy has limits of its own.** They are on the
  [limitations page](https://llmshieldproxy.com/docs/limitations).

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented data only.
