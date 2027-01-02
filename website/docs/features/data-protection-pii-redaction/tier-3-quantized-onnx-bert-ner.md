# Tier 3 Quantized ONNX BERT-NER

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Tier 3 Quantized ONNX BERT-NER** is the contextual layer of the redaction cascade. While Tier 1 and 2 rely on rigid structures and entropy, Tier 3 uses an operator-supplied Named Entity Recognition (NER) model to understand natural language context. This allows it to find people's names. It has one type, `PERSON`: the proxy does not read the model's label names, so whatever the model marks, a company or a place included, is replaced as `PERSON`.

Prefer Presidio, spaCy or a model of your own? See [Bring Your Own Name Model](bring-your-own-name-model.md): set `NER_PLUGIN_URL` to a name-detection service you run, and no ONNX file is needed.

## How It Works
Tier 3 executes model inference locally within the proxy using ONNX Runtime, so no text leaves the environment for name detection.

1. **Quantization:** Operators can deploy quantized models to drastically reduce memory footprint and inference latency, though accuracy metrics (F1/recall) should be thoroughly tested.
2. **ONNX Runtime Execution:** Inference is delegated to the highly optimized ONNX Runtime engine.
3. **Lazy Loading:** The model is strictly opt-in. If Tier 3 is disabled, the model is never loaded into memory, saving resources.

```mermaid
flowchart LR
    A[Unstructured Text] --> B(ONNX Runtime Engine)
    B --> C{Entity Detected?}
    C -->|Yes| D[Map to Vault]
    C -->|No| E[Egress to LLM]
```

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ENABLE_TIER3_ONNX_NER` | Enables the optional ONNX entity model. Defaults to `false`. | [View in deployment.md](/docs/deployment) |
| `ONNX_MODEL_PATH` | Path to a custom quantized Hugging Face ONNX model and tokenizer. | [View in deployment.md](/docs/deployment) |
| `ONNX_MAX_WINDOWS_PER_TEXT` | The longest text the model reads, in windows of 512 tokens. Defaults to `64` (28,608 tokens). See [long texts](#long-texts). | [View in deployment.md](/docs/deployment) |
| `ONNX_ALLOW_SPINNING` | Whether the idle threads of the model stay busy for a short time after each text. Unset by default, which means no. See [idle threads](#idle-threads). | [View in deployment.md](/docs/deployment) |

## Turn on the model CI tests

No model file ships with the proxy. CI tests one model, pinned by revision and checksum: the quantized ONNX export of `Xenova/distilbert-base-multilingual-cased-ner-hrl`. These steps fetch that same file, check it, and turn on Tier 3.

```bash
pip install "llm-shield-proxy[ner]"

mkdir -p ~/llm-shield-ner && cd ~/llm-shield-ner
base="https://huggingface.co/Xenova/distilbert-base-multilingual-cased-ner-hrl/resolve/c2a4dbf593c57f47004c5bc2d3770d311aee9c43"
curl -fsSL "$base/onnx/model_quantized.onnx" -o model.onnx
curl -fsSL "$base/tokenizer.json" -o tokenizer.json
echo "24a0b98f4dd4cd92842f5a541272f86f760225a64a29928eddef14bdb2edb986  model.onnx" | sha256sum -c -
echo "bf1b59b7b11c95f194f51708d918eea378e09d05f84c0e1656dc5180e8117088  tokenizer.json" | sha256sum -c -

export ENABLE_TIER3_ONNX_NER=true
export ONNX_MODEL_PATH=~/llm-shield-ner/model.onnx   # tokenizer.json stays beside it
llm-shield-proxy
```

On macOS, use `shasum -a 256 -c -` in place of `sha256sum -c -`. Stop if either check fails. The container image does not include the `ner` extra. It runs Python 3.14, so you can add the extra in an image built `FROM` it; `onnxruntime` has no package for Python 3.15 yet. CI tests these steps with pip on Python 3.12.

These download steps do not run inside the container: its user cannot write to `/app`, and the image has no `curl`. Download the two files on your own machine, then mount the folder read-only:

```bash
docker run -p 127.0.0.1:8000:8000 --env-file .env \
  -v ~/llm-shield-ner:/models:ro \
  -e ENABLE_TIER3_ONNX_NER=true \
  -e ONNX_MODEL_PATH=/models/model.onnx \
  <your image with the ner extra>
```

## Usage reporting in ONNX Runtime

The proxy switches off the usage reporting of the ONNX Runtime that the local name model uses. ONNX Runtime 1.32 looks up a Microsoft telemetry host when it is imported, unless `ORT_DISABLE_TELEMETRY` is set. The proxy sets it to `1` before the import. No setting turns the reporting on: if the variable asks for it, the proxy logs a WARNING and keeps it off.

Version 1.12.0 and earlier do not set the variable. There, set `ORT_DISABLE_TELEMETRY=1` yourself.

On the [detection scorecard](../detection-scorecard.md), this model finds every labeled name and raises the share of all values caught from 89.7% to 98.8%. About one name finding in five is wrong, mostly capitalised team and system names such as `Payroll`, and each text takes far longer than with the default patterns (the scorecard gives the time it measured). Measure it on your own traffic before you rely on it. For German, French, Spanish, Italian, Dutch and Polish, see [Names in European languages](names-in-european-languages.md).

## Long texts

The model reads 512 tokens at a time, about 2,300 characters of English. A longer text is read in windows of that size. Each window repeats the last 64 tokens of the one before, so a name at the edge of one window is whole in the next.

Each window takes time. On one 16-thread laptop, with other work running, a full window took about 0.23 s and a text of 20,000 characters (10 windows) about 2.4 s. The time grows with the length of the text. The model runs on a worker thread, so other requests go on meanwhile.

`ONNX_MAX_WINDOWS_PER_TEXT` (default `64`) bounds this for each text in a request: one message, one tool result, one system prompt. On that laptop, 64 windows take about 15 s. They hold 28,608 tokens. How many characters that is depends on the text:

| Kind of text | Characters in 64 windows, about |
| :--- | ---: |
| English | 128,000 |
| Python code | 92,000 |
| Hindi | 65,000 |
| JSON | 48,000 |
| Base64 broken into lines | 34,000 |
| Chinese | 28,600 |

An unbroken run of more than 8,192 base64 characters (an image in a tool result, for example) uses no windows: only its first and last 256 characters are read, as by the entropy detector.

When a text needs more windows:

- Under `SHIELD_FAILURE_MODE=FAIL_CLOSED` (the default) the request is refused with `HTTP 413`, type `scan_budget_exceeded`, before the model runs. The message names the setting, and nothing is forwarded.
- Under `FAIL_OPEN` the names in the windows that were read are replaced, the rest of the text is forwarded without name redaction, and a WARNING is logged.

Raise the setting to accept longer texts, or lower it to bound the time one text can take. It can be set per virtual key. A key whose policy turns names off is not affected.

Reply text (`ENABLE_RESPONSE_PII_REDACTION`) is never refused. A streamed reply is scanned on the event loop, so one piece of it gets one window; a longer piece logs a WARNING.

## Several workers

The idle threads of the model sleep at once, so that the workers do not take processor time from each other. This holds however you start the workers.

On one machine (AMD Ryzen 7 5800U, 16 threads, Linux container, ONNX Runtime 1.32.0, 25 December 2026), a proxy with 4 workers and 8 clients answered 94 to 100 requests per second with sleeping threads, and 32 to 42 with busy ones. The median time of a request was 70 to 73 ms, against 157 to 200 ms. The texts are short, and the provider was a stub. The findings were the same on all 1,159 texts. The scripts, the raw results and what was not measured are in [`benchmarks/name-model-workers`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/name-model-workers/README.md).

## Idle threads

With one worker too, the idle threads of the model sleep at once. With `ONNX_ALLOW_SPINNING=true` they keep processor cores busy for a short time after each text, waiting for the next one, and then sleep. Set it for one worker with spare CPUs that mostly gets one request at a time, when the lowest latency of a lone request matters.

On one machine with 4 CPUs (28 December 2026, one worker, a stub provider), sleeping threads raised the rate for 8 clients with short texts from about 40 to 80 requests per second when the proxy was limited to 2 CPUs, and from about 85 to 100 with all 4. A lone request with all 4 CPUs got slower: by 2 to 5 ms on short texts, and by 70 to 92 ms on 16,000 characters, which took about 550 to 620 ms before. With 2 CPUs, a lone request of up to 300 characters was also slightly slower: a median of about 17 to 18 ms, against 15 to 16 ms. Other machines can differ. The scripts and the raw results are in [`benchmarks/name-model-workers/one-worker`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/name-model-workers/one-worker/README.md).

## Implementation Details & Edge Cases
* **Non-Latin Scripts:** Languages lacking standard whitespace boundaries (e.g., CJK scripts) require specific tokenizer testing. Validate your exact model and script behavior thoroughly.
* **A model that cannot be used stops the start.** With `ENABLE_TIER3_ONNX_NER=true` and `ONNX_MODEL_PATH` set, the proxy loads the model and runs it once. If the file or its `tokenizer.json` is missing, the `ner` extra is not installed, or the model does not take `input_ids` and `attention_mask`, the proxy does not start and prints one line with the cause. The `redact` and `assess --enable-tier3` commands stop with the same line.
* **A model that fails on a request.** Under `FAIL_CLOSED` the request is refused with `HTTP 503`, type `dlp_failure` (`/v1/guard/redact` answers `500`, type `redaction_error`), and nothing is forwarded. Under `FAIL_OPEN` it is forwarded with every other redaction but no name redactions, and a WARNING is logged. To stop the refusals, fix the model or set `ENABLE_TIER3_ONNX_NER=false`. Replies are never refused.
* **No fallback:** The proxy does not guess names without a model. If `ENABLE_TIER3_ONNX_NER` is on and `ONNX_MODEL_PATH` is not set, it logs a warning and does not redact names, unless `NER_PLUGIN_URL` is set.

## FAQ

**Q: Can I use my own domain-specific model for Medical records (HIPAA)?**
A: Yes. You can supply any compatible ONNX model and tokenizer via `ONNX_MODEL_PATH`. However, ensure your Hugging Face export maintains compatible input and label shapes before relying on it for regulated data. Whatever the model marks is replaced as `PERSON`, so its own types, such as a diagnosis, do not appear in the audit record or the policies.

**Q: Does enabling this break the microsecond streaming latency?**
A: Yes, adding a neural network introduces model and hardware-dependent inference latency. You should benchmark the exact ONNX file under your expected payload concurrency to establish realistic p95/p99 latency Service Level Objectives (SLOs).

## Practical Effect
Tier 3 finds names from the words around them, which fixed patterns cannot do. Names of companies and places can be replaced too, as if they were names of people. Operators must carefully select, quantize, and validate the model to balance accuracy and performance.

## Related Tests
Tests: [`tests/test_tier3_onnx_ner.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_tier3_onnx_ner.py) (the real model) and [`tests/test_name_model_reads_the_whole_text.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_name_model_reads_the_whole_text.py).
