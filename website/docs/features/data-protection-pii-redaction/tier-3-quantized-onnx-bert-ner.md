# Tier 3 Quantized ONNX BERT-NER

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Tier 3 Quantized ONNX BERT-NER** is the contextual layer of the redaction cascade. While Tier 1 and 2 rely on rigid structures and entropy, Tier 3 uses an operator-supplied Named Entity Recognition (NER) model to understand natural language context. This allows it to identify conversational entities like `PERSON`, `ORGANIZATION`, and `LOCATION`.

Prefer Presidio, spaCy or a model of your own? See [Bring Your Own Name Model](bring-your-own-name-model.md): set `NER_PLUGIN_URL` to a name-detection service you run, and no ONNX file is needed.

## How It Works
Tier 3 executes model inference locally within the proxy using ONNX Runtime, ensuring no data leaves the environment.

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

On macOS, use `shasum -a 256 -c -` in place of `sha256sum -c -`. Stop if either check fails. The container image does not include the `ner` extra; CI tests these steps with pip on Python 3.12.

On the [detection scorecard](../detection-scorecard.md), this model finds every labeled name and raises the share of all values caught from 88.8% to 97.9%. About one name finding in five is wrong, mostly capitalised team and system names such as `Payroll`, and each text takes far longer than with the default patterns (the scorecard gives the time it measured). Measure it on your own traffic before you rely on it.

## Implementation Details & Edge Cases
* **Non-Latin Scripts:** Languages lacking standard whitespace boundaries (e.g., CJK scripts) require specific tokenizer testing. Validate your exact model and script behavior thoroughly.
* **Strict Fallback Policy:** If `ONNX_MODEL_PATH` is missing but Tier 3 is enabled, the proxy **does not** fall back to heuristics (which historically caused catastrophic false positives). It will simply log a warning and fail to redact contextual entities.

## FAQ

**Q: Can I use my own domain-specific model for Medical records (HIPAA)?**
A: Yes. You can supply any compatible ONNX model and tokenizer via `ONNX_MODEL_PATH`. However, ensure your Hugging Face export maintains compatible input and label shapes before relying on it for regulated data.

**Q: Does enabling this break the microsecond streaming latency?**
A: Yes, adding a neural network introduces model and hardware-dependent inference latency. You should benchmark the exact ONNX file under your expected payload concurrency to establish realistic p95/p99 latency Service Level Objectives (SLOs).

## Practical Effect
Tier 3 provides semantic understanding, allowing the proxy to differentiate between a person's name and a brand name based on sentence structure. Operators must carefully select, quantize, and validate the model to balance accuracy and performance.

## Related Tests
Tests: [`tests/test_pii_engine.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_pii_engine.py).
