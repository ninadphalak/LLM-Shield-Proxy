# Detection scorecard

Recall and precision per data type for LLM-Shield-Proxy, Microsoft Presidio and LLM Guard,
measured on one labeled, synthetic test set. The published page is
[`website/docs/features/detection-scorecard.md`](../../website/docs/features/detection-scorecard.md);
it is generated from the result files here and must not be edited by hand.

| File | What it is |
| :--- | :--- |
| `scorecard_corpus.py` | The test set, re-exported from `pii-leak-benchmark/pii_leak_benchmark/detection_corpus.py`, which builds it from a fixed seed. `CORPUS_SHA256` freezes it. |
| `scorecard.py` | Runs a tool, scores it, writes the page, and checks the proxy in CI. |
| `results/*.json` | One file per tool: versions, settings, every finding by position, and the figures. |

## The test set

Every value is made up: reserved example domains, the phone ranges set aside for fiction,
SSNs from the never-issued 900 range, published test card numbers and example IBANs,
documentation IP ranges, and random keys in each vendor's format. The records are built at
run time rather than checked in, so the repository holds no secret-shaped strings for secret
scanners to flag. Print them with:

```bash
python benchmarks/scorecard/scorecard.py corpus > corpus.jsonl
```

Result files store findings as positions only, never as the matched text.

## How a value is scored

- **Caught:** every letter and digit of the labeled value is inside some finding, of any kind.
  A value only partly covered counts as missed, because the rest reaches the model.
- **Correct finding:** a finding that overlaps a labeled value. Precision is correct findings
  over all findings, with duplicate positions counted once.
- Findings of kinds the set never labels (`DATE_TIME`, `LOCATION`, `NRP`, `URL` and the like)
  are left out of precision. They still count when they cover a labeled value.

## Reproduce a row

Each tool runs in its own virtual environment. Only the proxy row needs this repository's
dependencies.

```bash
# This proxy
pip install -r requirements.txt && pip install -e .
python benchmarks/scorecard/scorecard.py run proxy --out benchmarks/scorecard/results/llm-shield-proxy.json

# This proxy with its name model on: the Tier 3 model the tests pin (see ci.yml), with
# `pip install -e ".[ner]"`. SCORECARD_ONNX_MODEL is model.onnx, with tokenizer.json beside it.
SCORECARD_ONNX_MODEL=/path/to/model.onnx \
  python benchmarks/scorecard/scorecard.py run proxy-name-model --out benchmarks/scorecard/results/llm-shield-proxy-name-model.json

# Presidio
python -m venv /tmp/presidio && /tmp/presidio/bin/pip install presidio-analyzer==2.2.366 spacy==3.8.21
/tmp/presidio/bin/python -m spacy download en_core_web_lg
/tmp/presidio/bin/python benchmarks/scorecard/scorecard.py run presidio --out benchmarks/scorecard/results/presidio.json

# LLM Guard (Python 3.9 to 3.12; downloads its name model from Hugging Face on first use)
python3.11 -m venv /tmp/llm-guard
/tmp/llm-guard/bin/pip install torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu
/tmp/llm-guard/bin/pip install llm-guard==0.3.16
/tmp/llm-guard/bin/python benchmarks/scorecard/scorecard.py run llm-guard --out benchmarks/scorecard/results/llm-guard.json

# Then regenerate the page
python benchmarks/scorecard/scorecard.py page
```

The Detection Scorecard workflow (`.github/workflows/scorecard.yml`) reruns Presidio and LLM
Guard whenever this directory changes, every Monday and on demand. It compares each fresh
run with the committed file and uploads the fresh file as an artifact. Model inference on
another CPU can flip a borderline score, so each figure may move by one percentage point or by
two values, whichever is more. On a data type with 68 labeled values, one flipped value moves
recall by 1.5 points.

## Times

Times from different machines must not be compared. To refresh the time row, run every tool on one
machine, one tool at a time, with nothing else heavy running, and three times each. Set
`SCORECARD_HOST` to the machine in plain words. Then keep the run with the middle time:

```bash
export SCORECARD_HOST="a laptop with an AMD Ryzen 7 5800U"
python benchmarks/scorecard/scorecard.py run presidio --out run1.json   # and run2.json, run3.json
python benchmarks/scorecard/scorecard.py middle run1.json run2.json run3.json \
  --out benchmarks/scorecard/results/presidio.json
```

The page says the times can be compared only when every result file names the same machine. If you
refresh one row on another machine, the page says that they cannot.

## Measured on unreleased code

When the proxy is measured on a commit after its last release, its result and the page say
"plus unreleased changes on main", because the package people install can score lower. After a
release, rerun the proxy row from the release commit so the page names that version.

## When the proxy changes

`tests/test_detection_scorecard.py` and the workflow's proxy job re-measure the proxy on every
pull request and fail if any figure drops below `results/llm-shield-proxy.json`. If your change
improves a figure, the check passes and the job summary says so; refresh the committed result
and the page in the same pull request so the published numbers stay current. If a drop is
intended, refresh them too and explain the trade in the pull request.

## Changing the test set

The set lives in the `pii-leak-benchmark` package, because `pii-leak-benchmark detection` sends
the same texts through any gateway over HTTP. Any change that alters one byte of the generated
set changes its hash. Update `CORPUS_SHA256`,
rerun all three tools, and regenerate the page in the same commit. Comparing figures across two
test sets means nothing, so the tests refuse a result file measured on a different one.
