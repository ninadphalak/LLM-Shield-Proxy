"""Detection scorecard: recall and precision per data type, for this proxy and for others.

Usage (from the repository root)::

    python benchmarks/scorecard/scorecard.py run proxy      --out benchmarks/scorecard/results/llm-shield-proxy.json
    python benchmarks/scorecard/scorecard.py run presidio   --out benchmarks/scorecard/results/presidio.json
    python benchmarks/scorecard/scorecard.py run llm-guard  --out benchmarks/scorecard/results/llm-guard.json
    python benchmarks/scorecard/scorecard.py page   [--check]
    python benchmarks/scorecard/scorecard.py check  [--summary FILE]

`run presidio` and `run llm-guard` need those packages installed, each in its own virtual
environment; this script imports nothing from this proxy for them. `check` re-measures this
proxy and fails if any number drops below the committed result. `page` writes the docs page
from the committed results; with `--check` it fails if the page is out of date.

How a value is scored
---------------------
* A labeled value is **caught** when every letter and digit of it falls inside something the
  tool found, whatever kind the tool called it. That is the test that matters for a
  redacting proxy: anything left uncovered reaches the model. A value with some characters
  covered and some not is **partial**, and counts as missed.
* A finding is **correct** when it overlaps a labeled value. Precision is correct findings
  over all findings. Findings the test set never labels (dates, places, nationalities and
  URLs) are left out of precision, because the corpus does not mark them either way; they
  still count towards catching a value they happen to cover.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import scorecard_corpus as corpus  # noqa: E402

RESULTS = HERE / "results"
PAGE = ROOT / "website" / "docs" / "features" / "detection-scorecard.md"
SCHEMA = 1

# Order of the tools on the page.
RESULT_FILES = ["llm-shield-proxy.json", "llm-shield-proxy-name-model.json", "presidio.json", "llm-guard.json"]

# Kinds of finding the corpus never labels. Left out of precision, see the module docstring.
OUT_OF_SCOPE = frozenset({"DATE_TIME", "LOCATION", "NRP", "URL", "ORGANIZATION", "ORG", "LOC", "GPE", "DATE", "TIME"})

PII_TYPES = [t for t, (group, _) in corpus.TYPES.items() if group == "Personal data"]
SECRET_TYPES = [t for t, (group, _) in corpus.TYPES.items() if group == "Secrets"]

# What each tool calls each personal-data type. Every secret label counts as "SECRET",
# because the tools do not agree on how to divide secrets up (LLM Guard has one label).
LABELS: Dict[str, Dict[str, str]] = {
    "llm-shield-proxy": {
        "EMAIL": "EMAIL",
        "PHONE": "PHONE",
        "PERSON": "PERSON",
        "SSN": "SSN",
        "CREDIT_CARD": "CREDIT_CARD",
        "IBAN": "IBAN",
        "IP_ADDRESS": "IP_ADDRESS",
        "UK_NINO": "UK_NINO",
        "AWS_API_KEY": "SECRET",
        "GITHUB_PAT": "SECRET",
        "SLACK_TOKEN": "SECRET",
        "JWT_TOKEN": "SECRET",
        "SSH_PRIVATE_KEY": "SECRET",
        "PASSWORD": "SECRET",
        "SECRET_KEY": "SECRET",
    },
    "presidio": {
        "EMAIL_ADDRESS": "EMAIL",
        "PHONE_NUMBER": "PHONE",
        "PERSON": "PERSON",
        "US_SSN": "SSN",
        "CREDIT_CARD": "CREDIT_CARD",
        "IBAN_CODE": "IBAN",
        "IP_ADDRESS": "IP_ADDRESS",
        "UK_NINO": "UK_NINO",
    },
    "llm-guard": {
        "EMAIL_ADDRESS": "EMAIL",
        "EMAIL_ADDRESS_RE": "EMAIL",
        "PHONE_NUMBER": "PHONE",
        "PERSON": "PERSON",
        "US_SSN": "SSN",
        "US_SSN_RE": "SSN",
        "CREDIT_CARD": "CREDIT_CARD",
        "CREDIT_CARD_RE": "CREDIT_CARD",
        "IBAN_CODE": "IBAN",
        "IP_ADDRESS": "IP_ADDRESS",
        "UK_NINO": "UK_NINO",
        "SECRET": "SECRET",
    },
}

Finding = Tuple[int, int, str, float]


# --------------------------------------------------------------------------- scoring


def _significant(text: str, start: int, end: int) -> List[int]:
    return [i for i in range(start, end) if text[i].isalnum()]


def _family(tool: str) -> str:
    for family in LABELS:
        if tool.startswith(family):
            return family
    raise KeyError(tool)


def score(
    records: Sequence[corpus.Record], findings: Dict[str, List[Finding]], tool: str, min_score: float = 0.0
) -> Dict[str, Any]:
    """Recall per labeled type and precision per finding type, from stored findings."""
    labels = LABELS[_family(tool)]
    recall: Dict[str, Dict[str, int]] = {t: {"labeled": 0, "caught": 0, "partial": 0} for t in corpus.TYPES}
    precision: Dict[str, Dict[str, int]] = {t: {"found": 0, "correct": 0} for t in [*PII_TYPES, "SECRET", "OTHER"]}
    overall = {"found": 0, "correct": 0, "out_of_scope": 0}
    negatives = {"records": 0, "with_a_finding": 0}
    for record in records:
        found = [f for f in findings.get(record.id, []) if f[3] >= min_score]
        covered = set()
        for start, end, _label, _score in found:
            covered.update(range(start, end))
        for span in record.spans:
            kind = str(span["type"])
            chars = _significant(record.text, int(span["start"]), int(span["end"]))  # type: ignore[arg-type]
            hit = sum(1 for i in chars if i in covered)
            recall[kind]["labeled"] += 1
            if hit == len(chars):
                recall[kind]["caught"] += 1
            elif hit:
                recall[kind]["partial"] += 1
        gold = set()
        for span in record.spans:
            gold.update(range(int(span["start"]), int(span["end"])))  # type: ignore[arg-type]
        seen_spans = set()
        seen_typed = set()
        scored_any = False
        for start, end, label, _score in found:
            if label in OUT_OF_SCOPE:
                overall["out_of_scope"] += 1
                continue
            correct = any(i in gold for i in range(start, end))
            scored_any = True
            if (start, end) not in seen_spans:
                seen_spans.add((start, end))
                overall["found"] += 1
                overall["correct"] += int(correct)
            mapped = labels.get(label, "OTHER")
            if (start, end, mapped) not in seen_typed:
                seen_typed.add((start, end, mapped))
                precision[mapped]["found"] += 1
                precision[mapped]["correct"] += int(correct)
        if record.kind == "negative":
            negatives["records"] += 1
            negatives["with_a_finding"] += int(scored_any)
    return {"recall": recall, "precision": precision, "overall": overall, "negatives": negatives}


def rate(numerator: int, denominator: int, digits: Optional[int] = 4) -> Optional[float]:
    if denominator == 0:
        return None
    return numerator / denominator if digits is None else round(numerator / denominator, digits)


def summarize(metrics: Dict[str, Any], digits: Optional[int] = 4) -> Dict[str, Optional[float]]:
    """The headline numbers: recall per type, precision per finding type, overall.

    The result files keep them to 4 decimals. The page rounds the exact ratios (digits=None)
    once, so that 1018/1033 shows as 98.5% and not as 0.9855 rounded again to 98.6%."""
    out: Dict[str, Optional[float]] = {}
    for kind, row in metrics["recall"].items():
        out[f"recall.{kind}"] = rate(row["caught"], row["labeled"], digits)
    for kind, row in metrics["precision"].items():
        out[f"precision.{kind}"] = rate(row["correct"], row["found"], digits)
    labeled = sum(r["labeled"] for r in metrics["recall"].values())
    caught = sum(r["caught"] for r in metrics["recall"].values())
    out["recall.all"] = rate(caught, labeled, digits)
    out["precision.all"] = rate(metrics["overall"]["correct"], metrics["overall"]["found"], digits)
    return out


def _exact(variant: Dict[str, Any]) -> Dict[str, Optional[float]]:
    return summarize(variant["metrics"], digits=None)


# --------------------------------------------------------------------------- runners


def _versions(*names: str) -> Dict[str, str]:
    from importlib.metadata import PackageNotFoundError, version

    found = {}
    for name in names:
        try:
            found[name] = version(name)
        except PackageNotFoundError:
            continue
    return found


def _timed(
    records: Sequence[corpus.Record], detect: Callable[[str], List[Finding]]
) -> Tuple[Dict[str, List[Finding]], float]:
    findings: Dict[str, List[Finding]] = {}
    timings: List[float] = []
    for record in records:
        began = time.perf_counter()
        found = detect(record.text)
        timings.append((time.perf_counter() - began) * 1000)
        if found:
            findings[record.id] = sorted(set(found))
    return findings, round(statistics.median(timings), 3)


# Set when git could not say whether the checkout is a release: a shallow clone with no tags,
# say. `run proxy` refuses to write a result then, rather than label unreleased code as the
# package version (see main()).
_VERSION_UNCHECKED: set = set()


def _proxy_version() -> str:
    """The released version measured, or the commit when the code is ahead of a release.

    A result measured on main after a release must not be shown as that release, because the
    package people install can score lower than the code that was measured.
    """
    try:
        from importlib.metadata import version

        package = version("llm-shield-proxy")
    except Exception:  # pragma: no cover - an uninstalled checkout
        package = "working tree"
    import subprocess

    try:
        described = subprocess.run(
            ["git", "describe", "--tags", "--match", "v[0-9]*", "--long"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        ).stdout.strip()
    except Exception:  # no git, no tags (a shallow CI checkout) or not a checkout
        _VERSION_UNCHECKED.add(package)
        return package
    match = re.fullmatch(r"v(?P<tag>.+)-(?P<ahead>\d+)-g(?P<sha>[0-9a-f]+)", described)
    if not match:
        _VERSION_UNCHECKED.add(package)
        return package
    if match["ahead"] == "0":
        return package
    # No commit id: a squash merge gives the measured code a different one.
    return f"{match['tag']} plus unreleased changes on main"


def run_proxy(records: Sequence[corpus.Record]) -> Dict[str, Any]:
    sys.path.insert(0, str(ROOT))
    os.environ.setdefault("AUDIT_SIGNING_PRIVATE_KEY", "")
    from llm_shield_proxy.engines.pii_engine import PIIEngine

    proxy_version = _proxy_version()
    engine = PIIEngine()

    def detect(text: str) -> List[Finding]:
        return [(start, end, label, 1.0) for start, end, label, _ in engine.detect_spans(text)]

    findings, median_ms = _timed(records, detect)
    return {
        "tool": "llm-shield-proxy",
        "name": "LLM-Shield-Proxy",
        "version": proxy_version,
        "configuration": "Default settings: structured patterns and the entropy check for secrets. "
        "No name model is loaded, because none ships with the proxy.",
        "packages": {},
        "variants": [{"id": "llm-shield-proxy", "name": "LLM-Shield-Proxy (default)", "min_score": 0.0}],
        "median_ms_per_record": median_ms,
        "findings": findings,
    }


def run_presidio(records: Sequence[corpus.Record]) -> Dict[str, Any]:
    from importlib.metadata import version

    from presidio_analyzer import AnalyzerEngine

    analyzer = AnalyzerEngine()

    def detect(text: str) -> List[Finding]:
        return [
            (r.start, r.end, r.entity_type, round(float(r.score), 4)) for r in analyzer.analyze(text, language="en")
        ]

    findings, median_ms = _timed(records, detect)
    return {
        "tool": "presidio",
        "name": "Microsoft Presidio Analyzer",
        "version": version("presidio-analyzer"),
        "configuration": f"AnalyzerEngine() with its default recognizers and spaCy {version('spacy')} "
        "en_core_web_lg, English. Two readings of the same run: every finding (the engine's "
        "default threshold is 0) and findings scored 0.5 or more.",
        "packages": _versions("presidio-analyzer", "spacy", "en_core_web_lg", "phonenumbers", "tldextract"),
        "variants": [
            {"id": "presidio", "name": "Presidio (every finding)", "min_score": 0.0},
            {"id": "presidio-0.5", "name": "Presidio (score 0.5 or more)", "min_score": 0.5},
        ],
        "median_ms_per_record": median_ms,
        "findings": findings,
    }


def _replaced_ranges(original: str, sanitized: str) -> List[Tuple[int, int, str]]:
    """Where `sanitized` differs from `original`, as ranges of `original` and the new text."""
    import difflib

    ranges = []
    matcher = difflib.SequenceMatcher(a=original, b=sanitized, autojunk=False)
    for op, a0, a1, b0, b1 in matcher.get_opcodes():
        if op in ("replace", "delete") and a1 > a0:
            ranges.append((a0, a1, sanitized[b0:b1]))
    return ranges


def run_llm_guard(records: Sequence[corpus.Record]) -> Dict[str, Any]:
    from importlib.metadata import version

    from llm_guard.input_scanners import Anonymize, Secrets
    from llm_guard.vault import Vault

    anonymize = Anonymize(Vault())
    secrets = Secrets(redact_mode="all")

    def detect(text: str) -> List[Finding]:
        # The same steps Anonymize.scan and Secrets.scan take, stopped where they know the
        # positions, so nothing has to be recovered from the redacted text.
        results = anonymize._analyzer.analyze(
            text=Anonymize.remove_single_quotes(text),
            language=anonymize._language,
            entities=anonymize._entity_types,
            allow_list=anonymize._allowed_names,
            score_threshold=anonymize._threshold,
        )
        results = anonymize._remove_conflicts_and_get_text_manipulation_data(results)
        results = anonymize._merge_entities_with_whitespace_between(text, results)
        found: List[Finding] = [(r.start, r.end, r.entity_type, round(float(r.score), 4)) for r in results]
        sanitized, _valid, _risk = secrets.scan(text)
        found.extend((start, end, "SECRET", 1.0) for start, end, _new in _replaced_ranges(text, sanitized))
        return found

    findings, median_ms = _timed(records, detect)
    return {
        "tool": "llm-guard",
        "name": "LLM Guard",
        "version": version("llm-guard"),
        "configuration": "The Anonymize input scanner with its defaults (Presidio plus its default "
        "transformer name model, its own entity list and threshold) and the Secrets input scanner "
        "with its defaults (detect-secrets plugins), both run on CPU.",
        "packages": _versions("llm-guard", "presidio-analyzer", "transformers", "torch", "bc-detect-secrets", "spacy"),
        "variants": [{"id": "llm-guard", "name": "LLM Guard (default)", "min_score": 0.0}],
        "median_ms_per_record": median_ms,
        "findings": findings,
    }


# The name model the Tier 3 tests pin (.github/workflows/ci.yml): a quantized multilingual
# DistilBERT NER export. Named here so the page can say which model the row measured.
NAME_MODEL = "Xenova/distilbert-base-multilingual-cased-ner-hrl (quantized ONNX, revision c2a4dbf)"


def run_proxy_name_model(records: Sequence[corpus.Record]) -> Dict[str, Any]:
    """This proxy with its Tier 3 name model on. SCORECARD_ONNX_MODEL is the model.onnx file,
    with tokenizer.json beside it, as the Detection Scorecard workflow downloads them."""
    model = os.environ.get("SCORECARD_ONNX_MODEL")
    if not model or not Path(model).is_file():
        raise SystemExit("Set SCORECARD_ONNX_MODEL to the model.onnx file (tokenizer.json beside it).")
    # Read by the proxy's settings when the engine is imported, so set before run_proxy.
    os.environ["ENABLE_TIER3_ONNX_NER"] = "true"
    os.environ["ONNX_MODEL_PATH"] = model
    result = run_proxy(records)
    return {
        **result,
        "tool": "llm-shield-proxy-name-model",
        "configuration": "Default settings with the Tier 3 name model on (ENABLE_TIER3_ONNX_NER=true, "
        f"ONNX_MODEL_PATH set): {NAME_MODEL}. The model is not shipped with the proxy.",
        "packages": _versions("onnxruntime", "tokenizers"),
        "variants": [
            {"id": "llm-shield-proxy-name-model", "name": "LLM-Shield-Proxy (name model on)", "min_score": 0.0}
        ],
    }


RUNNERS = {
    "proxy": run_proxy,
    "proxy-name-model": run_proxy_name_model,
    "presidio": run_presidio,
    "llm-guard": run_llm_guard,
}


def build_result(raw: Dict[str, Any], records: Sequence[corpus.Record]) -> Dict[str, Any]:
    findings = {k: [tuple(f) for f in v] for k, v in raw["findings"].items()}
    for variant in raw["variants"]:
        metrics = score(records, findings, variant["id"], variant["min_score"])  # type: ignore[arg-type]
        variant["metrics"] = metrics
        variant["summary"] = summarize(metrics)
    return {
        "schema": SCHEMA,
        "corpus_version": corpus.CORPUS_VERSION,
        "corpus_sha256": corpus.corpus_sha256(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(terse=True),
            "machine": platform.machine(),
            # The machine in plain words. The page compares times only when every row names the same one.
            **({"host": os.environ["SCORECARD_HOST"]} if os.environ.get("SCORECARD_HOST") else {}),
        },
        **raw,
        "findings": {k: [list(f) for f in v] for k, v in sorted(raw["findings"].items())},
    }


def dump_result(result: Dict[str, Any]) -> str:
    """Readable JSON with one line per record's findings, so the files stay small and diffable."""
    head = json.dumps({k: v for k, v in result.items() if k != "findings"}, indent=1, sort_keys=True)
    rows = [f"  {json.dumps(k)}: {json.dumps(v)}" for k, v in sorted(result["findings"].items())]
    findings = '"findings": {\n' + ",\n".join(rows) + "\n }"
    return head[:-2] + ",\n " + findings + "\n}\n"


def middle_run(runs: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """The run whose time is in the middle, with the times of all of them. Its figures are not touched.

    LLM Guard moves a finding or two between runs, so the runs may differ by `allowed_drift`. The
    run is chosen by its time alone, never by its figures.
    """
    if len(runs) < 3 or len(runs) % 2 == 0:
        raise SystemExit("Give an odd number of runs, three or more.")
    first = runs[0]
    for run in runs[1:]:
        if any(run[key] != first[key] for key in ("tool", "version", "packages", "environment", "corpus_sha256")):
            raise SystemExit("These runs are not of the same tool, versions and machine.")
        for old, new in zip(first["variants"], run["variants"]):
            sizes = _denominators(old["metrics"])
            for key, before in old["summary"].items():
                after = new["summary"][key]
                if before != after and (
                    before is None or after is None or abs(after - before) > allowed_drift(sizes[key]) + 1e-9
                ):
                    raise SystemExit(f"These runs differ too much for one to stand for the others: {key}.")
    ordered = sorted(runs, key=lambda run: run["median_ms_per_record"])
    return {**ordered[len(ordered) // 2], "median_ms_of_each_run": [run["median_ms_per_record"] for run in runs]}


def times_note(results: Sequence[Dict[str, Any]]) -> str:
    """Where the times come from, and which of them may be compared."""
    start = "Times are in-process and are not end-to-end latency."
    hosts = {result["environment"].get("host") for result in results}
    if len(hosts) == 1 and None not in hosts:
        runs = {len(result.get("median_ms_of_each_run", [0])) for result in results}
        middle = f" Each is the middle one of {runs.pop()} runs." if len(runs) == 1 and runs != {1} else ""
        return (
            f"{start} All rows were timed on the same machine, one tool at a time: {hosts.pop()}.{middle} "
            "Your machine will give other times. Do not compare times from different machines."
        )
    return f"{start} The rows were not all timed on one machine, so do not compare their times."


def load_results() -> List[Dict[str, Any]]:
    return [json.loads((RESULTS / name).read_text()) for name in RESULT_FILES if (RESULTS / name).exists()]


# --------------------------------------------------------------------------- the page


def _pct(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def render_page(results: List[Dict[str, Any]]) -> str:
    variants = [(r, v) for r in results for v in r["variants"]]
    head = " | ".join(v["name"] for _, v in variants)
    rule = " | ".join(":---:" for _ in variants)
    lines: List[str] = []
    w = lines.append
    w("---")
    w("title: Detection scorecard")
    w(
        "description: How often LLM-Shield-Proxy, Presidio and LLM Guard catch each kind of personal data and secret, on one labeled synthetic test set."
    )
    w("---")
    w("")
    w("<!-- Generated by benchmarks/scorecard/scorecard.py page. Do not edit by hand. -->")
    w("")
    w("# Detection scorecard")
    w("")
    w(
        "This page shows how often LLM-Shield-Proxy finds each kind of personal data and secret, and how "
        "often what it finds is real. The same labeled test set was run through Microsoft Presidio and "
        "LLM Guard, so you can compare. Where another tool does better, the table says so."
    )
    w("")
    w(
        "It measures the detector alone: what share of many differently written values it finds, and how "
        "often it flags harmless text. To see whether a whole gateway kept known test values away from "
        "its provider and gave them back to the client, see the [results wall](../conformance/who-has-run-it.mdx), "
        "which pii-leak-benchmark fills. Any gateway can be measured on this same test set over HTTP "
        "with `pii-leak-benchmark detection` (version 0.9.0 or later), and a result submitted to the wall "
        "shows the figure on "
        "its card."
    )
    w("")
    labeled = sum(len(r.spans) for r in corpus.build())
    records = corpus.build()
    negatives = sum(1 for r in records if r.kind == "negative")
    w(
        f"The test set has {len(records):,} short texts written to look like prompts, logs and config files. "
        f"They hold {labeled:,} labeled values across {len(corpus.TYPES)} kinds, and {negatives} texts hold none "
        "but contain lookalikes such as order numbers, hashes and version strings. Every value is synthetic: "
        "reserved example domains, fictional phone ranges, published test card numbers and random keys. "
        "The set is built from a fixed seed by "
        "[`detection_corpus.py`](https://github.com/ninadphalak/llm-shield-proxy/blob/main/pii-leak-benchmark/pii_leak_benchmark/detection_corpus.py) in pii-leak-benchmark, "
        f"and its SHA-256 is `{corpus.CORPUS_SHA256}`."
    )
    w("")
    w("## How to read it")
    w("")
    w(
        "- **Recall** is the share of labeled values a tool covered completely. A value counts only when "
        "every letter and digit is inside something the tool found, because any part left uncovered "
        "would reach the model. Partly covered values count as missed."
    )
    w(
        "- **Precision** is the share of a tool's findings that land on a labeled value. A low number "
        "means the tool redacts text that was not sensitive, which can break the prompt."
    )
    w(
        "- Findings for kinds the test set does not label (dates, places, nationalities and URLs) are left "
        "out of precision. They still count when they happen to cover a labeled value."
    )
    w(
        "- SSNs in the set use the 900 range, which is never issued, so that no value can be a real "
        "person's. This is the convention the project's leak benchmark already uses. A detector that "
        "rejects the 900 range would score lower here than on real traffic."
    )
    w(
        "- A test set made by one project favors that project's idea of what a value looks like. These "
        "numbers say how each tool does on these formats, not on your traffic."
    )
    w("")
    w("## Recall by data type")
    w("")
    for group in ("Personal data", "Secrets"):
        w(f"### {group}")
        w("")
        w(f"| Data type | Labeled | {head} |")
        w(f"| :--- | ---: | {rule} |")
        for kind, (g, label) in corpus.TYPES.items():
            if g != group:
                continue
            n = variants[0][1]["metrics"]["recall"][kind]["labeled"] if variants else 0
            cells = " | ".join(_pct(_exact(v)[f"recall.{kind}"]) for _, v in variants)
            w(f"| {label} | {n} | {cells} |")
        w("")
        if group == "Secrets" and any(r["tool"] == "presidio" for r in results):
            w(
                "Presidio ships no recognizers for secrets. The secrets it covers here were covered by a "
                "finding of another kind, such as a place name or a driver's license number."
            )
            w("")
    w("## Precision by kind of finding")
    w("")
    w(
        "Secrets are one row, because the tools divide them up differently. LLM Guard, for example, gives "
        'every secret the same label. "Other" holds findings of kinds the test set has no row for, such as '
        "Presidio's bank and passport numbers, LLM Guard's UUIDs and this proxy's long digit runs."
    )
    w("")
    w(f"| Kind of finding | {head} |")
    w(f"| :--- | {rule} |")
    for kind in [*PII_TYPES, "SECRET", "OTHER"]:
        label = corpus.TYPES[kind][1] if kind in corpus.TYPES else {"SECRET": "Any secret", "OTHER": "Other"}[kind]
        cells = []
        for _, v in variants:
            row = v["metrics"]["precision"][kind]
            cells.append(
                "none found"
                if row["found"] == 0
                else f"{_pct(_exact(v)[f'precision.{kind}'])} ({row['correct']}/{row['found']})"
            )
        w(f"| {label} | {' | '.join(cells)} |")
    w("")
    w("## Totals")
    w("")
    w(f"| | {head} |")
    w(f"| :--- | {rule} |")
    w(f"| Recall, all values | {' | '.join(_pct(_exact(v)['recall.all']) for _, v in variants)} |")
    w(f"| Precision, all findings | {' | '.join(_pct(_exact(v)['precision.all']) for _, v in variants)} |")
    w(
        f"| Clean texts with a finding | {' | '.join(str(v['metrics']['negatives']['with_a_finding']) + ' of ' + str(v['metrics']['negatives']['records']) for _, v in variants)} |"
    )
    w(f"| Median time per text | {' | '.join(str(r['median_ms_per_record']) + ' ms' for r, _ in variants)} |")
    w("")
    w(times_note(results))
    w("")
    w("## What was run")
    w("")
    for r in results:
        env = r["environment"]
        note = ""
        if "unreleased" in str(r["version"]):
            note = (
                " These figures include changes on the main branch that are not in a release yet, "
                "so the latest released package can score lower."
            )
        w(f"- **{r['name']} {r['version']}.** {r['configuration']} Python {env['python']} on {env['platform']}.{note}")
    w("")
    w("## What this shows")
    w("")
    for line in conclusions(results):
        w(f"- {line}")
    w("")
    w("## How it is checked")
    w("")
    w(
        "Every pull request regenerates the test set, checks it against the hash above, and re-measures "
        "this proxy. The build fails if any recall or precision figure for the proxy drops below the "
        "committed result. The Presidio and LLM Guard rows are frozen results: rerun them with the "
        "commands in "
        "[`benchmarks/scorecard/README.md`](https://github.com/ninadphalak/llm-shield-proxy/blob/main/benchmarks/scorecard/README.md), "
        "or from the Detection scorecard workflow, which runs them on demand."
    )
    w("")
    return "\n".join(lines)


def conclusions(results: List[Dict[str, Any]]) -> List[str]:
    """Plain statements generated from the numbers, so the page cannot drift from them."""
    by_id = {v["id"]: _exact(v) for r in results for v in r["variants"]}
    proxy = by_id.get("llm-shield-proxy")
    if proxy is None:
        return []
    others = {k: v for k, v in by_id.items() if not k.startswith("llm-shield-proxy")}
    names = {v["id"]: v["name"] for r in results for v in r["variants"]}
    out = []
    behind = []
    ahead = []
    for kind, (_, label) in corpus.TYPES.items():
        mine = proxy[f"recall.{kind}"] or 0.0
        best_id = max(others, key=lambda k: others[k][f"recall.{kind}"] or 0.0) if others else None
        if best_id is None:
            continue
        best = others[best_id][f"recall.{kind}"] or 0.0
        if best > mine + 0.05:
            behind.append(f"{label} ({names[best_id]} {_pct(best)}, this proxy {_pct(mine)})")
        elif mine > best + 0.05:
            ahead.append(label)
    if behind:
        out.append("Other tools catch more of: " + "; ".join(behind) + ".")
    if ahead:
        out.append("This proxy catches more of: " + ", ".join(ahead) + ".")
    clean = {v["id"]: v["metrics"]["negatives"] for r in results for v in r["variants"]}
    mine_clean = clean["llm-shield-proxy"]["with_a_finding"]
    if all(mine_clean > c["with_a_finding"] for k, c in clean.items() if not k.startswith("llm-shield-proxy")):
        out.append(
            f"This proxy flags something in more of the clean texts than any other tool here "
            f"({mine_clean} of {clean['llm-shield-proxy']['records']}), so it redacts more text that was not sensitive."
        )
    if (proxy["recall.PERSON"] or 0.0) == 0.0:
        out.append(
            "This proxy finds no names by default, because no name model ships with it. "
            "See [Limitations](../limitations.md)."
        )
    named = by_id.get("llm-shield-proxy-name-model")
    if named is not None:
        named_clean = clean["llm-shield-proxy-name-model"]
        out.append(
            f"With the name model on, this proxy finds {_pct(named['recall.PERSON'])} of names and "
            f"{_pct(named['recall.all'])} of all values, and flags something in "
            f"{named_clean['with_a_finding']} of {named_clean['records']} clean texts."
        )
    return out


# --------------------------------------------------------------------------- the CI check


def check(summary_path: Optional[str]) -> int:
    records = corpus.build()
    problems: List[str] = []
    if corpus.corpus_sha256() != corpus.CORPUS_SHA256:
        problems.append(
            f"The test set changed: its SHA-256 is {corpus.corpus_sha256()}, not {corpus.CORPUS_SHA256}. "
            "Update CORPUS_SHA256 and rerun every tool in results/."
        )
    committed = json.loads((RESULTS / "llm-shield-proxy.json").read_text())
    fresh = build_result(run_proxy(records), records)
    old, new = committed["variants"][0]["summary"], fresh["variants"][0]["summary"]
    rows = []
    improved = []
    for key in sorted(old):
        before, after = old[key], new.get(key)
        rows.append(f"| `{key}` | {_pct(before)} | {_pct(after)} |")
        if before is None or after is None:
            if before != after and before is not None:
                problems.append(f"{key}: was {_pct(before)}, now nothing to measure")
            continue
        if after < before - 1e-9:
            problems.append(f"{key} dropped from {_pct(before)} to {_pct(after)}")
        elif after > before + 1e-9:
            improved.append(key)
    report = ["## Detection scorecard", "", "| Figure | Committed | This build |", "| :--- | ---: | ---: |", *rows, ""]
    if improved:
        report.append(
            "Improved: " + ", ".join(improved) + ". Refresh the committed result with "
            "`python benchmarks/scorecard/scorecard.py run proxy --out benchmarks/scorecard/results/llm-shield-proxy.json` "
            "and `python benchmarks/scorecard/scorecard.py page`."
        )
    if problems:
        report.append("**Failed:** " + "; ".join(problems))
    text = "\n".join(report) + "\n"
    print(text)
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(text)
    return 1 if problems else 0


def _denominators(metrics: Dict[str, Any]) -> Dict[str, int]:
    """How many values or findings each headline figure is a share of."""
    out = {f"recall.{k}": row["labeled"] for k, row in metrics["recall"].items()}
    out.update({f"precision.{k}": row["found"] for k, row in metrics["precision"].items()})
    out["recall.all"] = sum(row["labeled"] for row in metrics["recall"].values())
    out["precision.all"] = metrics["overall"]["found"]
    return out


def allowed_drift(denominator: int, points: float = 0.01, values: int = 2) -> float:
    """How far a figure may move between two runs of a model-based tool before it counts.

    The larger of `points` (one percentage point) and `values` values out of `denominator`.
    Model inference on another CPU can flip a borderline score, and on a data type with 68
    labeled values one flipped value alone moves recall by 1.5 points.
    """
    return max(points, values / denominator) if denominator else points


def compare(fresh_path: str, summary_path: Optional[str]) -> int:
    """Compare a fresh run of another tool with its committed result.

    Figures may differ by up to `allowed_drift` before this fails.
    """
    fresh = json.loads(Path(fresh_path).read_text())
    committed_path = RESULTS / Path(fresh_path).name
    lines = [f"## Detection scorecard: {fresh['name']} {fresh['version']}", ""]
    problems: List[str] = []
    if fresh["corpus_sha256"] != corpus.CORPUS_SHA256:
        problems.append("the fresh run used a different test set")
    if not committed_path.exists():
        problems.append(f"there is no committed {committed_path.name}; the artifact holds the fresh one")
        committed = None
    else:
        committed = json.loads(committed_path.read_text())
    if committed is None or [v["metrics"] for v in committed["variants"]] != [
        v["metrics"] for v in fresh["variants"]
    ]:
        # Also in the log, for whoever cannot download the artifact, whenever any count moved,
        # even within the drift allowed. The file holds positions only, never a test value.
        # Decode with: base64 -d | gunzip
        import base64
        import gzip

        packed = base64.b64encode(gzip.compress(Path(fresh_path).read_bytes(), mtime=0)).decode()
        print(f"FRESH RESULT {committed_path.name} (gzip, base64): {packed}")
    lines += ["| Figure | Committed | This run |", "| :--- | ---: | ---: |"]
    for index, variant in enumerate(fresh["variants"]):
        old = committed["variants"][index]["summary"] if committed else {}
        sizes = _denominators(variant["metrics"])
        old_sizes = _denominators(committed["variants"][index]["metrics"]) if committed else {}
        for key, after in sorted(variant["summary"].items()):
            before = old.get(key)
            lines.append(f"| `{variant['id']}` `{key}` | {_pct(before)} | {_pct(after)} |")
            if committed is None:
                continue
            drift = allowed_drift(old_sizes.get(key) or sizes.get(key, 0))
            if (before is None) != (after is None) or (
                before is not None and after is not None and abs(after - before) > drift + 1e-9
            ):
                problems.append(f"{variant['id']} {key}: committed {_pct(before)}, this run {_pct(after)}")
    if committed and committed.get("version") != fresh.get("version"):
        lines.append(f"\nVersion changed: committed {committed.get('version')}, this run {fresh.get('version')}.")
    if problems:
        lines.append("\n**Differs from the committed result:** " + "; ".join(problems))
    text = "\n".join(lines) + "\n"
    print(text)
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(text)
    return 1 if problems else 0


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="measure one tool and write its result file")
    run.add_argument("tool", choices=sorted(RUNNERS))
    run.add_argument("--out", required=True)
    middle = sub.add_parser("middle", help="keep the run with the middle time of three or more")
    middle.add_argument("runs", nargs="+")
    middle.add_argument("--out", required=True)
    page = sub.add_parser("page", help="write the docs page from the committed results")
    page.add_argument("--check", action="store_true", help="fail if the page is out of date")
    chk = sub.add_parser("check", help="re-measure this proxy and fail on any drop")
    chk.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY"))
    cmp_ = sub.add_parser("compare", help="compare a fresh result file with the committed one")
    cmp_.add_argument("fresh")
    cmp_.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY"))
    sub.add_parser("corpus", help="print the test set as JSON lines")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "corpus":
        sys.stdout.write(corpus.corpus_jsonl())
        return 0
    if args.command == "run":
        records = corpus.build()
        result = build_result(RUNNERS[args.tool](records), records)
        if args.tool.startswith("proxy") and _VERSION_UNCHECKED:
            print(
                "git describe found no release tag, so this run cannot say whether the checkout is "
                "a release or has unreleased changes. Fetch the tags (git fetch --tags) and run again.",
                file=sys.stderr,
            )
            return 2
        Path(args.out).write_text(dump_result(result))
        for variant in result["variants"]:
            print(variant["name"], json.dumps(variant["summary"], indent=1))
        return 0
    if args.command == "middle":
        kept = middle_run([json.loads(Path(path).read_text()) for path in args.runs])
        Path(args.out).write_text(dump_result(kept))
        print(kept["name"], kept["median_ms_per_record"], "ms, middle of", kept["median_ms_of_each_run"])
        return 0
    if args.command == "page":
        text = render_page(load_results())
        if args.check:
            if not PAGE.exists() or PAGE.read_text() != text:
                print(f"{PAGE.relative_to(ROOT)} is out of date. Run: python benchmarks/scorecard/scorecard.py page")
                return 1
            return 0
        PAGE.write_text(text)
        return 0
    if args.command == "compare":
        return compare(args.fresh, args.summary)
    return check(args.summary)


if __name__ == "__main__":
    sys.exit(main())
