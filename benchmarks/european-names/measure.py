"""How many names the proxy finds in seven languages with its local name model, and what it replaces by mistake.

From the repository root, with `pip install -e ".[ner]"` and the model of the Tier 3 page::

    python benchmarks/european-names/measure.py --model ~/llm-shield-ner/model.onnx --out results.json
    python benchmarks/european-names/measure.py --tables benchmarks/european-names/results/name-model.json

A name is **found** when every letter of it is inside something the proxy replaces. It is found
**in part** when some letters are, and **missed** when none is. In both other cases the provider
receives letters of the name.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1])]

import corpus  # noqa: E402


def _overlaps(span: Any, spans: Any) -> bool:
    return any(span[0] < end and start < span[1] for start, end in spans)


def _ordinary(text: corpus.Text, spans: List[Any]) -> List[str]:
    """What was replaced that is no part of a name, an organisation or a place."""
    marked = {at for start, end in text.names + text.others for at in range(start, end)}
    pieces = ["".join(text.text[at] for at in range(start, end) if at not in marked) for start, end in spans]
    return [piece.strip() for piece in pieces if any(map(str.isalnum, piece))]


def score(texts: List[corpus.Text], findings: Dict[str, List[List[Any]]]) -> Dict[str, Any]:
    """Counts by language, from the findings [start, end, type] of each text."""
    result: Dict[str, Any] = {}
    for language in corpus.LANGUAGES:
        kinds = {kind: Counter({"names": 0, "found": 0, "in part": 0, "missed": 0}) for kind in corpus.KINDS}
        clean = Counter({"texts": 0, "texts with an ordinary word replaced": 0,
                         "organisations and places": 0, "organisations and places replaced": 0})  # fmt: skip
        with_mistake = 0
        beside: List[str] = []
        mistakes: List[str] = []
        for text in texts:
            if text.language != language:
                continue
            spans = [(start, end) for start, end, _ in findings[text.id]]
            covered = {at for start, end in spans for at in range(start, end)}
            wrong = _ordinary(text, spans)
            if text.kind == "none":
                clean["texts"] += 1
                clean["texts with an ordinary word replaced"] += bool(wrong)
                clean["organisations and places"] += len(text.others)
                clean["organisations and places replaced"] += sum(_overlaps(other, spans) for other in text.others)
                mistakes += wrong
                continue
            beside += wrong
            with_mistake += bool(wrong)
            for start, end in text.names:
                letters = [at for at in range(start, end) if text.text[at].isalnum()]
                hit = sum(at in covered for at in letters)
                kinds[text.kind]["names"] += 1
                kinds[text.kind]["found" if hit == len(letters) else "in part" if hit else "missed"] += 1
        result[language] = {
            "all": {key: sum(counts[key] for counts in kinds.values()) for key in ("names", "found", "in part", "missed")},
            "kinds": {kind: dict(counts) for kind, counts in kinds.items()},
            "texts with a name where an ordinary word is replaced too": with_mistake,
            "without names": dict(clean),
            "ordinary words replaced in texts without names": mistakes,
            "ordinary words replaced beside a name": beside,
        }
    return result


def measure(model: Path) -> Dict[str, Any]:
    # Read by the proxy's settings when the engine is imported.
    os.environ.update(ENABLE_TIER3_ONNX_NER="true", ONNX_MODEL_PATH=str(model), AUDIT_SIGNING_PRIVATE_KEY="")
    from importlib.metadata import version

    from llm_shield_proxy.engines.pii_engine import PIIEngine

    engine = PIIEngine()
    if not engine.name_redaction_active:
        raise SystemExit("The name model is not on.")
    texts = corpus.texts()
    findings = {t.id: [[start, end, kind] for start, end, kind, _ in engine.detect_spans(t.text)] for t in texts}
    return {
        "corpus_version": corpus.CORPUS_VERSION,
        "corpus_sha256": corpus.sha256(),
        "proxy": version("llm-shield-proxy"),
        "python": platform.python_version(),
        "packages": {name: version(name) for name in ("onnxruntime", "tokenizers")},
        "model_sha256": hashlib.sha256(model.read_bytes()).hexdigest(),
        "scores": score(texts, findings),
        "findings": findings,
    }


def _share(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "none"


def tables(result: Dict[str, Any]) -> str:
    """The tables of the docs page."""
    names = corpus.LANGUAGES
    rows = ["| Language | Names | Found whole | Found in part | Missed |", "| :--- | ---: | ---: | ---: | ---: |"]
    for language, scores in result["scores"].items():
        a = scores["all"]
        rows.append(
            f"| {names[language]} | {a['names']} | {a['found']} ({_share(a['found'], a['names'])}) | {a['in part']} | {a['missed']} |"
        )
    rows += ["", "| Found whole | " + " | ".join(names.values()) + " |", "| :--- |" + " ---: |" * len(names)]
    for kind, title in corpus.KINDS.items():
        cells = [scores["kinds"][kind] for scores in result["scores"].values()]
        rows.append(f"| {title} | " + " | ".join(f"{c['found']} of {c['names']}" for c in cells) + " |")
    rows += [
        "",
        "| Language | Texts without a name: ordinary word replaced | Texts with a name: ordinary word replaced too "
        "| Companies and places replaced |",
        "| :--- | ---: | ---: | ---: |",
    ]
    for language, scores in result["scores"].items():
        c = scores["without names"]
        rows.append(
            f"| {names[language]} | {c['texts with an ordinary word replaced']} of {c['texts']} | "
            f"{scores['texts with a name where an ordinary word is replaced too']} of {scores['all']['names']} | "
            f"{c['organisations and places replaced']} of {c['organisations and places']} |"
        )
    return "\n".join(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", type=Path, help="model.onnx, with tokenizer.json beside it")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--tables", type=Path, help="print the tables of a result file")
    args = parser.parse_args()
    if args.tables:
        print(tables(json.loads(args.tables.read_text(encoding="utf-8"))))
        return
    if not args.model or not args.out:
        parser.error("--model and --out are needed")
    result = measure(args.model.expanduser())
    head = json.dumps({k: v for k, v in result.items() if k != "findings"}, indent=1, ensure_ascii=False)
    lines = ",\n".join(f"  {json.dumps(k)}: {json.dumps(v)}" for k, v in result["findings"].items())
    args.out.write_text(f'{head[:-2]},\n "findings": {{\n{lines}\n }}\n}}\n', encoding="utf-8")
    print(tables(result))


if __name__ == "__main__":
    main()
