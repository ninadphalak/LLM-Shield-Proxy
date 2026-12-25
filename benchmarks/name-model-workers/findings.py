"""What the engine finds on the scorecard test set, and the comparison of two such files.

In the container: findings.py NAME.json     writes /out/NAME.json (positions and types, never text)
Anywhere:         findings.py A.json B.json  counts the texts whose findings differ
"""

import json
import os
import sys

if len(sys.argv) == 3:
    first, second = (json.load(open(path, encoding="utf-8")) for path in sys.argv[1:])
    assert len(first) == len(second)
    print("texts", len(first), len(second), "differing", sum(a != b for a, b in zip(first, second)))
    sys.exit()

sys.path[:0] = ["/src/benchmarks/scorecard", "/src"]
os.environ.update(ENABLE_TIER3_ONNX_NER="true", ONNX_MODEL_PATH="/model/model.onnx", ONNX_MAX_WINDOWS_PER_TEXT="64")
import scorecard_corpus  # noqa: E402

from llm_shield_proxy.engines import onnx_names  # noqa: E402

entries = []  # the spinning entry each model session was created with; stays empty before the change
if hasattr(onnx_names, "open_session"):
    runtime = onnx_names.import_runtime()
    real = runtime.InferenceSession

    def recorded(path, options=None, **rest):
        entries.append(options is not None and options.get_session_config_entry("session.intra_op.allow_spinning"))
        return real(path, options, **rest)

    runtime.InferenceSession = recorded
from llm_shield_proxy.engines.pii_engine import pii_engine  # noqa: E402

assert pii_engine._onnx_session is not None, pii_engine.name_model_problem
found = [[list(span) for span in pii_engine.detect_spans(record.text)] for record in scorecard_corpus.build()]
with open("/out/" + sys.argv[1], "w", encoding="utf-8") as file:
    json.dump(found, file)
people = sum(span[2] == "PERSON" for spans in found for span in spans)
print(sys.argv[1], "texts", len(found), "spans", sum(map(len, found)), "PERSON", people, "session spinning entry", entries)
