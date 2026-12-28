"""What the engine finds on the scorecard texts and the prose, and the comparison of two such files.

In the container: findings.py NAME.json     writes /out/NAME.json (positions and types, never text)
Anywhere:         findings.py A.json B.json  counts the texts whose findings differ

ONNX_ALLOW_SPINNING decides, as in the proxy. The entry the model session was opened with is
read back from the runtime and printed, so the output shows that the two runs differed.
"""

import json
import os
import sys

if len(sys.argv) == 3:
    first, second = (json.load(open(path, encoding="utf-8")) for path in sys.argv[1:])
    for kind in first:
        assert len(first[kind]) == len(second[kind])
        print(kind, "texts", len(first[kind]), "differing", sum(a != b for a, b in zip(first[kind], second[kind])))
    print("all texts", sum(map(len, first.values())), "identical", first == second)
    sys.exit()

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(1, "/src")
os.environ.update(ENABLE_TIER3_ONNX_NER="true", ONNX_MODEL_PATH="/model/model.onnx")
import texts  # noqa: E402

from llm_shield_proxy.engines import onnx_names  # noqa: E402

KEY = "session.intra_op.allow_spinning"
opened = []
runtime = onnx_names.import_runtime()
real = runtime.InferenceSession


def recorded(path, options=None, **rest):
    opened.append("default" if options is None else f"{KEY}={options.get_session_config_entry(KEY)}")
    return real(path, options, **rest)


runtime.InferenceSession = recorded
from llm_shield_proxy.engines.pii_engine import pii_engine  # noqa: E402

assert pii_engine._onnx_session is not None, pii_engine.name_model_problem
kinds = {"scorecard": texts.scorecard()}
kinds.update({str(size): texts.prose(size, count, "together") for size, count in ((300, 200), (4000, 50), (16000, 20))})
found = {
    kind: [[list(span) for span in pii_engine.detect_spans(text)] for text in some] for kind, some in kinds.items()
}
with open("/out/" + sys.argv[1], "w", encoding="utf-8") as file:
    json.dump(found, file)
print(sys.argv[1], "ONNX_ALLOW_SPINNING", os.environ.get("ONNX_ALLOW_SPINNING"), "session", opened)
for kind, some in found.items():
    people = sum(span[2] == "PERSON" for spans in some for span in spans)
    print(" ", kind, "texts", len(some), "spans", sum(map(len, some)), "PERSON", people)
