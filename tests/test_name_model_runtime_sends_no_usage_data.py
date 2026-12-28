"""The name model's runtime (onnxruntime) has its usage reporting off before it is imported."""

import logging
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import PIIEngine

OFF = "ORT_DISABLE_TELEMETRY"
ROOT = Path(__file__).resolve().parents[1]

# A stand-in for the library. Like the real one, it reads the variable while it is imported.
RUNTIME = """
import os
AT_IMPORT = os.environ.get("ORT_DISABLE_TELEMETRY")
CALLS = []
class SessionOptions(dict):
    add_session_config_entry = dict.__setitem__
def InferenceSession(*_args, **_kwargs):
    CALLS.append("session")
    raise ValueError("a stand-in has no model")
"""
CALL = """
def disable_telemetry_events():
    CALLS.append("disabled")
"""


@pytest.fixture
def runtime(monkeypatch, tmp_path):
    """Puts the stand-in where `import onnxruntime` finds it, and names a model."""

    def install(source=RUNTIME + CALL):
        (tmp_path / "onnxruntime.py").write_text(source, encoding="utf-8")
        (tmp_path / "tokenizers.py").write_text("Tokenizer = None\n", encoding="utf-8")
        monkeypatch.syspath_prepend(str(tmp_path))

    for name in ("onnxruntime", "tokenizers"):
        monkeypatch.setitem(sys.modules, name, None)  # so that the teardown puts the real one back
        del sys.modules[name]
    monkeypatch.setenv(OFF, "")  # so that the teardown puts the old value back
    monkeypatch.delenv(OFF)
    monkeypatch.setattr(settings, "ENABLE_TIER3_ONNX_NER", True)
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", str(tmp_path / "model.onnx"))
    return install


def test_the_switch_is_set_before_the_runtime_is_imported(runtime, caplog):
    runtime()
    PIIEngine()
    library = sys.modules["onnxruntime"]
    assert library.AT_IMPORT == "1"
    assert library.CALLS == ["disabled", "session"]
    assert OFF not in caplog.text


def test_an_older_runtime_without_the_call_still_loads(runtime):
    runtime(RUNTIME)
    engine = PIIEngine()
    assert sys.modules["onnxruntime"].CALLS == ["session"]
    assert "ValueError" in engine.name_model_problem  # the stand-in's own error, not AttributeError


@pytest.mark.parametrize("value, warnings", [("0", 1), ("false", 1), ("1", 0), ("TRUE", 0), ("", 0)])
def test_an_operator_cannot_turn_it_on(runtime, monkeypatch, caplog, value, warnings):
    runtime()
    monkeypatch.setenv(OFF, value)
    with caplog.at_level(logging.WARNING):
        PIIEngine()
        PIIEngine()
    assert sys.modules["onnxruntime"].AT_IMPORT == "1"
    assert sum(OFF in record.getMessage() for record in caplog.records) == warnings


def test_nothing_changes_without_a_name_model(runtime, monkeypatch):
    runtime()
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", None)
    PIIEngine()
    assert OFF not in os.environ and "onnxruntime" not in sys.modules


def test_without_the_extra_the_start_up_problem_is_the_same(runtime, monkeypatch):
    monkeypatch.setitem(sys.modules, "onnxruntime", None)  # `import onnxruntime` raises ImportError
    assert "the `ner` extra is not installed" in PIIEngine().name_model_problem


def test_a_fresh_proxy_process_sets_it_first(runtime, tmp_path):
    """The whole application is imported, so an earlier import anywhere in it would show here."""
    runtime()
    code = "import llm_shield_proxy.api.main, sys; print('SEEN', sys.modules['onnxruntime'].AT_IMPORT)"
    env = {k: v for k, v in os.environ.items() if k != OFF}
    env.update(
        PYTHONPATH=os.pathsep.join([str(tmp_path), str(ROOT)]),
        ENABLE_TIER3_ONNX_NER="true",
        ONNX_MODEL_PATH=str(tmp_path / "model.onnx"),
    )
    done = subprocess.run(
        [sys.executable, "-c", code], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=120
    )
    assert "SEEN 1" in done.stdout, done.stderr[-2000:]


def test_the_runtime_is_imported_in_one_place():
    found = [
        path.name
        for path in (ROOT / "llm_shield_proxy").rglob("*.py")
        for _ in re.findall(
            r"^\s*(?:import|from) onnxruntime|import_module\(.onnxruntime", path.read_text("utf-8"), re.M
        )
    ]
    assert found == ["onnx_names.py"]
