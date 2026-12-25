"""With several worker processes, the idle threads of the local name model do not spin."""

import os
import sys
import types

import pytest

from llm_shield_proxy.api import cli
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import onnx_names

NO_SPINNING = {"session.intra_op.allow_spinning": "0"}


def _config_entries(monkeypatch, tmp_path):
    """Load the engine on a stand-in runtime: the entries its session was given, None for no options at all."""
    from llm_shield_proxy.engines.pii_engine import PIIEngine

    given = []

    class SessionOptions(dict):
        add_session_config_entry = dict.__setitem__

    def session(_path, options=None, providers=None):
        assert providers == ["CPUExecutionProvider"]
        given.append(options)
        raise ValueError("a stand-in has no model")

    runtime = types.SimpleNamespace(InferenceSession=session, SessionOptions=SessionOptions)
    monkeypatch.setitem(sys.modules, "onnxruntime", runtime)
    monkeypatch.setitem(sys.modules, "tokenizers", types.SimpleNamespace(Tokenizer=None))
    monkeypatch.setattr(settings, "ENABLE_TIER3_ONNX_NER", True)
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", str(tmp_path / "model.onnx"))
    PIIEngine()
    assert len(given) == 1
    return given[0]


@pytest.mark.parametrize(
    "workers,setting,entries",
    [
        (None, None, None),  # not started by the command, as `uvicorn llm_shield_proxy.api.main:app`
        ("1", None, None),
        ("2", None, NO_SPINNING),
        ("4", True, None),
        ("1", False, NO_SPINNING),
    ],
)
def test_the_threads_spin_only_with_one_worker_unless_the_setting_says_otherwise(
    monkeypatch, tmp_path, workers, setting, entries
):
    monkeypatch.delenv(onnx_names.WORKER_PROCESSES, raising=False)
    if workers:
        monkeypatch.setenv(onnx_names.WORKER_PROCESSES, workers)
    monkeypatch.setattr(settings, "ONNX_ALLOW_SPINNING", setting)
    assert _config_entries(monkeypatch, tmp_path) == entries


@pytest.mark.parametrize(
    "setting,argv,workers",
    [(1, [], "1"), (3, [], "3"), (1, ["--workers", "4"], "4"), (4, ["--workers", "1"], "1"), (4, ["--reload"], "1")],
)
def test_the_command_tells_the_workers_how_many_there_are(monkeypatch, setting, argv, workers):
    seen = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda *_a, **_k: seen.append(os.environ.get(onnx_names.WORKER_PROCESSES)))
    monkeypatch.setattr(settings, "STARTUP_URL_CHECK", "warn")
    monkeypatch.setattr(settings, "WORKERS", setting)
    monkeypatch.setattr(sys, "argv", ["llm-shield-proxy", *argv])
    cli.main()
    assert seen == [workers]
    assert onnx_names.WORKER_PROCESSES not in os.environ
