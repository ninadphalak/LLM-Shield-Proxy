"""The idle threads of the local name model sleep at once, unless ONNX_ALLOW_SPINNING is true."""

import sys
import types

import pytest

from llm_shield_proxy.api import cli
from llm_shield_proxy.core.config import Settings, settings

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


@pytest.mark.parametrize("workers", ["1", "4"])
@pytest.mark.parametrize("setting,entries", [(None, NO_SPINNING), (False, NO_SPINNING), (True, None)])
def test_the_threads_spin_only_when_the_setting_says_so(monkeypatch, tmp_path, workers, setting, entries):
    monkeypatch.setattr(settings, "ONNX_ALLOW_SPINNING", setting)
    given = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda *_a, **_k: given.append(_config_entries(monkeypatch, tmp_path)))
    monkeypatch.setattr(settings, "STARTUP_URL_CHECK", "warn")
    monkeypatch.setattr(sys, "argv", ["llm-shield-proxy", "--workers", workers])
    cli.main()
    assert given == [entries]


def test_the_setting_is_unset_by_default():
    assert Settings.model_fields["ONNX_ALLOW_SPINNING"].default is None
