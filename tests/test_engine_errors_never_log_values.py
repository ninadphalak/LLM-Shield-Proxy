"""An error raised while the detector engine reads request text is logged by type only.

An exception from a decoder, a tokenizer or a model can quote the text it was given. The
engine log lines name the exception class and never its message or traceback.
"""

from __future__ import annotations

import asyncio
import logging
import sys
import types

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import NameModelFailed, PIIEngine
from llm_shield_proxy.engines.vault import VaultStore

PLANTED = "123-45-6789"


def _everything_logged(caplog) -> str:
    parts = []
    for record in caplog.records:
        parts.append(record.getMessage())
        parts.append(repr(record.args))
        parts.append(str(record.msg))
        if record.exc_info:
            parts.append(logging.Formatter().formatException(record.exc_info))
        if record.exc_text:
            parts.append(record.exc_text)
    return "\n".join(parts)


def test_onnx_inference_error_logs_type_only(monkeypatch, caplog):
    # The inference block starts with "import numpy". A CI install has no numpy, so the
    # test supplies a stand-in: the error under test must come from the tokenizer.
    monkeypatch.setitem(sys.modules, "numpy", types.ModuleType("numpy"))
    calls = []

    class _Tokenizer:
        def encode(self, text):
            calls.append(text)
            raise ValueError(f"cannot encode {text!r} ({PLANTED})")

    engine = PIIEngine(enable_tier2=False, enable_tier3=True)
    engine._onnx_session = object()
    engine._tokenizer = _Tokenizer()
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    with pytest.raises(NameModelFailed) as refused:
        engine.detect_spans(f"my number is {PLANTED}")
    assert str(refused.value) == "ValueError"
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    engine.detect_spans(f"my number is {PLANTED}")
    assert calls, "the Tier 3 inference path was not reached: the tokenizer was never called"
    logged = _everything_logged(caplog)
    assert "Tier 3 ONNX inference failed" in logged
    assert "ValueError" in logged
    assert PLANTED not in logged


def test_vault_eviction_sweep_error_logs_type_only(monkeypatch, caplog):
    manager = VaultStore()

    calls = []

    def _boom():
        calls.append(1)
        raise KeyError(f"session {PLANTED}")

    monkeypatch.setattr(manager, "_evict_expired", _boom)
    caplog.set_level(logging.DEBUG)

    async def _run():
        stop = asyncio.Event()
        task = asyncio.create_task(manager.run_eviction_loop(0.01, stop))
        await asyncio.sleep(0.05)
        stop.set()
        await task

    asyncio.run(_run())
    assert calls, "the eviction sweep was never run"
    logged = _everything_logged(caplog)
    assert "eviction sweep failed" in logged
    assert "KeyError" in logged
    assert PLANTED not in logged
