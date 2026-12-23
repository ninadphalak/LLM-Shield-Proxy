import hashlib
import hmac
import json
import logging
import tracemalloc
from collections.abc import AsyncGenerator

import pytest

from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.observability.audit import audit_logger
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream


class LogCaptureHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record.getMessage())


@pytest.fixture
def capture_audit_logs():
    handler = LogCaptureHandler()
    audit_logger.addHandler(handler)
    yield handler
    audit_logger.removeHandler(handler)


async def generate_mock_stream(num_chunks: int) -> AsyncGenerator[bytes, None]:
    for i in range(num_chunks):
        data = {"choices": [{"delta": {"content": f" chunk_{i}"}}]}
        yield f"data: {json.dumps(data)}\n\n".encode("utf-8")
    yield b"data: [DONE]\n\n"


@pytest.mark.asyncio
async def test_stream_digest_receipt_log_and_signature(capture_audit_logs, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", "test-shield-key")
    vault = Vault(session_id="test_session_123")
    stream = generate_mock_stream(10)

    # Consume stream
    chunks = []
    async for chunk in rehydrate_sse_stream(stream, vault):
        chunks.append(chunk)

    assert len(capture_audit_logs.records) > 0
    # Find the stream digest receipt.
    receipt = None
    for record in capture_audit_logs.records:
        try:
            data = json.loads(record)
            if data.get("event") == "stream_digest_receipt":
                receipt = data
                break
        except json.JSONDecodeError:
            pass

    assert receipt is not None
    assert receipt["session_id"] == "test_session_123"
    assert receipt["total_chunks_processed"] > 0
    assert len(receipt["stream_digest_sha256"]) == 64
    assert "proof_of_non_egress" not in receipt
    assert "merkle_root" not in receipt

    # Signature Verification
    signature = receipt.pop("signature")
    key_str = getattr(settings, "SHIELD_ENCRYPTION_KEY", None)
    key = key_str.encode("utf-8")

    payload_bytes = jsonio.dumps(receipt, sort_keys=True)
    expected_sig = hmac.new(key, payload_bytes, hashlib.sha256).hexdigest()

    assert hmac.compare_digest(signature, expected_sig)


@pytest.mark.asyncio
async def test_stream_digest_receipt_memory_footprint(monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", "test-shield-key")
    vault = Vault(session_id="test_session_mem")
    num_chunks = 100000
    stream = generate_mock_stream(num_chunks)

    tracemalloc.start()

    # Consume stream (avoid keeping chunks in memory to isolate generator memory)
    async for _ in rehydrate_sse_stream(stream, vault):
        pass

    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    peak_mb = peak / (1024 * 1024)
    print(f"\nPeak memory during 100k chunks: {peak_mb:.2f} MB")

    # Target < 25MB for pure generator + hash footprint.
    assert peak < 25 * 1024 * 1024, f"Peak memory exceeded 25MB limit: {peak_mb:.2f} MB"


@pytest.mark.asyncio
async def test_unkeyed_stream_finishes_without_a_receipt(capture_audit_logs, monkeypatch):
    """The default configuration has no SHIELD_ENCRYPTION_KEY. The receipt raised at the
    end of every stream, after the client had every byte, and aborted the connection."""
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", None)
    vault = Vault(session_id="test_session_unkeyed")

    chunks = [chunk async for chunk in rehydrate_sse_stream(generate_mock_stream(3), vault)]

    assert b"".join(chunks).rstrip().endswith(b"data: [DONE]")
    assert not any('"stream_digest_receipt"' in record for record in capture_audit_logs.records)
