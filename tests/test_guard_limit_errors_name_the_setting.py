"""A guard call over a batch limit says which setting to raise, and long sessions fit by default.

A gateway that calls the guard API shows its user only the status code. The 413 body and
one WARNING line in the proxy's log are where an operator learns which limit was hit and
which setting raises it. Both carry sizes and counts only, never the text.
"""
from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import guard_router as module
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import Settings, settings

SESSION = {"X-Session-ID": "guard-limit-errors", "Authorization": "Bearer dev-key"}
# Built at run time: a value the proxy redacts, which must never be echoed in an error.
EMAIL = "limit.check" + "@" + "example.com"
client = TestClient(app)


@pytest.fixture(autouse=True)
def open_auth(monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    # Each test starts with the WARNING free to fire.
    module._limit_log_last.clear()
    module._limit_log_suppressed.clear()


@pytest.fixture
def small(monkeypatch):
    monkeypatch.setattr(module, "MAX_TEXTS_PER_REQUEST", 3)
    monkeypatch.setattr(module, "MAX_TOTAL_TEXT_CHARS", 40)


def _message(response) -> str:
    return response.json()["error"]["message"]


def test_defaults_fit_a_long_agent_session():
    fresh = Settings(_env_file=None)
    assert fresh.GUARD_MAX_TEXTS_PER_REQUEST == 4096
    assert fresh.GUARD_MAX_TOTAL_TEXT_CHARS == 8_000_000


def test_a_session_over_the_old_text_limit_is_redacted(monkeypatch):
    """257 texts was a 413 on 1.8.0; at the new default it goes through."""
    monkeypatch.setattr(module, "MAX_TEXTS_PER_REQUEST", Settings(_env_file=None).GUARD_MAX_TEXTS_PER_REQUEST)
    texts = [f"turn {i}" for i in range(256)] + [f"mail {EMAIL}"]
    response = client.post("/v1/guard/redact", headers=SESSION, json={"texts": texts})
    assert response.status_code == 200, response.text
    out = response.json()["texts"]
    assert out[:256] == texts[:256]
    assert EMAIL not in out[256]


def test_a_document_over_the_old_character_limit_is_redacted(monkeypatch):
    """1,000,100 characters was a 413 on 1.8.0; at the new default it goes through."""
    monkeypatch.setattr(module, "MAX_TOTAL_TEXT_CHARS", Settings(_env_file=None).GUARD_MAX_TOTAL_TEXT_CHARS)
    document = ("plain words " * 83_342)[:1_000_100 - len(EMAIL) - 1] + " " + EMAIL
    assert len(document) == 1_000_100
    response = client.post("/v1/guard/redact", headers=SESSION, json={"texts": [document]})
    assert response.status_code == 200, response.text
    assert EMAIL not in response.json()["texts"][0]


@pytest.mark.parametrize("route", ["/v1/guard/redact", "/v1/guard/rehydrate"])
def test_too_many_texts_names_the_setting_and_its_value(small, route):
    response = client.post(route, headers=SESSION, json={"texts": [EMAIL] * 5})
    assert response.status_code == 413
    message = _message(response)
    # The 1.8.0 sentence still opens the message, for callers that match on it.
    assert message.startswith("'texts' exceeds 3 entries")
    assert "GUARD_MAX_TEXTS_PER_REQUEST" in message
    assert "5" in message and "3" in message
    assert EMAIL not in response.text
    assert response.json()["error"]["type"] == "invalid_request_error"


@pytest.mark.parametrize("route", ["/v1/guard/redact", "/v1/guard/rehydrate"])
def test_too_many_characters_names_the_setting_and_its_value(small, route):
    texts = [EMAIL, EMAIL, "x" * 20]
    response = client.post(route, headers=SESSION, json={"texts": texts})
    assert response.status_code == 413
    message = _message(response)
    assert message.startswith("'texts' exceeds 40 total characters")
    assert "GUARD_MAX_TOTAL_TEXT_CHARS" in message
    assert str(sum(len(t) for t in texts)) in message
    assert EMAIL not in response.text


def test_a_stream_step_over_the_character_limit_names_the_setting(small):
    response = client.post(
        "/v1/guard/rehydrate/stream", headers=SESSION, json={"text": EMAIL * 3, "carry": "", "final": True}
    )
    assert response.status_code == 413
    message = _message(response)
    assert message.startswith("'text' exceeds 40 characters")
    assert "GUARD_MAX_TOTAL_TEXT_CHARS" in message
    assert EMAIL not in response.text


def test_a_body_over_the_payload_cap_names_the_setting(monkeypatch):
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", 100)
    response = client.post("/v1/guard/redact", headers=SESSION, json={"texts": [EMAIL * 10]})
    assert response.status_code == 413
    assert "MAX_PAYLOAD_SIZE_BYTES" in _message(response)
    assert EMAIL not in response.text


def test_one_warning_line_with_counts_only_then_quiet(small, caplog):
    caplog.set_level(logging.WARNING, logger=module.logger.name)
    for _ in range(5):
        response = client.post("/v1/guard/redact", headers=SESSION, json={"texts": [EMAIL] * 5})
        assert response.status_code == 413
    lines = [r.getMessage() for r in caplog.records if r.name == module.logger.name]
    assert len(lines) == 1, lines
    assert "GUARD_MAX_TEXTS_PER_REQUEST" in lines[0]
    assert "/v1/guard/redact" in lines[0]
    assert EMAIL not in caplog.text


def test_the_next_warning_reports_how_many_were_not_logged(small, caplog, monkeypatch):
    caplog.set_level(logging.WARNING, logger=module.logger.name)
    for _ in range(4):
        client.post("/v1/guard/redact", headers=SESSION, json={"texts": [EMAIL] * 5})
    # Past the interval the next refusal logs again and counts the quiet ones.
    for key in list(module._limit_log_last):
        module._limit_log_last[key] -= module.LIMIT_LOG_INTERVAL_SECONDS + 1
    client.post("/v1/guard/redact", headers=SESSION, json={"texts": [EMAIL] * 5})
    lines = [r.getMessage() for r in caplog.records if r.name == module.logger.name]
    assert len(lines) == 2, lines
    assert "3 more" in lines[1]


def test_a_batch_within_the_limits_is_unchanged(small, caplog):
    caplog.set_level(logging.WARNING, logger=module.logger.name)
    response = client.post("/v1/guard/redact", headers=SESSION, json={"texts": ["hello", "world"]})
    assert response.status_code == 200
    assert response.json() == {"texts": ["hello", "world"]}
    assert response.headers["content-type"] == "application/json"
    assert not [r for r in caplog.records if r.name == module.logger.name]


def _limit_lines(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == module.logger.name and r.levelno == logging.WARNING]


def test_a_batch_over_the_scan_budget_is_logged_once_with_the_setting(monkeypatch, caplog):
    """PAYLOAD_MAX_SCAN_CHARS also bounds a guard batch; its 413 is logged like the others."""
    caplog.set_level(logging.WARNING, logger=module.logger.name)
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 100)
    for _ in range(3):
        response = client.post("/v1/guard/redact", headers=SESSION, json={"texts": [f"word {EMAIL} " * 10]})
        assert response.status_code == 413
        assert response.json()["error"]["type"] == "scan_budget_exceeded"
    lines = _limit_lines(caplog)
    assert len(lines) == 1, lines
    assert "PAYLOAD_MAX_SCAN_CHARS" in lines[0] and "100" in lines[0]
    assert "/v1/guard/redact" in lines[0]
    assert EMAIL not in caplog.text


def test_a_batch_over_the_vault_entry_limit_is_logged_once_with_the_setting(monkeypatch, caplog):
    """With large batches VAULT_MAX_ENTRIES_PER_SESSION is often the first limit reached."""
    caplog.set_level(logging.WARNING, logger=module.logger.name)
    monkeypatch.setattr(settings, "VAULT_MAX_ENTRIES_PER_SESSION", 3)
    for attempt in range(3):
        texts = [f"user{attempt}x{i}" + "@" + "example.org" for i in range(10)]
        headers = {**SESSION, "X-Session-ID": f"guard-vault-full-{attempt}"}
        response = client.post("/v1/guard/redact", headers=headers, json={"texts": texts})
        assert response.status_code == 413
        assert response.json()["error"]["type"] == "vault_entry_limit_exceeded"
    lines = _limit_lines(caplog)
    assert len(lines) == 1, lines
    assert "VAULT_MAX_ENTRIES_PER_SESSION" in lines[0] and " 3" in lines[0]
    assert "@" not in caplog.text


def test_a_restore_over_the_output_limit_is_logged_once(monkeypatch, caplog):
    caplog.set_level(logging.WARNING, logger=module.logger.name)
    headers = {**SESSION, "X-Session-ID": "guard-output-limit"}
    redacted = client.post("/v1/guard/redact", headers=headers, json={"texts": [f"mail {EMAIL}"]})
    assert redacted.status_code == 200
    monkeypatch.setattr(module, "MAX_REHYDRATED_OUTPUT_BYTES", 10)
    for _ in range(3):
        response = client.post("/v1/guard/rehydrate", headers=headers, json=redacted.json())
        assert response.status_code == 413
    lines = _limit_lines(caplog)
    assert len(lines) == 1, lines
    assert "/v1/guard/rehydrate" in lines[0] and "16 MiB" not in lines[0]
    assert "10 bytes" in lines[0]
    assert EMAIL not in caplog.text


def test_a_stream_step_refusal_is_logged_once(caplog):
    caplog.set_level(logging.WARNING, logger=module.logger.name)
    for _ in range(3):
        response = client.post(
            "/v1/guard/rehydrate/stream",
            headers=SESSION,
            json={"text": f"mail {EMAIL} " * 4000, "carry": "", "final": False},
        )
        assert response.status_code == 413
    lines = _limit_lines(caplog)
    assert len(lines) == 1, lines
    assert "/v1/guard/rehydrate/stream" in lines[0]
    assert EMAIL not in caplog.text


def test_a_carry_over_its_limit_is_logged_once(caplog):
    caplog.set_level(logging.WARNING, logger=module.logger.name)
    for _ in range(3):
        response = client.post(
            "/v1/guard/rehydrate/stream",
            headers=SESSION,
            json={"text": "", "carry": "c" * (module.MAX_CARRY_CHARS + 1), "final": False},
        )
        assert response.status_code == 413
    lines = _limit_lines(caplog)
    assert len(lines) == 1, lines
    assert "carry" in lines[0] and str(module.MAX_CARRY_CHARS) in lines[0]
