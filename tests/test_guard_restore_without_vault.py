"""A guard restore that finds no stored values is counted and logged, and still answers 200.

Without REDIS_URL each process has its own stored values. A restore that reaches a
process without them (another worker or replica, a restart, eviction) gives the text back
unchanged, and the reply keeps the stand-ins. The answer is unchanged from 1.8.0; the
operator now sees it in a metric and one WARNING line. Neither holds the session id or
any text.
"""
from __future__ import annotations

import logging
import uuid

import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from llm_shield_proxy.api import guard_router as module
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

EMAIL = "restore.check" + "@" + "example.com"
client = TestClient(app)
ROUTES = ["/v1/guard/rehydrate", "/v1/guard/rehydrate/stream"]


@pytest.fixture(autouse=True)
def open_auth(monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    module._limit_log_last.clear()
    module._limit_log_suppressed.clear()


def _missing(route: str) -> float:
    return REGISTRY.get_sample_value("llm_shield_guard_restore_without_vault_total", {"route": route}) or 0.0


def _restore(route: str, session: str | None, text: str):
    headers = {"X-Session-ID": session} if session else {}
    if route.endswith("/stream"):
        response = client.post(route, headers=headers, json={"text": text, "carry": "", "final": True})
        return response, response.json().get("text")
    response = client.post(route, headers=headers, json={"texts": [text]})
    return response, response.json().get("texts", [None])[0]


def _warnings(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == module.logger.name and r.levelno == logging.WARNING]


@pytest.mark.parametrize("route", ROUTES)
def test_an_unknown_session_is_counted_and_logged_once(route, caplog):
    caplog.set_level(logging.WARNING, logger=module.logger.name)
    session = "never-redacted-" + uuid.uuid4().hex
    before = _missing(route)
    for _ in range(3):
        response, text = _restore(route, session, "a reply with a stand-in")
        assert response.status_code == 200
        assert text == "a reply with a stand-in"
    assert _missing(route) - before == 3
    lines = _warnings(caplog)
    assert len(lines) == 1, lines
    assert "REDIS_URL" in lines[0] and route in lines[0]
    assert session not in caplog.text


@pytest.mark.parametrize("route", ROUTES)
def test_a_missing_session_id_is_counted(route):
    before = _missing(route)
    response, _ = _restore(route, None, "text")
    assert response.status_code == 200
    assert _missing(route) - before == 1


@pytest.mark.parametrize("route", ROUTES)
def test_a_restore_in_the_process_that_redacted_is_not_counted(route, caplog):
    caplog.set_level(logging.WARNING, logger=module.logger.name)
    session = "redacted-here-" + uuid.uuid4().hex
    masked = client.post("/v1/guard/redact", headers={"X-Session-ID": session}, json={"texts": [f"to {EMAIL}"]})
    before = _missing(route)
    response, text = _restore(route, session, masked.json()["texts"][0])
    assert response.status_code == 200
    assert text == f"to {EMAIL}"
    assert _missing(route) == before
    assert _warnings(caplog) == []


@pytest.mark.parametrize("route", ROUTES)
def test_a_session_whose_redact_found_nothing_is_not_counted(route):
    session = "nothing-found-" + uuid.uuid4().hex
    client.post("/v1/guard/redact", headers={"X-Session-ID": session}, json={"texts": ["plain words"]})
    before = _missing(route)
    response, text = _restore(route, session, "plain words")
    assert text == "plain words"
    assert _missing(route) == before


@pytest.mark.parametrize("route", ROUTES)
def test_a_shared_store_is_not_counted(route, monkeypatch):
    """With REDIS_URL a redact that stored nothing leaves no key: no signal there."""

    class SharedStore:
        async def get_existing_vault_async(self, session_id, virtual_key_id):
            return None

    monkeypatch.setattr(module, "vault_store", SharedStore())
    before = _missing(route)
    response, _ = _restore(route, "shared-" + uuid.uuid4().hex, "text")
    assert response.status_code == 200
    assert _missing(route) == before
