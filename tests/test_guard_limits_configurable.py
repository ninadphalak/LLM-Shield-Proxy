"""The guard batch bounds are operator configuration, not constants.

A gateway that posts a whole conversation per request cannot use the guard at
all while these are hardcoded: the adapter turns the 413 into a refused request.
These tests pin the contract — upstream defaults, environment override,
rejection of nonsensical values, and unchanged 413 behaviour at the boundary.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from llm_shield_proxy.core.config import Settings

ROOT = Path(__file__).resolve().parents[1]
LIMIT_VARS = ("GUARD_MAX_TEXTS_PER_REQUEST", "GUARD_MAX_TOTAL_TEXT_CHARS")
SESSION = {"X-Session-ID": "guard-limits-session", "Authorization": "Bearer dev-key"}


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch):
    """Assert code defaults, never a developer's shell or a checked-in .env."""
    for name in LIMIT_VARS:
        monkeypatch.delenv(name, raising=False)


def make_settings(**env) -> Settings:
    return Settings(_env_file=None, **env)


def test_defaults_fit_a_long_agent_session():
    # 1.9.0 raised them from 256 / 1,000,000; an operator sets those back by env.
    settings = make_settings()
    assert settings.GUARD_MAX_TEXTS_PER_REQUEST == 4096
    assert settings.GUARD_MAX_TOTAL_TEXT_CHARS == 8_000_000


def test_the_1_8_0_values_can_be_set_back():
    settings = make_settings(GUARD_MAX_TEXTS_PER_REQUEST=256, GUARD_MAX_TOTAL_TEXT_CHARS=1_000_000)
    assert settings.GUARD_MAX_TEXTS_PER_REQUEST == 256
    assert settings.GUARD_MAX_TOTAL_TEXT_CHARS == 1_000_000


def test_env_vars_override(monkeypatch):
    monkeypatch.setenv("GUARD_MAX_TEXTS_PER_REQUEST", "8192")
    monkeypatch.setenv("GUARD_MAX_TOTAL_TEXT_CHARS", "9000000")
    settings = make_settings()
    assert settings.GUARD_MAX_TEXTS_PER_REQUEST == 8192
    assert settings.GUARD_MAX_TOTAL_TEXT_CHARS == 9_000_000


@pytest.mark.parametrize("name", LIMIT_VARS)
@pytest.mark.parametrize("value", ["0", "-1", "not-a-number", "", "1.5"])
def test_invalid_values_are_rejected(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError):
        make_settings()


def test_guard_router_binds_the_settings():
    """The router must use the loaded settings, not private copies of the numbers.

    Compared with the live settings object, not with fresh defaults: the bounds are
    bound at import, so a value in the developer's shell is already in both.
    """
    pytest.importorskip("fastapi")
    from llm_shield_proxy.api import guard_router as module
    from llm_shield_proxy.core.config import settings as live

    assert module.MAX_TEXTS_PER_REQUEST == live.GUARD_MAX_TEXTS_PER_REQUEST
    assert module.MAX_TOTAL_TEXT_CHARS == live.GUARD_MAX_TOTAL_TEXT_CHARS


def test_a_value_in_the_environment_reaches_the_router():
    """The whole path an operator relies on, in a fresh interpreter: env var to router bound."""
    pytest.importorskip("fastapi")
    env = {**os.environ, "GUARD_MAX_TEXTS_PER_REQUEST": "7", "GUARD_MAX_TOTAL_TEXT_CHARS": "70"}
    code = (
        "from llm_shield_proxy.api import guard_router as m; "
        "print('BOUNDS', m.MAX_TEXTS_PER_REQUEST, m.MAX_TOTAL_TEXT_CHARS)"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], env=env, cwd=ROOT, capture_output=True, text=True, timeout=120
    )
    assert result.returncode == 0, result.stderr[-2000:]
    assert "BOUNDS 7 70" in result.stdout


def test_an_invalid_value_stops_the_process_at_startup():
    """Fail closed: a bound of 0 must not start a proxy with the check switched off."""
    env = {**os.environ, "GUARD_MAX_TEXTS_PER_REQUEST": "0"}
    result = subprocess.run(
        [sys.executable, "-c", "import llm_shield_proxy.core.config"],
        env=env, cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    assert result.returncode != 0
    assert "GUARD_MAX_TEXTS_PER_REQUEST" in result.stderr


def test_too_many_texts_is_still_a_413():
    pytest.importorskip("fastapi")
    from llm_shield_proxy.api import guard_router as module

    texts, error = module._extract_texts({"texts": ["x"] * (module.MAX_TEXTS_PER_REQUEST + 1)})
    assert texts is None
    assert error.status_code == 413


def test_too_many_characters_is_still_a_413():
    pytest.importorskip("fastapi")
    from llm_shield_proxy.api import guard_router as module

    texts, error = module._extract_texts({"texts": ["x" * (module.MAX_TOTAL_TEXT_CHARS + 1)]})
    assert texts is None
    assert error.status_code == 413


def test_within_bounds_passes():
    pytest.importorskip("fastapi")
    from llm_shield_proxy.api import guard_router as module

    texts, error = module._extract_texts({"texts": ["hello" * 100]})
    assert error is None
    assert texts == ["hello" * 100]


# --- The configured bound is the one every route enforces ------------------------


@pytest.fixture
def guard(monkeypatch):
    """The real app with small bounds, so both sides of each boundary are cheap to hit."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from llm_shield_proxy.api import guard_router as module
    from llm_shield_proxy.api.main import app
    from llm_shield_proxy.core.config import settings as live

    monkeypatch.setattr(live, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(module, "MAX_TEXTS_PER_REQUEST", 3)
    monkeypatch.setattr(module, "MAX_TOTAL_TEXT_CHARS", 10)
    return TestClient(app)


@pytest.mark.parametrize("route", ["/v1/guard/redact", "/v1/guard/rehydrate"])
def test_text_count_boundary_on_the_batch_routes(guard, route):
    at_limit = guard.post(route, headers=SESSION, json={"texts": ["x"] * 3})
    assert at_limit.status_code == 200, at_limit.text

    over = guard.post(route, headers=SESSION, json={"texts": ["x"] * 4})
    assert over.status_code == 413
    # 1.8.0's sentence still opens the message; the rest names the setting.
    assert over.json()["error"]["message"].startswith("'texts' exceeds 3 entries (")


@pytest.mark.parametrize("route", ["/v1/guard/redact", "/v1/guard/rehydrate"])
def test_character_boundary_on_the_batch_routes(guard, route):
    at_limit = guard.post(route, headers=SESSION, json={"texts": ["x" * 5, "y" * 5]})
    assert at_limit.status_code == 200, at_limit.text

    over = guard.post(route, headers=SESSION, json={"texts": ["x" * 5, "y" * 6]})
    assert over.status_code == 413
    assert over.json()["error"]["message"].startswith("'texts' exceeds 10 total characters (")


def test_character_boundary_on_the_streaming_route(guard):
    route = "/v1/guard/rehydrate/stream"
    at_limit = guard.post(route, headers=SESSION, json={"text": "x" * 10, "carry": "", "final": True})
    assert at_limit.status_code == 200, at_limit.text

    over = guard.post(route, headers=SESSION, json={"text": "x" * 11, "carry": "", "final": True})
    assert over.status_code == 413
    assert over.json()["error"]["message"].startswith("'text' exceeds 10 characters (")
