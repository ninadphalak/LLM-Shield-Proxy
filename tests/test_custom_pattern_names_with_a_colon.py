"""A ':' in a custom pattern's name breaks restore from a session vault in Redis.

The vault stores "<r|w>:<type>:<value>". For a type ACME:ID the next request of the session
read the type as ACME and the value as "ID:A-778812", and put that into the reply. Start-up
now refuses such a name with REDIS_URL set, and warns without it, where it always worked.
"""

from __future__ import annotations

import logging

import pytest

from llm_shield_proxy.core.config import _global_settings, settings
from llm_shield_proxy.core.startup_checks import StartupRefusal, check_before_serving, custom_pattern_name_check
from llm_shield_proxy.engines import pii_engine as pii_engine_module
from llm_shield_proxy.engines.pii_engine import PIIEngine
from llm_shield_proxy.engines.vault import RedisVaultStore, VaultStore
from tests.fake_redis import FakeRedisServer

VALUE = "A-778812"


@pytest.fixture
def start(tmp_path, monkeypatch):
    """Runs the start-up checks with one good pattern and one named `name`."""

    def run(name: str, redis_url=None, on_error: str = "refuse") -> PIIEngine:
        path = tmp_path / "custom_regex.yaml"
        path.write_text(
            "custom_patterns:\n  - name: PROJECT_CODE\n    pattern: 'PROJECT-[0-9]+'\n"
            f"  - name: '{name}'\n    pattern: 'A-[0-9]{{6}}'\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(settings, "CUSTOM_REGEX_PATH", str(path))
        monkeypatch.setattr(settings, "CUSTOM_REGEX_ON_ERROR", on_error)
        monkeypatch.setattr(settings, "REDIS_URL", redis_url)
        engine = PIIEngine()
        monkeypatch.setattr(pii_engine_module, "pii_engine", engine)
        check_before_serving(_global_settings)
        return engine

    return run


def _redis_store() -> RedisVaultStore:
    server = FakeRedisServer()
    store = RedisVaultStore("redis://fake")
    store._sync_client = server.sync_client()  # type: ignore[assignment]
    store._async_client = server.async_client()  # type: ignore[assignment]
    return store


def _restored_by_the_next_request(store, entity_type: str) -> str:
    token = store.get_vault("s", "k").get_or_create_token(VALUE, entity_type)
    return store.get_vault("s", "k").rehydrate(f"id {token} ok")


def test_why_the_name_is_refused_redis_gives_back_another_value():
    assert _restored_by_the_next_request(_redis_store(), "ACME:ID") == f"id ID:{VALUE} ok"
    assert _restored_by_the_next_request(_redis_store(), "ACME_ID") == f"id {VALUE} ok"
    assert _restored_by_the_next_request(VaultStore(), "ACME:ID") == f"id {VALUE} ok"


def test_start_up_with_redis_refuses_the_name_and_says_which_entry(start):
    with pytest.raises(StartupRefusal) as refused:
        start("ACME:ID", redis_url="redis://cache:6379/0")
    line = str(refused.value)
    assert "entry 2 (ACME:ID)" in line and "CUSTOM_REGEX_PATH" in line
    assert "letters, digits and underscores" in line and "CUSTOM_REGEX_ON_ERROR=warn" in line
    assert "A-[0-9]" not in line and "\n" not in line


def test_warn_starts_with_redis_and_still_says_what_goes_wrong(start, caplog):
    caplog.set_level(logging.WARNING)
    start("ACME:ID", redis_url="redis://cache:6379/0", on_error="warn")
    assert "entry 2 (ACME:ID)" in caplog.text and "come back wrong" in caplog.text


def test_without_redis_the_name_keeps_working_with_one_warning(start, caplog):
    caplog.set_level(logging.WARNING)
    engine = start("ACME:ID")
    assert caplog.text.count("entry 2 (ACME:ID)") == 1
    assert [span[2] for span in engine.detect_spans(f"badge {VALUE} please")] == ["ACME:ID"]


@pytest.mark.parametrize("name", ["ACME_ID", "ACME-ID", "acme.id", "Acme Id", "ACME/ID"])
def test_other_names_start_as_before(start, name):
    engine = start(name, redis_url="redis://cache:6379/0")
    assert custom_pattern_name_check(_global_settings, engine) == ("", "")
