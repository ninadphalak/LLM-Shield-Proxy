import os

import pytest

# Disable only configured OpenTelemetry export before importing the application.
# The tracer provider is created at import time, so changing settings in a fixture
# is too late to prevent a background exporter thread. Anonymous usage tracking
# intentionally remains at its production default and is tested independently.
os.environ["TELEMETRY_ENABLED"] = "false"
os.environ["TELEMETRY_ENDPOINT_URL"] = ""

import secrets

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

_TEST_ENCRYPTION_KEY = secrets.token_hex(32)


@pytest.fixture(autouse=True)
def test_environment_setup():
    """Ensure consistent environment for tests, disregarding developer .env files."""
    settings.UPSTREAM_BASE_URL = "https://api.openai.com"
    settings.ENABLE_RATE_LIMITING = False
    settings.ENABLE_VAULT_SECRETS = False
    settings.ENABLE_TIER3_ONNX_NER = False
    settings.ENABLE_EXT_PROC = False
    settings.AGENT_IDENTITY_ENFORCER = "off"
    settings.EXT_PROC_SOCK_PATH = "/tmp/ext_proc.sock"
    settings._valid_virtual_keys_set = frozenset()
    settings.VALID_VIRTUAL_KEYS = ""
    # Random per test session: a fixed key here would be one more published key.
    settings.SHIELD_ENCRYPTION_KEY = _TEST_ENCRYPTION_KEY
    settings.TELEMETRY_ENABLED = False

    # Most of the existing suite exercises BYOK passthrough directly with
    # provider-shaped keys (sk-proj-/sk-ant-/AIza) and predates the opt-in gate on
    # that path (ENABLE_OPEN_BYOK_PASSTHROUGH, default False in production). Tests
    # that specifically verify the gate itself override this back to False locally.
    settings.ENABLE_OPEN_BYOK_PASSTHROUGH = True

    # Keep external OTel export off in tests without altering anonymous usage tracking.
    settings.TELEMETRY_ENDPOINT_URL = None

    from llm_shield_proxy.security.circuit_breaker import circuit_breaker_cache

    circuit_breaker_cache.clear()

    from llm_shield_proxy.security.identity import _dpop_replay_cache

    _dpop_replay_cache.clear()

    if hasattr(app.state, "http_client"):
        app.state.http_client = None

    from llm_shield_proxy.api.main import app_state

    app_state.is_draining = False

    from llm_shield_proxy.api.health import _readyz_cache

    _readyz_cache.clear()


def _shadow_on() -> bool:
    return os.environ.get("SHADOW_REQUEST_WALK", "1").strip().lower() not in ("0", "false", "no", "off")


@pytest.fixture(autouse=True, scope="session")
def request_walk_shadow():
    """Every redact_payload call of the session also runs the reference walk and compares.

    The reference is tests/reference/request_shape_walk.py, a generated copy of the request walk
    (see tests/reference/shadow.py). A difference fails the test that made the call. Off with
    SHADOW_REQUEST_WALK=0.
    """
    if not _shadow_on():
        yield None
        return
    from tests.reference import shadow

    shadow.install()
    try:
        yield shadow.stats
    finally:
        shadow.uninstall()


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    """Fails a test whose request walk differed from the reference even when the code under
    test caught the AssertionError (a request handler that turns any error into a reply)."""
    if not _shadow_on():
        return (yield)
    from tests.reference import shadow

    shadow.set_current_test(item.nodeid)
    before = len(shadow.stats.differences)
    result = yield
    new = shadow.stats.differences[before:]
    if new:
        raise AssertionError("the request walk differs from the reference: " + " | ".join(new))
    return result


def pytest_terminal_summary(terminalreporter):
    if _shadow_on():
        from tests.reference import shadow

        if shadow.stats.calls() == 0:
            return
        terminalreporter.write_line(shadow.stats.summary())
        verdict = shadow.stats.verdict()
        if verdict:
            terminalreporter.write_line(verdict, red=True)


def pytest_sessionfinish(session, exitstatus):
    if _shadow_on() and exitstatus == 0:
        from tests.reference import shadow

        if shadow.stats.differences or shadow.stats.verdict():
            session.exitstatus = 1


@pytest.fixture(autouse=True)
def no_method_pinned_on_the_pii_engine():
    """Drop a method a test left pinned on the shared pii_engine instance.

    `monkeypatch.setattr(pii_engine, "detect_spans", fake)` records the bound method as the
    old value and, on undo, writes it back as an instance attribute. The singleton then keeps
    shadowing the class, so a later test that patches `PIIEngine.detect_spans` is bypassed.
    This runs after the monkeypatch undo, so a patch still in force is not touched.
    """
    yield
    from llm_shield_proxy.engines.pii_engine import pii_engine

    for name, value in list(vars(pii_engine).items()):
        if getattr(value, "__self__", None) is pii_engine and callable(getattr(type(pii_engine), name, None)):
            del pii_engine.__dict__[name]
