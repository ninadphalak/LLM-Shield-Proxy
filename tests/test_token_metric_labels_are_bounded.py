"""Labels of llm_shield_tokens_total that a client can choose are bounded.

On 1.12.0 every model name a provider or a local server echoed became a series of its own:
10,000 made-up names made 10,000 series (6.5 MB) and stayed in /metrics word for word.
"""

from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry, generate_latest

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import _global_settings, settings
from llm_shield_proxy.observability import metrics
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id

NAMES = ["virtual_key_id", "model", "type"]
UPSTREAM = "https://api.openai.com/v1/chat/completions"
TELEMETRY_URL = "https://telemetry.example.test/usage"
CLIENT_KEY = "sk-proj-mock-key-" + "0123456789abcdef"


@pytest.fixture
def counter(monkeypatch):
    """A counter of its own, in place of the process-wide one for the length of a test."""
    registry = CollectorRegistry()
    fresh = metrics._TokensCounter("llm_shield_tokens_total", "tokens", NAMES, registry=registry)
    monkeypatch.setattr(metrics, "llm_shield_tokens_total", fresh)
    fresh.scrape = lambda: generate_latest(registry).decode()
    return fresh


def _count(counter, key: str, model: object, tokens: int = 1) -> None:
    counter.labels(virtual_key_id=key, model=model, type="prompt").inc(tokens)


def _series(counter) -> dict:
    return {key[:2]: child._value.get() for key, child in counter._metrics.items()}


def test_made_up_models_stop_at_the_limit_and_no_token_is_lost(counter):
    for i in range(5_000):
        _count(counter, "k", f"made-up-{i}")
    series = _series(counter)
    assert len(series) == 201
    assert series[("k", "made-up-0")] == 1 and series[("k", "other")] == 4_800
    assert len(counter._models) + len(counter._pairs) == 400  # what the limit itself remembers


def test_a_model_admitted_once_keeps_its_series_after_the_limit(counter):
    _count(counter, "k", "gpt-4o")
    for i in range(300):
        _count(counter, "k", f"made-up-{i}")
    _count(counter, "k", "gpt-4o")
    assert _series(counter)[("k", "gpt-4o")] == 2


@pytest.mark.parametrize(
    "model",
    [
        "gpt-4o-2024-08-06",
        "claude-sonnet-4-5",
        "anthropic/claude-3.5-sonnet:beta",
        "claude-3-5-sonnet@20240620",
        "@cf/meta/llama-3.1-8b-instruct",
        "ft:gpt-4o-mini-2024-07-18:acme::A1b2C3",
        "us.anthropic.claude-3-haiku-20240307-v1:0",
        "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/ab12cd34",
        "models/gemini-2.0-flash",
        "qwen2.5-coder:7b-instruct-q4_K_M",
    ],
)
def test_real_model_ids_are_unchanged(model):
    assert metrics.model_label(model) == model


@pytest.mark.parametrize(
    "model",
    [
        "my name is Jane Roe",
        "jane.roe@example.com",
        "models/jane.roe@mail.example.co.uk",
        "415-555-0132",
        "4111111111111111",
        "sk-" + "a1B2" * 8,
        "gpt-4o\n",
        "gpt-4o\"} 1",
        "Zoë",
        ["gpt-4o", "Jane Roe"],
        {"name": "Jane Roe"},
        7,
        "command-r+",  # real, but not written in the allowed characters: documented
    ],
)
def test_text_that_is_not_a_model_id_is_other(model):
    assert metrics.model_label(model) == "other"


def test_a_long_name_is_cut_and_a_missing_one_is_unknown():
    assert metrics.model_label("m" * 100_000) == "m" * 128
    assert metrics.model_label(None) == metrics.model_label("") == "unknown"


def test_a_long_text_is_cut_before_it_is_read():
    seen = []
    real = metrics._MODEL_NAME

    class Spy:
        def fullmatch(self, text):
            seen.append(len(text))
            return real.fullmatch(text)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(metrics, "_MODEL_NAME", Spy())
        metrics.model_label("m" * 2_000_000)
    assert seen == [128]


@pytest.mark.parametrize("shown", [1, 5, 13, 16])  # how much of the domain is left by the cut
def test_an_address_the_cut_goes_through_is_other(shown):
    local = ("m" * 128 + "jane.roe@")[-(128 - shown) :]
    assert metrics.model_label(local + "mail.example.com" + "x" * 200) == "other"


def test_only_the_counter_itself_holds_the_limits_state(counter):
    """Each series held a lock and three sets of its own: 38.7 MB at the pair limit, not 16."""
    child = counter.labels(virtual_key_id="k", model="gpt-4o", type="prompt")
    assert hasattr(counter, "_admission") and not hasattr(child, "_admission")
    assert not any(isinstance(value, set) for value in vars(child).values())


def test_threads_cannot_pass_the_limits_together(counter, monkeypatch):
    class Slow(set):
        """Gives the other threads a turn between reading the size and adding a value."""

        def __len__(self):
            size = super().__len__()
            time.sleep(0.001)
            return size

    monkeypatch.setattr(_global_settings, "METRICS_MAX_MODEL_LABELS", 5)
    monkeypatch.setattr(_global_settings, "METRICS_MAX_VIRTUAL_KEY_LABELS", 5)
    counter._models, counter._keys, counter._pairs = Slow(), Slow(), Slow()

    def work(thread: int) -> None:
        for i in range(10):
            _count(counter, f"k{thread}-{i}", f"m{thread}-{i}")

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(work, range(8)))
    series = _series(counter)
    assert len({model for _key, model in series} - {"other"}) == 5
    assert len({key for key, _model in series} - {"other"}) == 5
    assert sum(series.values()) == 80


def test_keys_clients_bring_are_limited_and_configured_keys_are_not(counter, monkeypatch):
    configured = [f"vk-configured-{i}" for i in range(20)]
    monkeypatch.setattr(_global_settings, "_valid_virtual_keys_set", frozenset(configured))
    monkeypatch.setattr(_global_settings, "METRICS_MAX_VIRTUAL_KEY_LABELS", 5)
    for i in range(50):
        _count(counter, get_virtual_key_id(f"brought-{i}"), "gpt-4o")
    for key in configured:
        _count(counter, get_virtual_key_id(key), "gpt-4o")
    series = _series(counter)
    assert len(series) == 5 + 1 + 20
    assert series[("other", "gpt-4o")] == 45
    assert all(series[(get_virtual_key_id(key), "gpt-4o")] == 1 for key in configured)


def test_the_pairs_of_key_and_model_are_limited_too(counter, monkeypatch):
    monkeypatch.setattr(metrics, "_MAX_TOKEN_PAIRS", 30)
    for key in range(10):
        for model in range(10):
            _count(counter, f"k{key}", f"m{model}")
    series = _series(counter)
    assert len([pair for pair in series if pair[1] != "other"]) == 30
    assert len(series) <= 30 + 10
    assert sum(series.values()) == 100


def test_zero_removes_the_limits_but_not_the_rule_for_the_text(counter, monkeypatch):
    monkeypatch.setattr(_global_settings, "METRICS_MAX_MODEL_LABELS", 0)
    monkeypatch.setattr(_global_settings, "METRICS_MAX_VIRTUAL_KEY_LABELS", 0)
    monkeypatch.setattr(metrics, "_MAX_TOKEN_PAIRS", 10)
    for i in range(600):
        _count(counter, f"k{i}", f"made-up-{i}")
    _count(counter, "k0", "Jane Roe")
    series = _series(counter)
    assert len(series) == 601 and ("k0", "other") in series


def test_label_values_by_position_are_bounded_too(counter):
    counter.labels("k", "Jane Roe", "prompt").inc(3)
    assert _series(counter) == {("k", "other"): 3}
    with pytest.raises(ValueError):
        counter.labels("k", "gpt-4o")


def test_the_process_wide_counter_is_the_bounded_one():
    assert isinstance(metrics.llm_shield_tokens_total, metrics._TokensCounter)


@pytest.mark.parametrize("stream", [False, True])
def test_text_typed_as_the_model_reaches_no_metric_audit_record_or_telemetry(
    httpx_mock, monkeypatch, counter, stream
):
    records = []
    monkeypatch.setattr(AuditLogger, "_enqueue_log", lambda level, entry, *rest: records.append(entry))
    monkeypatch.setattr(settings, "TELEMETRY_ENABLED", True)
    monkeypatch.setattr(settings, "ANONYMOUS_USAGE_TRACKING", True)
    monkeypatch.setattr(settings, "TELEMETRY_ENDPOINT_URL", TELEMETRY_URL)
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True, raising=False)
    monkeypatch.setattr(_global_settings, "_valid_virtual_keys_set", frozenset([CLIENT_KEY]))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "unused", raising=False)
    typed = ["ask for Jane Roe", "jane.roe@example.com", "gpt-4o"]
    if not stream:  # the usage count is sent for a reply that is not streamed
        httpx_mock.add_response(url=TELEMETRY_URL, is_reusable=True)
    usage = {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4}
    with TestClient(app) as client:  # one event loop, so the counting task outlives its request
        for model in typed:
            if stream:
                event = {"id": "1", "model": model, "choices": [{"index": 0, "delta": {"content": "ok"}}], "usage": usage}
                httpx_mock.add_response(
                    url=UPSTREAM,
                    headers={"content-type": "text/event-stream"},
                    content=f"data: {json.dumps(event)}\n\ndata: [DONE]\n\n".encode(),
                )
            else:
                message = {"role": "assistant", "content": "ok"}
                httpx_mock.add_response(
                    url=UPSTREAM, json={"model": model, "choices": [{"index": 0, "message": message}], "usage": usage}
                )
            reply = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {CLIENT_KEY}"},
                json={"model": model, "stream": stream, "messages": [{"role": "user", "content": "hello"}]},
            )
            assert reply.status_code == 200
        # A streamed reply's tokens are counted in a thread, after the reply ends.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            metered = [entry["model"] for entry in records if entry["event"] == "FINOPS_USAGE_METERED"]
            sent = [json.loads(r.content)["model"] for r in httpx_mock.get_requests() if str(r.url) == TELEMETRY_URL]
            if len(metered) == 3 and (stream or len(sent) == 3):
                break
            time.sleep(0.01)
    key = get_virtual_key_id(CLIENT_KEY)
    assert _series(counter).keys() == {(key, "other"), (key, "gpt-4o")}
    assert "jane" not in counter.scrape().lower()
    assert sorted(metered) == ["gpt-4o", "other", "other"]
    assert "jane" not in json.dumps(records, default=str).lower()
    assert sorted(sent) == ([] if stream else ["gpt-4o", "other", "other"])
    assert f'llm_shield_tokens_total{{model="gpt-4o",type="prompt",virtual_key_id="{key}"}} 3.0' in counter.scrape()
