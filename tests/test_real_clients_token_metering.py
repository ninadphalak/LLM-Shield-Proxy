"""The real OpenAI and Anthropic SDKs through a running proxy: `/metrics` counts the tokens that the
provider reported, under each SHIELD_PROFILE.

The stand-in reports new, random counts in every reply. The SDK reads them from the reply, and the
proxy's own `/metrics` must have grown by the same numbers. SDKs, seed and skip rules are those of
test_real_clients_under_each_profile.py.
"""

from __future__ import annotations

import random
import re
import time
import urllib.request
from typing import Any, Iterator

import pytest

from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id
from tests.recipe_harness import CLIENT_KEY, MODEL, Stub, StubHandler, running_proxy, running_stub
from tests.test_real_clients_under_each_profile import PROFILES, SEED, _needs_anthropic, _openai_client, anthropic, whole_and_streamed

ROUNDS = 20
METRICS_KEY = "metrics-" + "reader"
SAY = [{"role": "user", "content": "The contact is maria.lopez@example.org today."}]
_SERIES = re.compile(r'^llm_shield_tokens_total\{(.+)\} (\S+)$', re.MULTILINE)


class Counting(StubHandler):
    """The harness's stub, with counts of a real reply's size in the places each API has them."""

    rng: random.Random
    reported: tuple[int, int]

    def do_POST(self) -> None:
        self.fresh, self.written, self.stored, self.out = (self.rng.randrange(2, 50_000) for _ in range(4))
        type(self).reported = (self.fresh + (self.written + self.stored) * self.path.endswith("/messages"), self.out)
        super().do_POST()

    def _real(self, node: Any, starts: bool = False) -> Any:
        if isinstance(node, list):
            return [self._real(child, starts) for child in node]
        if not isinstance(node, dict):
            return node
        node = {key: self._real(value, starts or node.get("type") == "message_start") for key, value in node.items()}
        usage = node.get("usage")
        if usage and self.path.endswith("/messages"):
            node["usage"] = {"output_tokens": 1 if starts else self.out}
            if "input_tokens" in usage:
                cache = {"cache_creation_input_tokens": self.written, "cache_read_input_tokens": self.stored}
                node["usage"] |= {"input_tokens": self.fresh, **cache}
        elif usage:
            node["usage"] = {"input_tokens": self.fresh, "output_tokens": self.out, "total_tokens": self.fresh + self.out}
        return node

    def _json(self, value: Any, status: int = 200) -> None:
        super()._json(self._real(value), status)

    def _sse(self, events: list[Any], named: bool = False) -> None:
        super()._sse(self._real(events), named)


@pytest.fixture(scope="module", params=PROFILES)
def shield(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    folder = tmp_path_factory.mktemp(request.param)
    with running_stub(Counting) as stub:
        assert isinstance(stub, Stub)
        with running_proxy(stub.url, folder, SHIELD_PROFILE=request.param, METRICS_BEARER_TOKEN=METRICS_KEY) as url:
            yield url


def _counted(url: str) -> tuple[int, int]:
    """(prompt, completion) that /metrics holds for this client's key and model."""
    asked = urllib.request.Request(f"{url}/metrics", headers={"Authorization": f"Bearer {METRICS_KEY}"})
    with urllib.request.urlopen(asked, timeout=10) as reply:
        found = {name: float(value) for name, value in _SERIES.findall(reply.read().decode())}
    label = f'model="{MODEL}",type="%s",virtual_key_id="{get_virtual_key_id(CLIENT_KEY)}"'
    assert set(found) <= {label % "prompt", label % "completion"}, found
    return int(found.get(label % "prompt", 0)), int(found.get(label % "completion", 0))


def _ask_anthropic(url: str, stream: bool) -> tuple[int, int]:
    client = anthropic.Anthropic(base_url=url, api_key=CLIENT_KEY, max_retries=0, timeout=30)
    question = {"model": MODEL, "max_tokens": 200, "messages": SAY}
    if stream:
        with client.messages.stream(**question) as events:
            usage = events.get_final_message().usage
    else:
        usage = client.messages.create(**question).usage
    return usage.input_tokens + usage.cache_creation_input_tokens + usage.cache_read_input_tokens, usage.output_tokens


def _ask_responses(url: str, stream: bool) -> tuple[int, int]:
    reply = _openai_client(url).responses.create(model=MODEL, input=SAY, stream=stream)
    usage = (list(reply)[-1].response if stream else reply).usage
    return usage.input_tokens, usage.output_tokens


@pytest.mark.parametrize("ask", [_ask_responses, pytest.param(_ask_anthropic, marks=_needs_anthropic)], ids=["responses", "anthropic"])
@whole_and_streamed
def test_metrics_grow_by_what_the_provider_reported(shield, ask, stream, request):
    Counting.rng = random.Random(f"{SEED} {request.node.name}")
    for number in range(ROUNDS):
        before = _counted(shield)
        assert ask(shield, stream) == Counting.reported, "the client did not read the provider's counts"
        expected = tuple(old + new for old, new in zip(before, Counting.reported))
        deadline = time.monotonic() + 10  # counted after the reply has gone out
        while (now := _counted(shield)) != expected and time.monotonic() < deadline:
            time.sleep(0.02)
        assert now == expected, f"round {number} (seed {SEED}): /metrics went from {before} to {now}"
