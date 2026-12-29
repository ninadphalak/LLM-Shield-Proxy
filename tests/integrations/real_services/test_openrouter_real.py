"""The proxy of this checkout in front of the real OpenRouter, with the real `openai` client.

Every other test plays the provider itself. This one calls openrouter.ai with a free model and
made-up data, once a day in `.github/workflows/real-services.yml`. It runs only when
RUN_REAL_SERVICES=true and OPENROUTER_API_KEY is set.

Free models come and go and are rate limited, so a model that does not answer is passed over.
The test fails when a model answered with a wrong value, or OpenRouter refused the key. It is
skipped when no free model could complete the three calls.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Any

import pytest

from tests.recipe_harness import CLIENT_KEY, running_proxy

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_REAL_SERVICES") != "true" or not os.environ.get("OPENROUTER_API_KEY"),
    reason="calls the real OpenRouter: needs RUN_REAL_SERVICES=true and OPENROUTER_API_KEY",
)

OPENROUTER = "https://openrouter.ai/api/v1"
EMAIL = "sarah.connor@example.com"
PHONE = "+1 415 555 0132"
REPEAT = f"Repeat exactly, nothing else: {EMAIL} and {PHONE}"
SPELL = f"Spell the part before the @ of this address with a dash between every character, nothing else: {EMAIL}"
MODELS_TO_TRY = 5
# Reasoning models spend the limit on reasoning first and return no text when it is small.
MAX_TOKENS = 4000


class NoAnswer(Exception):
    """The model did not do what was asked, so there is nothing to judge."""


def free_models() -> list[str]:
    with urllib.request.urlopen(f"{OPENROUTER}/models", timeout=60) as response:
        listed = json.load(response)["data"]
    return [model["id"] for model in listed if model["id"].endswith(":free")][:MODELS_TO_TRY]


def ask(client: Any, model: str, prompt: str, stream: bool = False) -> str:
    reply = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        max_tokens=MAX_TOKENS,
        stream=stream,
    )
    parts, finish = [], None
    for chunk in reply if stream else [reply]:
        # OpenRouter reports a model that could not be served inside a 200 reply too, with no choices.
        for choice in chunk.choices or []:
            message = choice.delta if stream else choice.message
            parts.append((message.content if message else None) or "")
            finish = choice.finish_reason or finish
    text = "".join(parts)
    if not text.strip() or finish in ("length", "error"):
        raise NoAnswer(f"no complete text, finish reason {finish!r}")
    return text


def check_repeated(text: str, how: str) -> None:
    """Both values are in the reply. Another address or number in their place is a failure."""
    if EMAIL in text and PHONE in text:
        return
    addresses = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", text)
    numbers = re.findall(r"\+?\d[\d ().-]{6,}\d", text)
    wrong = [found for found in addresses if found != EMAIL] + [found for found in numbers if found != PHONE]
    assert not wrong, f"{how}: the reply holds {wrong} and not the values that were sent: {text!r}"
    raise NoAnswer("the model did not repeat both values")


def check_spelled(text: str) -> None:
    """The model spelled what it received. It received a stand-in, so this is not the real name."""
    joined = re.sub(r"\s*[-\u2010-\u2015]\s*", "-", text.lower())
    spelled = re.findall(r"(?<![a-z0-9])(?:[a-z0-9._]-){3,}[a-z0-9._](?![a-z0-9])", joined)
    if not spelled:
        raise NoAnswer("the model did not spell anything out")
    letters = re.sub(r"[^a-z]", "", "".join(spelled))
    assert "sarahconnor" not in letters, f"the provider received the real address: {text!r}"


def test_the_values_come_back_and_openrouter_does_not_get_them(tmp_path) -> None:
    from openai import APIError, AuthenticationError, OpenAI

    try:
        models = free_models()
    except OSError as error:
        pytest.skip(f"the list of models could not be read: {type(error).__name__}")
    if not models:
        pytest.skip("OpenRouter lists no free model")

    passed_over = []
    key = os.environ["OPENROUTER_API_KEY"]
    with running_proxy(OPENROUTER, tmp_path, UPSTREAM_API_KEY=key) as url:
        client = OpenAI(base_url=f"{url}/v1", api_key=CLIENT_KEY, timeout=90, max_retries=0)
        for model in models:
            try:
                check_repeated(ask(client, model, REPEAT), f"{model}, not streamed")
                check_repeated(ask(client, model, REPEAT, stream=True), f"{model}, streamed")
                check_spelled(ask(client, model, SPELL))
            except AuthenticationError:
                pytest.fail("OpenRouter refused the key in OPENROUTER_API_KEY (HTTP 401)", pytrace=False)
            # A rate limit (429), no endpoint for the model (404), a provider error or a time-out.
            # Only the kind is kept: the log of a public run must not repeat what an error holds.
            except (APIError, NoAnswer) as error:
                status = getattr(error, "status_code", None)
                passed_over.append(f"{model}: {error if isinstance(error, NoAnswer) else type(error).__name__} {status or ''}")
                print(f"passed over {passed_over[-1]}")
            else:
                print(f"passed with {model}")
                return
    pytest.skip("no free model completed the three calls: " + "; ".join(passed_over))
