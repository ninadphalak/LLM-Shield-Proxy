"""A role's settings on Gemini and Ollama native replies that are not streamed.

A native reply was restored in a worker thread that did not see the request's context, so a
role's REDACTION_ALLOW_VALUES and REDACTION_DISABLED_TYPES were read from the global settings
there. It now runs in the request's context, as the other reply paths do.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.core.config import settings
from tests.test_native_replies_are_restored import UPSTREAM
from tests.test_redaction_choices_on_replies import ALLOWED, OTHER, PHONE, REPLY, client, roles  # noqa: F401

GEMINI = "/v1beta/models/gemini-2.5-flash:generateContent"
OLLAMA = "/api/chat"


def _served(route: str, headers: dict, httpx_mock, monkeypatch) -> str:
    """The reply text the client gets when the provider answers with REPLY."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    if route == "gemini":
        path = GEMINI
        reply = {"candidates": [{"content": {"parts": [{"text": REPLY}], "role": "model"}, "index": 0, "finishReason": "STOP"}]}
        request = {"contents": [{"role": "user", "parts": [{"text": "hello"}]}]}
    else:
        path = OLLAMA
        reply = {"model": "llama3.2", "message": {"role": "assistant", "content": REPLY}, "done": True}
        request = {"model": "llama3.2", "stream": False, "messages": [{"role": "user", "content": "hello"}]}
    httpx_mock.add_response(method="POST", url=UPSTREAM + path, json=reply)
    response = client.post(path, headers=headers, json=request)
    assert response.status_code == 200, response.text
    body = response.json()
    if route == "gemini":
        return body["candidates"][0]["content"]["parts"][0]["text"]
    return body["message"]["content"]


@pytest.mark.parametrize("route", ["gemini", "ollama"])
def test_a_role_that_allows_a_value_and_turns_phone_off_sees_it_on_a_native_reply(route, roles, httpx_mock, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "")
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "")
    heads = roles({"keep": {"REDACTION_ALLOW_VALUES": [ALLOWED], "REDACTION_DISABLED_TYPES": ["PHONE"]}})

    seen = _served(route, heads["keep"], httpx_mock, monkeypatch)

    assert ALLOWED in seen and PHONE in seen and OTHER not in seen, seen


@pytest.mark.parametrize("route", ["gemini", "ollama"])
def test_a_strict_role_is_not_loosened_by_the_global_settings_on_a_native_reply(route, roles, httpx_mock, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", ALLOWED)
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "PHONE")
    heads = roles({"strict": {"REDACTION_ALLOW_VALUES": [], "REDACTION_DISABLED_TYPES": []}})

    seen = _served(route, heads["strict"], httpx_mock, monkeypatch)

    assert ALLOWED not in seen and PHONE not in seen and OTHER not in seen, seen
