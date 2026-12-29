"""/v1/guard/redact on a text that is JSON (a tool call's arguments): the escape before a value stays."""

import json

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)
BS = chr(92)
EMAIL = "jane.doe@example.com"


@pytest.mark.parametrize("letter", ["n", "t"])
def test_an_email_after_a_word_and_an_escape_round_trips(monkeypatch, letter):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    headers = {"Authorization": "Bearer dev-key", "X-Session-ID": f"guard-json-{letter}"}
    text = '{"n":"line one' + BS + letter + EMAIL + '"}'

    redacted = client.post("/v1/guard/redact", headers=headers, json={"texts": [text]}).json()["texts"][0]
    restored = client.post("/v1/guard/rehydrate", headers=headers, json={"texts": [redacted]}).json()["texts"][0]

    assert EMAIL not in redacted
    assert json.loads(redacted)["n"].startswith(json.loads('"line one' + BS + letter + '"'))
    assert restored == text
