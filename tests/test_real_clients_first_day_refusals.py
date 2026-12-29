"""What the real OpenAI and Anthropic SDKs show for a request the proxy refuses, and a model list at
Anthropic's address set in UPSTREAM_BASE_URL. The helpers are those of test_real_clients_under_each_profile.py.
"""

from __future__ import annotations

import json

import httpx
import pytest

from llm_shield_proxy.core.config import settings
from tests import test_real_clients_under_each_profile as real
from tests.recipe_harness import (
    CLIENT_KEY,
    EMAIL,
    PROMPT,
    StubHandler,
    running_anthropic_stub,
    running_proxy,
    running_stub,
)

openai, anthropic = real.openai, real.anthropic
if anthropic is None:
    pytest.skip("the anthropic package is not installed", allow_module_level=True)

HELD = "held-first-day-real-0001"
SPOKEN = b"RIFF invented audio for maria.lopez@example.org"


class Recorder(StubHandler):
    def do_GET(self) -> None:
        self.server.record(self.path, "")
        self.server.headers.append({name.lower(): value for name, value in self.headers.items()})
        self._json({"data": [{"id": "m", "type": "model", "display_name": "m", "created_at": "2026-12-01T10:00:00Z"}], "has_more": False})

    do_PUT = do_PATCH = do_GET


@pytest.fixture(scope="module")
def shield(tmp_path_factory):
    with running_stub(Recorder) as stub, running_proxy(stub.url, tmp_path_factory.mktemp("refusals")) as url:
        yield stub, url


CALLS = {
    "file": lambda sdk: sdk.files.create(file=("notes.txt", SPOKEN), purpose="assistants"),
    "large file": lambda sdk: sdk.files.create(file=("notes.txt", SPOKEN * 40_000), purpose="assistants"),
    "audio": lambda sdk: sdk.audio.transcriptions.create(file=("a.wav", SPOKEN), model="whisper-1"),
}


@pytest.mark.parametrize("name", CALLS)
def test_the_openai_sdk_shows_why_an_upload_is_refused(name, shield):
    stub, url = shield
    with pytest.raises(openai.BadRequestError, match="Call the provider directly for uploads, or send the content as JSON") as error:
        CALLS[name](real._openai_client(url))
    assert error.value.code == "multipart_not_supported"
    wrong = openai.OpenAI(base_url=f"{url}/v1", api_key="sk-wrong", max_retries=0)
    with pytest.raises(openai.AuthenticationError):
        CALLS[name](wrong)
    assert not stub.requests


@pytest.mark.parametrize("profile", ["balanced", "permissive"])
def test_a_multipart_put_or_patch_is_refused_under_a_profile(profile, tmp_path):
    upload = {"files": {"file": ("notes.txt", SPOKEN)}, "headers": {"Authorization": f"Bearer {CLIENT_KEY}"}}
    with running_stub(Recorder) as stub, running_proxy(stub.url, tmp_path, SHIELD_PROFILE=profile) as url:
        for method in ("PUT", "PATCH"):
            answer = httpx.request(method, f"{url}/v1/files/f1", **upload)
            assert (answer.status_code, answer.json()["error"]["code"]) == (400, "multipart_not_supported")
    assert not stub.requests


def test_the_openai_sdk_cannot_open_a_realtime_session(shield):
    """Its websocket package is installed in the proxy's environment too, so the server hands over a websocket."""
    websockets = real._sdk("websockets.exceptions")
    if websockets is None:
        pytest.skip("the websockets package is not installed")
    stub, url = shield
    with pytest.raises(websockets.InvalidStatus) as error:
        with real._openai_client(url).realtime.connect(model="gpt-realtime"):
            pass
    assert error.value.response.status_code == 426
    assert "Connect this client to the provider directly" in json.loads(error.value.response.body)["error"]["message"]
    assert not stub.requests


@pytest.mark.parametrize("held", [{"OPENAI_API_KEY": HELD}, {}], ids=["only an OpenAI key", "no key"])
def test_the_sdks_name_the_missing_key_of_their_own_provider(held, tmp_path):
    with running_stub(Recorder) as stub, running_proxy({"openai": stub.url}, tmp_path, **held) as url:
        messages = anthropic.Anthropic(base_url=url, api_key=CLIENT_KEY).messages
        with pytest.raises(anthropic.BadRequestError, match="Set ANTHROPIC_API_KEY on the proxy"):
            messages.create(model="claude-x", max_tokens=5, messages=[{"role": "user", "content": "hi"}])
        if real.genai is not None:
            gemini = real.genai.Client(api_key=CLIENT_KEY, http_options={"base_url": url})
            with pytest.raises(real.genai.errors.ClientError, match="Set GEMINI_API_KEY on the proxy"):
                gemini.models.generate_content(model="gemini-x", contents="hi")
    assert not stub.requests


def test_the_anthropic_sdk_lists_models_at_the_plain_address(tmp_path):
    with running_anthropic_stub(tmp_path) as (stub, reach):
        stub.RequestHandlerClass = Recorder
        with running_proxy("https://api.anthropic.com", tmp_path, UPSTREAM_API_KEY=HELD, **reach) as url:
            assert [model.id for model in anthropic.Anthropic(base_url=url, api_key=CLIENT_KEY).models.list()] == ["m"]
            plain = openai.OpenAI(base_url=f"{url}/v1", api_key=CLIENT_KEY)  # sends a Bearer key and no version
            assert plain.models.list().data
    assert len(stub.headers) == 2
    for headers in stub.headers:
        assert headers["x-api-key"] == HELD and "authorization" not in headers
        assert CLIENT_KEY not in json.dumps(headers)
    assert stub.headers[0]["anthropic-version"]  # the SDK's own is kept; the other client sent none
    assert stub.headers[1]["anthropic-version"] == settings.ANTHROPIC_API_VERSION


def test_the_openai_sdk_at_anthropics_address_keeps_its_bearer_key(tmp_path):
    """Set up as Anthropic's page on OpenAI SDK compatibility shows, with a model name the proxy does not convert."""
    with running_anthropic_stub(tmp_path) as (stub, reach):
        with running_proxy("https://api.anthropic.com", tmp_path, UPSTREAM_API_KEY=HELD, **reach) as url:
            chat = openai.OpenAI(base_url=f"{url}/v1/", api_key=CLIENT_KEY, max_retries=0).chat.completions
            reply = chat.create(model="my-alias", messages=[{"role": "user", "content": PROMPT}])
    assert EMAIL in reply.choices[0].message.content
    ((path, body),), (headers,) = stub.requests, stub.headers
    assert path == "/v1/chat/completions" and EMAIL not in body
    assert headers["authorization"] == f"Bearer {HELD}"
    assert not {"x-api-key", "anthropic-version"} & headers.keys() and CLIENT_KEY not in json.dumps(headers)
