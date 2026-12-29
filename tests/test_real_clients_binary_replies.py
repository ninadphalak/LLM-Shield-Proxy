"""Speech with the real OpenAI SDK through a running proxy, under each SHIELD_PROFILE.

The stand-in sends new random bytes of 2 kB to 2 MB in every round, and the SDK must read exactly
these. REAL_CLIENTS_SEED=<seed> repeats a run; the shared parts are in
tests/test_real_clients_under_each_profile.py.
"""

from __future__ import annotations

import json
import random
from typing import Iterator

import pytest

from tests import test_real_clients_under_each_profile as clients
from tests.recipe_harness import CLIENT_KEY, Stub, StubHandler, running_proxy, running_stub

# A type for each format, and how such a file begins. OpenAI's API description names
# application/octet-stream for speech, so one format has it here.
FORMATS = {
    "mp3": ("audio/mpeg", b"ID3\x04\0\0\0\0\0\0"),
    "wav": ("audio/wav", b"RIFF\xff\xff\xff\xffWAVEfmt "),
    "opus": ("audio/opus", b"OggS\0\x02"),
    "pcm": ("application/octet-stream", bytes(480)),
}


class Speaker(StubHandler):
    rng = random.Random(clients.SEED)
    sent = b""

    def do_POST(self) -> None:
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        kind, start = FORMATS[asked["response_format"]]
        type(self).sent = body = start + self.rng.randbytes(int(2 ** self.rng.uniform(11, 21)))
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def provider() -> Iterator[Stub]:
    with running_stub(Speaker) as stub:
        yield stub


@pytest.fixture(scope="module", params=clients.PROFILES)
def shield(request: pytest.FixtureRequest, provider: Stub, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    folder = tmp_path_factory.mktemp(request.param)
    with running_proxy(provider.url, folder, SHIELD_PROFILE=request.param) as url:
        yield url


@pytest.mark.parametrize("form", FORMATS)
@pytest.mark.parametrize("way", ["read", "with_streaming_response"])
def test_speech_arrives_byte_for_byte(shield, form, way):
    ask = {"model": "tts-1", "voice": "alloy", "input": "Hello", "response_format": form}
    with clients.openai.OpenAI(api_key=CLIENT_KEY, base_url=f"{shield}/v1", max_retries=0) as client:
        for number in range(clients.ROUNDS):
            if way == "read":
                got = client.audio.speech.create(**ask).read()
            else:
                with client.audio.speech.with_streaming_response.create(**ask) as reply:
                    got = b"".join(reply.iter_bytes())
            sent = Speaker.sent
            assert got == sent, f"round {number}, seed {clients.SEED}: sent {len(sent)} bytes, received {len(got)}"
