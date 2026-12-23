"""On the Envoy listener a stand-in inside a URL of the reply body stays, and one beside it is restored."""

from __future__ import annotations

import json
import re
import secrets

import pytest

pytest.importorskip("grpclib", reason="ext_proc needs the ext-proc extra")

from llm_shield_proxy.api.grpc_service import ExtProcService  # noqa: E402
from llm_shield_proxy.core.config import settings  # noqa: E402
from llm_shield_proxy.engines import crypto_vault  # noqa: E402
from tests.test_ext_proc_answers_every_message import _body, _body_text, _Stream  # noqa: E402

EMAIL = "maria.lindqvist@example.org"


class _Provider(_Stream):
    """Envoy's side of one exchange: the reply is written with the stand-in the request got."""

    reply = b""

    async def recv_message(self):
        if len(self.responses) == 1:
            sent = self.responses[0].request_body.response.body_mutation.body.decode()
            tag = re.search(r"mail (\S+) end", json.loads(sent)["messages"][0]["content"])[1]
            text = {"content": f"see https://e.example/{tag}", "to": tag, "note": f"line\nto {tag}"}
            self.tag, self.reply = tag, json.dumps(text, separators=(",", ":")).encode()
            self.requests = [_body("response_body", self.reply[:40], False), _body("response_body", self.reply[40:], True)]
        return await super().recv_message()


@pytest.mark.asyncio
async def test_a_compact_json_body_is_read_as_json(monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", secrets.token_hex(32))
    crypto_vault.zeroize_crypto_material()
    try:
        request = json.dumps({"model": "m", "messages": [{"role": "user", "content": f"mail {EMAIL} end"}]})
        stream = _Provider([_body("request_body", request.encode(), True)])
        await ExtProcService().process(stream)  # type: ignore[arg-type]
    finally:
        crypto_vault.zeroize_crypto_material()
    parts = zip(stream.responses[1:], [stream.reply[:40], stream.reply[40:]])
    answer = json.loads(b"".join(_body_text(response, "response_body", part) for response, part in parts))
    assert answer == {"content": f"see https://e.example/{stream.tag}", "to": EMAIL, "note": f"line\nto {EMAIL}"}
