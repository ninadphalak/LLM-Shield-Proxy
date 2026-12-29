"""Reply scanning keeps every id field that the installed OpenAI, Anthropic and Gemini SDKs know.

The fields are read from the SDKs' response types (tests/sdk_id_fields.py, which also says what it cannot
see: among others names that end in `_url` or `_cursor`). Each one gets a random id that the detectors take for a key, and the reply must come back as sent. A new SDK
version with an id at a place that `_RESOURCES` of `streaming/provider_values.py` does not name fails
here. Fix: add the steps from the top of the reply to that table, or, where a model, a tool or the caller
wrote what is there, to `WRITTEN` below.

The `container-tests` job of ci.yml runs this with fixed SDK versions, and the weekly tool-recipes
workflow with the newest ones. Both set SHIELD_REQUIRE_SDKS=1.
"""

from __future__ import annotations

import os
import re

import pytest

from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.provider_values import reply_place
from llm_shield_proxy.streaming.streaming import (
    SSERehydrationBuffer,
    _redact_sibling_strings,
    redact_model_originated_text,
    redact_model_originated_tree,
)
from tests.sdk_id_fields import IdField, id_fields

# The detectors take it for a key. Not a real one: made for this test.
ID = "call_Zk3vQ9xLw7TnB2rYp5HsD8mc"
# Fields named like an id in what a tool returned or the model asked for: these are scanned.
WRITTEN = re.compile(
    r"(^|\.)((item|output|data|instructions)\.output\.(annotations\.)?(file_id|container_id)"  # of a tool call item
    r"|functionCall\.name|functionResponse\..*|(content|content_block)\.content\.citations\.file_id)$"
)
# One item of a conversation is the reply itself, so its `output` is at the top. The secret of a cancelled session is of no use.
SCANNED_ANYWAY = {
    ("/conversations/x1/items/x1", "output.file_id"), ("/conversations/x1/items/x1", "output.annotations.file_id"),
    ("/chatkit/sessions/x1/cancel", "client_secret"),
}  # fmt: skip
# Resources whose ids are not all in the table yet: administration, and agents that the provider hosts.
NOT_YET = {
    "openai": {"agents", "organization", "projects", "safety", "vaults", "webhook_endpoints"},
    "anthropic": {
        "agents", "compliance", "deployment_runs", "deployments", "dreams", "environments", "memory_stores", "organizations",
        "sessions", "tunnels", "user_profiles", "vaults",
    },
    "gemini": set(),
}  # fmt: skip
# (at least so many fields, some of them), so that a reader that finds nothing does not pass
FOUND = {
    "openai": (3000, {
        ("/vector_stores/x1/search", "data.file_id"), ("/fine_tuning/jobs/x1", "organization_id"),
        ("/responses", "response.previous_response_id"), ("/threads/x1/runs", "delta.content.image_file.file_id"),
        ("/realtime/client_secrets", "value"), ("/realtime/sessions", "client_secret.value"), ("/chatkit/sessions", "client_secret"),
    }),
    "anthropic": (1000, {("/v1/messages", "content.citations.file_id"), ("/v1/files", "next_page"), ("/v1/messages/batches/x1", "results_url"),
        ("/v1/messages", "stop_details.resumption.token"),}),
    "gemini": (150, {
        ("/v1beta/cachedContents", "name"), ("/v1beta/files", "files.uri"), ("/v1beta/files", "nextPageToken"),
        ("/v1beta/models/m/operations/o", "response.generateVideoResponse.generatedSamples.video.uri"),
    }),
}  # fmt: skip


def _is_kept(field: IdField) -> bool:
    reply, place = field.reply(ID), reply_place(field.path)
    streamed = _redact_sibling_strings(reply, SSERehydrationBuffer(Vault()), skip_content=False, place=place)
    return redact_model_originated_tree(reply, Vault(), place=place) == reply == streamed


def _is_written(field: IdField) -> bool:
    return bool(WRITTEN.search(field.name)) or (field.path, field.name) in SCANNED_ANYWAY


@pytest.mark.parametrize("sdk", NOT_YET)
def test_every_id_field_of_the_sdk_is_kept(sdk):
    try:
        fields = id_fields(sdk)
    except ImportError:
        if os.environ.get("SHIELD_REQUIRE_SDKS") == "1":
            raise
        pytest.skip(f"the {sdk} SDK is not installed")
    assert redact_model_originated_text(ID, Vault()) != ID
    least, known = FOUND[sdk]
    assert len(fields) > least and known <= {(field.path, field.name) for field in fields}

    lost: dict[str, set[str]] = {}
    for field in fields:
        if _is_kept(field) is _is_written(field):
            word = re.sub(r"^/(upload/)?(v1(beta)?/)?", "", field.path).partition("/")[0]
            lost.setdefault(word, set()).add(f"{field.path} {field.name}")
    assert {word: sorted(names) for word, names in lost.items() if word not in NOT_YET[sdk]} == {}
    assert set(lost) >= NOT_YET[sdk], "all ids of a resource are kept now: take it out of NOT_YET"
