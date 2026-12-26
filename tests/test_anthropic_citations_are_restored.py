"""Values the proxy replaced come back restored in the citations of an Anthropic reply.

A request that sends documents or search results with citations enabled gets citations
that quote them as the provider saw them: with stand-ins. The text block was restored, but
`cited_text`, `document_title`, a search result's `title` and `source` kept the stand-in, so
the client showed a made-up value as a quote from its own document. Streamed replies carry
each citation whole in one `citations_delta` event.

Restored: `cited_text`, `document_title`, `title`, and `source` of a search_result_location.
In a stream, passed on as sent: `url`, `encrypted_index`, `file_id`, indices, and fields not
listed. A reply that is not streamed is restored in every string (see `streaming.reply_restore`).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

EMAIL = "jane.doe.4821@example.com"
OTHER = "omar.haddad.77@example.org"
MODEL_EMAIL = "written.by.model@example.net"
UPSTREAM = "https://api.anthropic.com"
# Built at run time: a provider-shaped key in the source is what secret scanners match.
CALLER_KEY = "sk-" + "ant-" + "api03-" + "citations-test-key"

client = TestClient(app)


def _request(stream: bool) -> Dict[str, Any]:
    return {
        "model": "claude-sonnet-4-5",
        "max_tokens": 64,
        "stream": stream,
        "messages": [{"role": "user", "content": [
            {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": f"Invoice for {EMAIL}"},
             "title": f"Invoice {EMAIL}", "citations": {"enabled": True}},
            {"type": "document", "source": {"type": "content", "content": [{"type": "text", "text": f"Contact {OTHER}"}]},
             "title": "Contacts", "citations": {"enabled": True}},
            {"type": "search_result", "source": f"https://crm.example.com/u/{OTHER}", "title": f"Customer {OTHER}",
             "content": [{"type": "text", "text": f"Owner {OTHER}"}], "citations": {"enabled": True}},
            {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "The sky is blue."},
             "title": "Plain", "citations": {"enabled": True}},
            {"type": "text", "text": "Who is billed?"},
        ]}],
    }


def _citations(sent: Dict[str, Any]) -> List[Dict[str, Any]]:
    """What the provider would cite, built from what reached it."""
    doc, custom, result, plain = sent["messages"][0]["content"][:4]
    assert EMAIL not in json.dumps(sent) and OTHER not in json.dumps(sent)
    stand_in = doc["source"]["data"].removeprefix("Invoice for ")
    quoted = custom["source"]["content"][0]["text"]
    return [
        {"type": "char_location", "cited_text": doc["source"]["data"], "document_index": 0, "document_title": doc["title"],
         "start_char_index": 0, "end_char_index": len(doc["source"]["data"]), "file_id": None, "x_new_field": {"note": stand_in}},
        {"type": "page_location", "cited_text": doc["source"]["data"], "document_index": 0, "document_title": doc["title"],
         "start_page_number": 1, "end_page_number": 2, "file_id": None},
        {"type": "content_block_location", "cited_text": quoted, "document_index": 1, "document_title": custom["title"],
         "start_block_index": 0, "end_block_index": 1, "file_id": None},
        {"type": "search_result_location", "cited_text": result["content"][0]["text"], "search_result_index": 0,
         "source": result["source"], "title": result["title"], "start_block_index": 0, "end_block_index": 1},
        {"type": "web_search_result_location", "cited_text": f"Page about {stand_in}", "title": f"Profile {stand_in}",
         "url": f"https://example.com/p?q={stand_in}", "encrypted_index": "Eo8BCioIAhgB"},
        {"type": "char_location", "cited_text": plain["source"]["data"], "document_index": 3, "document_title": "Plain",
         "start_char_index": 0, "end_char_index": 16, "file_id": None},
        {"type": "web_search_result_location", "cited_text": f"Write to {MODEL_EMAIL}", "title": None,
         "url": "https://example.com/m", "encrypted_index": "Eo8BCioIAhgC"},
    ]


def _sse(events: List[Dict[str, Any]]) -> bytes:
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def _provider(seen: List[List[Dict[str, Any]]]):
    def answer(request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)
        cites = _citations(sent)
        seen.append(cites)
        if not sent.get("stream"):
            return httpx.Response(200, json={
                "id": "msg_1", "type": "message", "role": "assistant", "model": "stub", "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "See the documents.", "citations": cites}],
                "usage": {"input_tokens": 1, "output_tokens": 1},
            })
        events = [
            {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "stub",
                                                  "content": [], "usage": {"input_tokens": 1, "output_tokens": 0}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": "", "citations": []}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "See the documents."}},
            *({"type": "content_block_delta", "index": 0, "delta": {"type": "citations_delta", "citation": c}} for c in cites),
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}},
            {"type": "message_stop"},
        ]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_sse(events))
    return answer


def _call(httpx_mock, monkeypatch, stream: bool, redact: bool):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)
    seen: List[List[Dict[str, Any]]] = []
    httpx_mock.add_callback(_provider(seen), method="POST", url=f"{UPSTREAM}/v1/messages")
    response = client.post("/v1/messages", headers={"x-api-key": CALLER_KEY, "anthropic-version": "2023-06-01"},
                           json=_request(stream))
    assert response.status_code == 200, response.text
    if not stream:
        return response, response.json()["content"][0]["citations"], seen[0]
    got = [
        json.loads(line[5:])["delta"]["citation"]
        for line in response.text.splitlines()
        if line.startswith("data:") and '"citations_delta"' in line
    ]
    return response, got, seen[0]


@pytest.mark.parametrize("stream", [False, True], ids=["json", "streamed"])
@pytest.mark.parametrize("redact", [False, True], ids=["restore-only", "with-response-redaction"])
def test_every_citation_type_gets_the_callers_values_back(httpx_mock, monkeypatch, stream, redact):
    _response, got, sent = _call(httpx_mock, monkeypatch, stream, redact)
    stand_in = sent[0]["x_new_field"]["note"]

    assert len(got) == len(sent)
    char, page, block, result, web, plain, model = got
    for cite in (char, page):
        assert cite["cited_text"] == f"Invoice for {EMAIL}"
        assert cite["document_title"] == f"Invoice {EMAIL}"
    # Two citations, two different values, each restored to its own.
    assert block["cited_text"] == f"Contact {OTHER}"
    assert block["document_title"] == "Contacts"
    assert result["cited_text"] == f"Owner {OTHER}"
    assert result["title"] == f"Customer {OTHER}"
    assert result["source"] == f"https://crm.example.com/u/{OTHER}"
    assert web["cited_text"] == f"Page about {EMAIL}" and web["title"] == f"Profile {EMAIL}"
    # In a stream, addresses, opaque references, ids, indices and unknown fields go back as sent.
    # A whole reply is restored in every string, but not inside a URL the caller did not send.
    assert web["url"] == (sent[4]["url"] if stream else sent[4]["url"].replace(stand_in, "[EMAIL_REDACTED]"))
    assert web["encrypted_index"] == sent[4]["encrypted_index"]
    assert char["x_new_field"] == {"note": stand_in if stream else EMAIL}
    for mine, theirs in zip(got, sent):
        for key in ("type", "document_index", "start_char_index", "end_char_index", "start_page_number",
                    "end_page_number", "start_block_index", "end_block_index", "search_result_index", "file_id"):
            assert mine.get(key) == theirs.get(key)
    # A citation with nothing replaced in it is untouched.
    assert plain == sent[5]
    # Text the model wrote is scanned like the text block when response redaction is on.
    assert (MODEL_EMAIL in model["cited_text"]) is not redact


def test_a_streamed_citation_with_nothing_to_restore_keeps_the_providers_bytes(httpx_mock, monkeypatch):
    response, _got, sent = _call(httpx_mock, monkeypatch, stream=True, redact=False)
    plain_event = {"type": "content_block_delta", "index": 0, "delta": {"type": "citations_delta", "citation": sent[5]}}
    assert f"event: content_block_delta\ndata: {json.dumps(plain_event)}\n\n" in response.text


# One value of each kind the request side replaces. Key-shaped values are built at run time.
_KINDS = {
    "email": EMAIL,
    "phone": "+1 415 555 0132",
    "ssn": "123-45-6789",
    "card": "4111 1111 1111 1111",
    "aws-key": "AKIA" + "QX7RT2LMNB4KD3ZP",
    "iban": "DE89 3704 0044 0532 0130 00",
}


@pytest.mark.parametrize("value", list(_KINDS.values()), ids=list(_KINDS))
def test_a_search_results_source_and_title_never_reach_the_provider_and_come_back(httpx_mock, monkeypatch, value):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    seen: List[Dict[str, Any]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)
        seen.append(sent)
        result = sent["messages"][0]["content"][0]
        cite = {"type": "search_result_location", "cited_text": result["content"][0]["text"], "search_result_index": 0,
                "source": result["source"], "title": result["title"], "start_block_index": 0, "end_block_index": 1}
        return httpx.Response(200, json={
            "id": "msg_1", "type": "message", "role": "assistant", "model": "stub", "stop_reason": "end_turn",
            "content": [{"type": "text", "text": "Found it.", "citations": [cite]}],
            "usage": {"input_tokens": 1, "output_tokens": 1},
        })

    httpx_mock.add_callback(answer, method="POST", url=f"{UPSTREAM}/v1/messages")
    source, title = f"Record source {value}", f"Record of {value}"
    response = client.post("/v1/messages", headers={"x-api-key": CALLER_KEY, "anthropic-version": "2023-06-01"}, json={
        "model": "claude-sonnet-4-5", "max_tokens": 64,
        "messages": [{"role": "user", "content": [
            {"type": "search_result", "source": source, "title": title,
             "content": [{"type": "text", "text": f"Owner {value}"}], "citations": {"enabled": True}},
            {"type": "text", "text": "Who owns it?"},
        ]}],
    })
    assert response.status_code == 200, response.text
    result = seen[0]["messages"][0]["content"][0]
    assert value not in result["source"] and value not in result["title"]
    cite = response.json()["content"][0]["citations"][0]
    assert (cite["source"], cite["title"], cite["cited_text"]) == (source, title, f"Owner {value}")


def test_citations_inside_a_streamed_block_start_keep_the_stream_whole(httpx_mock, monkeypatch):
    """Anthropic sends `citations: []` in a text block's start. A gateway may put citations there.

    The stream still reads, the block's text is restored, and the citations go on with their
    shape. Restoring values inside them is not done yet.
    """
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)

    def answer(request: httpx.Request) -> httpx.Response:
        data = json.loads(request.content)["messages"][0]["content"][0]["source"]["data"]
        cite = {"type": "char_location", "cited_text": data, "document_index": 0, "document_title": "T",
                "start_char_index": 0, "end_char_index": len(data), "file_id": None}
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_sse([
            {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "stub",
                                                  "content": [], "usage": {"input_tokens": 1, "output_tokens": 0}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": data, "citations": [cite]}},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_stop"},
        ]))

    httpx_mock.add_callback(answer, method="POST", url=f"{UPSTREAM}/v1/messages")
    response = client.post("/v1/messages", headers={"x-api-key": CALLER_KEY, "anthropic-version": "2023-06-01"}, json={
        "model": "claude-sonnet-4-5", "max_tokens": 64, "stream": True,
        "messages": [{"role": "user", "content": [
            {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": f"Invoice for {EMAIL}"},
             "citations": {"enabled": True}},
            {"type": "text", "text": "Who is billed?"},
        ]}],
    })
    assert response.status_code == 200, response.text
    events = [json.loads(line[5:]) for line in response.text.splitlines() if line.startswith("data:")]
    assert [e["type"] for e in events] == [
        "message_start", "content_block_start", "content_block_delta", "content_block_stop", "message_stop"]
    start = events[1]["content_block"]
    text = start["text"] + "".join(e["delta"]["text"] for e in events if e["type"] == "content_block_delta")
    assert text == f"Invoice for {EMAIL}"
    [cite] = start["citations"]
    assert (cite["type"], cite["document_index"], cite["start_char_index"]) == ("char_location", 0, 0)


def _stream_with_only_a_citation(httpx_mock, monkeypatch, redact: bool):
    """A streamed reply whose first content is a citation, with the stream's window ceiling at 0.

    Windows are never closed during a stream, so a citation finds no open window to scan with
    only when none was opened before it and the ceiling allows no new one.
    """
    from llm_shield_proxy.streaming import streaming

    monkeypatch.setattr(streaming, "MAX_STREAM_WINDOWS", 0)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)
    stand_ins: List[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        data = json.loads(request.content)["messages"][0]["content"][0]["source"]["data"]
        stand_ins.append(data)
        cite = {"type": "char_location", "cited_text": f"{data}; write to {MODEL_EMAIL}", "document_index": 0,
                "document_title": "T", "start_char_index": 0, "end_char_index": len(data), "file_id": None}
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_sse([
            {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "stub",
                                                  "content": [], "usage": {"input_tokens": 1, "output_tokens": 0}}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "citations_delta", "citation": cite}},
            {"type": "message_stop"},
        ]))

    httpx_mock.add_callback(answer, method="POST", url=f"{UPSTREAM}/v1/messages")
    response = client.post("/v1/messages", headers={"x-api-key": CALLER_KEY, "anthropic-version": "2023-06-01"}, json={
        "model": "claude-sonnet-4-5", "max_tokens": 64, "stream": True,
        "messages": [{"role": "user", "content": [
            {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": f"Invoice for {EMAIL}"},
             "citations": {"enabled": True}},
            {"type": "text", "text": "Who is billed?"},
        ]}],
    })
    assert response.status_code == 200, response.text
    return response, stand_ins[0]


def test_a_citation_that_cannot_be_scanned_ends_the_stream(httpx_mock, monkeypatch):
    """With response redaction on, a citation past the window ceiling is never passed on unscanned."""
    response, stand_in = _stream_with_only_a_citation(httpx_mock, monkeypatch, redact=True)

    data = [line[5:].strip() for line in response.text.splitlines() if line.startswith("data:")]
    # The error every stream capacity limit ends with, as an event of the Messages API.
    assert response.text.split("\n\n")[-2].startswith("event: error\ndata: ") and "[DONE]" not in response.text
    error = json.loads(data[-1])["error"]
    assert (error["type"], error["code"]) == ("shield_stream_aborted", "stream_aborted")
    assert "citations_delta" not in response.text
    for value in (MODEL_EMAIL, EMAIL, stand_in):
        assert value not in response.text


def test_without_response_redaction_the_same_citation_is_restored(httpx_mock, monkeypatch):
    response, stand_in = _stream_with_only_a_citation(httpx_mock, monkeypatch, redact=False)

    [cite] = [
        json.loads(line[5:])["delta"]["citation"]
        for line in response.text.splitlines()
        if line.startswith("data:") and '"citations_delta"' in line
    ]
    assert cite["cited_text"] == f"Invoice for {EMAIL}; write to {MODEL_EMAIL}"
    assert stand_in not in response.text
    assert "stream_aborted" not in response.text
