"""A Social Security number without dashes is found by its label, also when the label is the
heading of its column or the line above it, at the HTTP boundary.

Nine digits alone are sent unchanged ("Order 857436502"), also in a text that names an SSN
somewhere else.
"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
SSN = "536228147"
OTHER = "219099999"

client = TestClient(app)


@pytest.fixture(autouse=True)
def default_settings(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", False)


def _forwarded(text: str, httpx_mock) -> str:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    response = client.post("/v1/chat/completions", headers=BYOK, json=body)
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


LABELED = {
    "a CSV": f"name,ssn\nAna,{SSN}\nBo,{OTHER}\n",
    "a CSV with quotes and CRLF": f'"name","SSN","city"\r\n"Lopez, Ana","{SSN}","Reno"\r\n"Berg, Bo","{OTHER}","Troy"\r\n',
    "semicolons": f"employee_ssn;name\n{SSN};Ana\n{OTHER};Bo",
    "tabs": f"Name\tSocial Security Number\nAna\t{SSN}\nBo\t{OTHER}",
    "a Markdown table": f"| Name | SSN |\n|---|---|\n| Ana | {SSN} |\n| Bo | {OTHER} |",
    "the line above": f"Ana\nSocial Security Number\n{SSN}\n\nBo\nSSN:\n{OTHER}",
    "a list under a label": f"SSNs on file:\n- {SSN}\n- {OTHER}\n",
    "one column": f"ssn\n{SSN}\n{OTHER}\n",
}


@pytest.mark.parametrize("name", sorted(LABELED))
def test_an_ssn_under_its_label_never_reaches_the_provider(name, httpx_mock):
    sent = _forwarded(LABELED[name], httpx_mock)
    assert SSN not in sent and OTHER not in sent, sent


def test_only_the_ssn_column_of_a_staff_file_is_replaced(httpx_mock):
    text = (
        "Staff file, March\n\nname,ssn,start_date,salary,badge\n"
        f"Ana Lopez,{SSN},2019-03-12,1204500,857436502\nBo Berg,{OTHER},2020-07-01,98000,857436503\n"
    )
    sent = _forwarded(text, httpx_mock)
    first, second = sent.split("\n")[3:5]
    assert first.startswith("Ana Lopez,[") and first.endswith("],2019-03-12,1204500,857436502")
    assert second.startswith("Bo Berg,[") and second.endswith("],2020-07-01,98000,857436503")


@pytest.mark.parametrize(
    "text",
    [
        "Order 857436502 was split into 5 shipments.",
        "Never send your SSN by mail.\n\nOrder 857436502 was split into 5 shipments.",
        "Never send your SSN by mail.\nOrder 857436502 was split into 5 shipments.",
        "order,qty\n857436502,5\n\nname,ssn\n",
        "ssn,order\n,857436502\n",
        "The month ends on Friday.\n857436502 units were sold.",
        "item,tax,total\nA,1204500,13507500\nB,13507500,1204500\n",
        "item\tTax\tPayment\nA\t1204500\t13507500\n",
        "| Item | Tax |\n|---|---|\n| A | 1204500 |\n| B | 13507500 |",
        "Tax:\n1204500\n13507500\n",
        "day,visits\nx,1099\ny,857436502\n",
    ],
)
def test_nine_digits_with_no_label_of_their_own_are_sent_unchanged(text, httpx_mock):
    assert _forwarded(text, httpx_mock) == text


@pytest.mark.parametrize("name", ["a CSV", "a Markdown table", "the line above"])
def test_an_ssn_from_a_table_is_restored_in_a_streamed_reply(name, httpx_mock):
    def reply(request):
        content = json.loads(request.content)["messages"][-1]["content"]
        assert SSN not in content and OTHER not in content
        pieces = [content[at : at + 5] for at in range(0, len(content), 5)]
        events = [{"choices": [{"index": 0, "delta": {"content": piece}}]} for piece in pieces]
        body = "".join(f"data: {json.dumps(event)}\n\n" for event in events) + "data: [DONE]\n\n"
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body.encode())

    httpx_mock.add_callback(reply, method="POST", url=OPENAI_CHAT, is_reusable=True)
    for _turn in range(2):  # the second turn of a session gets the same values back
        response = client.post(
            "/v1/chat/completions",
            headers={**BYOK, "X-Session-ID": "ssn-table"},
            json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": LABELED[name]}]},
        )
        assert response.status_code == 200, response.text
        events = [line[6:] for line in response.text.splitlines() if line.startswith("data: {")]
        choices = [choice for event in events for choice in json.loads(event)["choices"]]
        assert "".join(choice["delta"].get("content") or "" for choice in choices) == LABELED[name]


@pytest.mark.parametrize("word", ["Tax", "Payment", "Billing", "Charge", "IRS", "Form 1099", "Credit"])
@pytest.mark.parametrize(
    "form",
    [
        "{word} {ssn}",
        "name,{word},qty\nAna,{ssn},5\n",
        "Name\t{word}\nAna\t{ssn}\n",
        "| Name | {word} |\n|---|---|\n| Ana | {ssn} |",
        "{word}:\n{ssn}\n",
    ],
    ids=["same line", "CSV", "tabs", "Markdown", "label line"],
)
def test_the_words_of_the_same_line_count_in_a_heading_for_nine_digits(form, word, httpx_mock):
    assert SSN not in _forwarded(form.format(word=word, ssn=SSN), httpx_mock)


def test_the_words_of_the_same_line_count_in_a_field_name_for_nine_digits(httpx_mock):
    fields = {"tax": SSN, "payment": {"value": OTHER}, "charge": "1204500", "billing": {"value": "13507500"}, "total": "857436502"}
    httpx_mock.add_response(method="POST", json={"content": []})
    call = {"type": "tool_use", "id": "t1", "name": "f", "input": fields}
    body = {"model": "claude-x", "max_tokens": 9, "messages": [{"role": "assistant", "content": [call]}]}
    response = client.post("/v1/messages", headers=BYOK, json=body)
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"][0]["input"]
    assert sent["tax"] != SSN and sent["payment"]["value"] != OTHER
    assert {name: sent[name] for name in ("charge", "billing", "total")} == {name: fields[name] for name in ("charge", "billing", "total")}
