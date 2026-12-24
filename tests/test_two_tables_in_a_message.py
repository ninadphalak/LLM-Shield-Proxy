"""Numbers under a heading are found in every table of a message, not only in the first one, at the
HTTP boundary."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
SSN = "522156497"
PHONE = "7113376"

client = TestClient(app)

PHONES = [["phone", "visits"], [PHONE, "12"]]
SSNS = [["name", "ssn"], ["Grace", SSN]]
FAXES = [["city", "fax"], ["Reno", "7113399"]]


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


def _csv(rows):
    return "".join(",".join(row) + "\n" for row in rows)


def _markdown(rows):
    lines = ["| " + " | ".join(row) + " |\n" for row in rows]
    return lines[0] + "|---" * len(rows[0]) + "|\n" + "".join(lines[1:])


@pytest.mark.parametrize("table", [_csv, _markdown])
@pytest.mark.parametrize(
    "between",
    ["\n", "", "\nAnd the second list, as asked.\n\n", "\nAnd the second list:\n\n", "\n## Second list\n\n"],
    ids=["blank line", "nothing", "sentence with a comma", "sentence", "Markdown heading"],
)
@pytest.mark.parametrize(
    "tables",
    [[PHONES, SSNS], [SSNS, PHONES], [PHONES, SSNS, FAXES], [SSNS, PHONES, FAXES]],
    ids=["phone, ssn", "ssn, phone", "phone, ssn, fax", "ssn, phone, fax"],
)
def test_a_number_under_the_heading_of_any_table_is_replaced(table, between, tables, httpx_mock):
    sent = _forwarded(between.join(map(table, tables)), httpx_mock)
    for number in (SSN, PHONE, "7113399"):
        assert number not in sent, sent


@pytest.mark.parametrize(
    "text",
    [
        f"phone,visits\r\n{PHONE},12\r\n\r\nname,ssn\r\nGrace,{SSN}\r\n",
        f'"phone","visits"\n"{PHONE}","12"\n\n"name","ssn"\n"Lopez, Grace","{SSN}"\n',
        f"phone\tvisits\tcity\n{PHONE}\t12\tReno\n\n\tname\tssn\n0\tGrace\t{SSN}\n",
        f"| phone | visits | city |\n|---|---|---|\n| {PHONE} | 12 | Reno |\n\n| # | name | ssn |\n|---|---|---|\n| 1 | Grace | {SSN} |",
        f"Here is the phone list, as asked:\nname,ssn\nGrace,{SSN}\n",
        f"city,phone,visits\nReno,{PHONE},12\n\nname,Q1 2025,ssn\nGrace,12,{SSN}\n",
    ],
    ids=["CRLF", "quotes", "tabs, first heading empty", "a # column", "a sentence before the first table", "a year in a heading"],
)
def test_other_forms_of_a_second_heading(text, httpx_mock):
    sent = _forwarded(text, httpx_mock)
    assert SSN not in sent and PHONE not in sent, sent


@pytest.mark.parametrize("gap", ["", "\n"], ids=["no gap", "blank line"])
def test_a_row_with_a_note_does_not_end_the_table(gap, httpx_mock):
    text = f"name,phone,notes\nAna,7113399,ok\n{gap}Cy,none,call back\nBo,{PHONE},ok\n"
    sent = _forwarded(text, httpx_mock)
    assert PHONE not in sent and "7113399" not in sent, sent
    assert "Cy,none,call back\nBo,[" in sent


def test_two_tables_with_no_such_heading_are_sent_unchanged(httpx_mock):
    text = "item,price\nA,1204500\n\norder,qty\n857436502,1500000\n\n| id | count |\n|---|---|\n| 857436503 | 1204501 |\n"
    assert _forwarded(text, httpx_mock) == text
