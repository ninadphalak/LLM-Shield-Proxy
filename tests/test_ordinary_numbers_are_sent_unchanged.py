"""Ordinary numbers reach the provider as written, and phone numbers do not, at the HTTP boundary.

A model that is asked about a table has to get the numbers of the table. A bare number with no
phone, identity or card word near it, over it as a heading or as the name of its JSON field is
sent unchanged, unless its digits form a phone number of 10 or 11 digits.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import pii_engine as pii_engine_module
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)


@pytest.fixture(autouse=True)
def default_settings(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", False)


def _forwarded_message(message: dict, httpx_mock) -> dict:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}, message]}
    response = client.post("/v1/chat/completions", headers=BYOK, json=body)
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][1]


def _forwarded(text: str, httpx_mock) -> str:
    return _forwarded_message({"role": "user", "content": text}, httpx_mock)["content"]


ORDINARY = {
    "a table with tabs": "Region\tQ1\tQ2\nEast\t1204500\t1350750\nWest\t980000\t14102000\n",
    "narrow table cells": "Code\tms\n200\t1534\n404\t2210\n500\t120\t1534\n",
    "a CSV": "order_id,qty,total\n10045,200,1534\n10046,120,1204500\n857436502,415,5551234\n",
    "a CSV with a number at both ends": "120,ab,415\n5550,cd,200\n1534,ef,300\n1204500,gh,1\n",
    "one number per line": "120\n4500\n200\n1534\n1204500\n14102000\n",
    "a Markdown table": "| Year | Revenue |\n|---|---|\n| 2024 | 1204500 |\n| 2025 | 13507500 |\n",
    "a log line": "2026-12-21 10:11:12,123 INFO GET /report HTTP 200 1534 ms",
    "an access log": '10:11:05 "GET /a HTTP/1.1" 200 1534 0.012\nHTTP/1.1 200 1534\nHTTP/1.1" 404 3993815 "-"\n',
    "an epoch time": "ts=1766311872 dur=1204500 ts_ms=1766311872123 ts_ms=1730119739846",
    "arithmetic": "What is 1500000 / 12?",
    "a product": "1500000 x 12, 1500000 * 12 and 120 + 1500000",
    "a call": "time.sleep(1500000); f(12000000, 1204500)",
    "a decimal": "3.14159265 and 37.7749295, -122.4194155, 1204500.50",
    "JSON in a message": '{"region": "East", "revenue": 1204500, "cost": 13507500}',
    "a range": "between 1000000 and 9999999, or 1200000-1350000",
    "integer limits": "INT_MAX is 2147483647, UINT_MAX is 4294967295",
    "a date": "backup_20261221.tar and 20261221 or 202612211530",
    "a product name that ends in phone": "iPhone units: 1204500",
    "a log about calls": "rpc call took 2098205 us, call_id 52547078, sin(6000014)",
    "a count of cells": "sample,cell_count,contacts\ns1,1463801,7651321\nThe cell has 7000641 rows.",
    "a call with no time word": "rpc call 1204500, contact center handled 1204500 tickets",
    "another field of the same JSON": '{"account": "savings", "total": 1204500}',
    "words that hold a label": "h\u00f4tel 1204500, recall 1204500, Vatican 1204500, model 1204500, ATM: 1204500",
    "an amount next to a tax or payment word": "Payment 1204500, tax 1350750, credit 14102000",
}


@pytest.mark.parametrize("name", sorted(ORDINARY))
def test_ordinary_numbers_reach_the_provider_unchanged(name, httpx_mock):
    assert _forwarded(ORDINARY[name], httpx_mock) == ORDINARY[name]


def test_numbers_in_a_tool_call_and_its_result_are_sent_unchanged(httpx_mock):
    arguments = json.dumps({"revenue": 1204500, "limit": "13507500", "rows": ["1204500", "980000"]})
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": arguments}}
    sent = _forwarded_message({"role": "assistant", "content": None, "tool_calls": [call]}, httpx_mock)
    assert json.loads(sent["tool_calls"][0]["function"]["arguments"]) == json.loads(arguments)


# (text, the value the provider must never see)
PHONES = {
    "with a plus": ("Reach Ana at +1 415 555 0132.", "415 555 0132"),
    "with parentheses": ("Ana (415) 555-0132", "555-0132"),
    "ten digits": ("Ana 4155550132", "4155550132"),
    "eleven digits": ("Ana 14155550132", "14155550132"),
    "in brackets": ("Ana (4155550132)", "4155550132"),
    "spaces": ("Ana 415 555 0132", "415 555 0132"),
    "dots": ("Ana 415.555.0132", "415.555.0132"),
    "seven digits with a dash": ("Ana 555-0132", "555-0132"),
    "a trunk zero": ("Ana 07700900123", "07700900123"),
    "a trunk zero in groups": ("Ana 030 123 4567", "030 123 4567"),
    "a trunk zero, then eight digits": ("Ana 020 79460958", "79460958"),
    "a country code in groups": ("Ana 91 987 654 3210", "987 654 3210"),
    "a trunk zero and a slash": ("Ana 030/1234567", "1234567"),
    "an Italian mobile": ("Ana 333 1234567", "333 1234567"),
    "a Chinese mobile": ("Ana 138 1234 5678", "1234 5678"),
    "a plus and an unusual form": ("Ana +49 (0) 151 1234567", "1234567"),
    "after a tab": ("Ana\t200\t4155550132", "4155550132"),
    "after a tab, with a dash": ("Ana\t200\t415-555-0132 x204", "415-555-0132"),
    "after a line break": ("120\n415 555 0132\n200", "415 555 0132"),
    "wrapped after a plus": ("Ana +1 415 555\n0132", "0132"),
    "wrapped after a phone word": ("call 415 555\n0132", "0132"),
    "an extension": ("Ana 5550132x204", "5550132"),
    "seven digits after 'phone'": ("phone 5550132", "5550132"),
    "seven digits after 'call'": ("Call me at 5550132", "5550132"),
    "seven digits after 'tel'": ("tel:5550132", "5550132"),
    "seven digits after 'mobile'": ("my mobile is 5550132", "5550132"),
    "seven digits after 'fax'": ("Fax 555 0132", "555 0132"),
    "a mail signature": ("Ana Lopez\nM: 5550132 | T: 5550133", "555013"),
    "an extension label in a signature": ("Ph: 5550132", "5550132"),
    "a phone sign": ("\u260e\ufe0f 5550132, \U0001f4de 5550133", "555013"),
    "a Cyrillic label": ("\u0422\u0435\u043b. 5550132", "5550132"),
    "a Japanese label": ("\u96fb\u8a71: 5550132", "5550132"),
    "German labels": ("Handynummer: 5550132, Telefonnummer 5550133, Fon 5550134", "555013"),
    "short labels": ("Mob: 5550132, Cel. 5550133, t\u00e9l 5550134", "555013"),
    "short headings": ("name,mob,telno\nAna,5550132,5550133\n", "555013"),
    "an LDAP name": ('{"telephoneNumber": "5550132"}', "5550132"),
    "a call center": ("call center: 31612345678", "31612345678"),
    "a contact center": ("contact center: 31612345678", "31612345678"),
    "a call log": ("call log: 5550132", "5550132"),
    "a list in JSON text": ('{"account": ["12345678"]}', "12345678"),
    "one level down in JSON text": ('{"account": {"value": "12345678"}}', "12345678"),
    "a name before the number in JSON text": ('{"account": "Ana 12345678"}', "12345678"),
    "my account is": ("my account is 12345678", "12345678"),
    "a customer id": ("customer id 12345678, policy no 12345679", "1234567"),
    "a driver license": ("driver license 12345678", "12345678"),
    "an NHS heading": ("nhs_number,name\n1434765919,Ana\n", "1434765919"),
    "an international prefix": ("Ana 0049 151 12345678", "12345678"),
    "a prefix, short groups": ("Ana 0031 6 12345678", "12345678"),
    "a Chinese mobile with its country code": ("Ana 86 138 1234 5678", "1234 5678"),
    "a Greek number": ("Ana 210 1234567", "1234567"),
    "an Indian mobile in one run": ("Ana 919876543210", "919876543210"),
    "a German mobile in one run": ("Ana 491511234567", "491511234567"),
    "a UK mobile in one run": ("Ana 447700900123", "447700900123"),
    "a name before the number under a label": ("Phones:\nAna 5550132\nBo Berg 5550133\n", "555013"),
    "the same number again": ("phone 5550132\n\nIs 5550132 still right?", "5550132"),
    "seven digits before 'mobile'": ("5550132 (mobile)", "5550132"),
    "a country code, no plus, after 'WhatsApp'": ("WhatsApp 31612345678", "31612345678"),
    "a link that opens a chat": ("https://wa.me/31612345678", "31612345678"),
    "a JSON name": ('{"phoneNumber": 5550132, "homePhone": "5550133"}', "555013"),
    "an identity number": ("Aadhaar 234567890124 on file", "234567890124"),
    "an account number": ("Account: 12345678", "12345678"),
    "an account heading": ("name,account number\nAna,12345678\n", "12345678"),
    "an account column": ('name,account,"total"\nAna,12345678,9\n', "12345678"),
    "an account in JSON": ('{"account": "12345678", "n": 9}', "12345678"),
    "other languages": ("Tel\u00e9fono 612345678, Telefon 5550132", "5550132"),
    "a CSV heading": ("name,phone,total\nAna,5550132,1204500\nBo,5550133,1204500\n", "555013"),
    "a CSV heading with quotes": ('"name","mobile"\n"Lopez, Ana","31612345678"\n', "31612345678"),
    "a tab-separated heading": ("Name\tMobile\nAna\t5550132\nBo\t31612345678\n", "31612345678"),
    "a Markdown heading": ("| Name | Fax |\n|---|---|\n| Ana | 5550132 |\n", "5550132"),
    "the line above": ("Phone:\n5550132\n5550133\n", "555013"),
}


@pytest.mark.parametrize("name", sorted(PHONES))
def test_a_phone_number_is_still_replaced(name, httpx_mock):
    text, value = PHONES[name]
    sent = _forwarded(text, httpx_mock)
    assert value not in sent, sent


def test_only_the_column_under_the_heading_is_replaced(httpx_mock):
    text = "name,phone,total\nAna,5550132,1204500\n\nid,total\n7,1204500\n"
    expected = "name,phone,total\nAna,[PHONE_1],1204500\n\nid,total\n7,1204500\n"
    assert _forwarded(text, httpx_mock) == expected


def test_a_line_with_a_phone_is_no_heading_for_the_next_line(httpx_mock):
    text = "Fax 030 123 4567\n1204500 rows\nx, fax 030 123 4567\ny, 1204500\n"
    expected = "Fax [PHONE_1]\n1204500 rows\nx, fax [PHONE_1]\ny, 1204500\n"
    assert _forwarded(text, httpx_mock) == expected


def test_a_line_above_is_about_the_number_that_starts_the_next_line(httpx_mock):
    text = "Call Ana back.\n10:11:05 sent 1204500 bytes\n\nPhone\n\n5550132 (home) 1204500"
    assert _forwarded(text, httpx_mock) == text.replace("5550132", "[PHONE_1]")


def test_a_date_on_the_next_line_is_no_part_of_a_phone(httpx_mock):
    text = "mobile +1 415 555 0132\n2026-07-24 mobile 500 666 726\n2026-07-24"
    sent = _forwarded(text, httpx_mock)
    assert sent.startswith("mobile [PHONE_1]\n2026-07-24") and sent.endswith("\n2026-07-24")


def test_a_number_in_a_field_named_as_a_phone_is_replaced(httpx_mock):
    fields = {"contactPhone": "5550132", "mobile": ["31612345678"], "total": "1204500", "national_id": "12345678"}
    fields |= {"ssn": "536228147", "phone": {"value": "5550133", "extra": "1204500"}}
    httpx_mock.add_response(method="POST", json={"content": []})
    call = {"type": "tool_use", "id": "t1", "name": "f", "input": fields}
    body = {"model": "claude-x", "max_tokens": 9, "messages": [{"role": "assistant", "content": [call]}]}
    response = client.post("/v1/messages", headers=BYOK, json=body)
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"][0]["input"]
    assert "5550132" not in str(sent) and "31612345678" not in str(sent) and "12345678" not in str(sent)
    assert "536228147" not in str(sent) and sent["phone"]["value"] != "5550133" and sent["phone"]["extra"] == "1204500"
    assert sent["total"] == "1204500"


def test_redact_lookalikes_replaces_ordinary_numbers_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    for name in ("a table with tabs", "a log line", "arithmetic", "a decimal", "a date"):
        assert _forwarded(ORDINARY[name], httpx_mock) != ORDINARY[name], name


def test_one_phone_number_in_a_table_has_one_stand_in_and_is_restored():
    text = "name,phone\nAna,5550132\nBo,5550132\nCy,4155550132\n"
    vault = Vault()
    sent = pii_engine.redact_text(text, vault)
    assert sent == "name,phone\nAna,[PHONE_2]\nBo,[PHONE_2]\nCy,[PHONE_1]\n"
    assert vault.rehydrate(sent) == text


WORDS = {
    "_PHONE_WORDS": (
        "phone tel telephone call calling mobile cell whatsapp sms text_me fax dial ring contact reach_me landline phones "
        "cellphone msisdn wa.me caller handy mobil gsm celular movil m\u00f3vil telefon telefono t\u00e9l\u00e9phone homePhone "
        "phoneNumber workphone telno contactno MOBILENO telephoneNumber telefoonnummer handynummer mobilnr faxnr rufnummer "
        "mob mbl cel cellulare mobiel t\u00e9l fon ph viber imessage my_number my_# puhelin "
        "\u0442\u0435\u043b \u043c\u043e\u0431 \u0442\u0435\u043b\u0435\u0444\u043e\u043d \u96fb\u8a71 \u7535\u8bdd \u624b\u673a "
        "\u624b\u6a5f \u643a\u5e2f \uc804\ud654 \ud734\ub300\ud3f0 \u0647\u0627\u062a\u0641 \u05d8\u05dc\u05e4\u05d5\u05df "
        "\u092b\u094b\u0928 \u03c4\u03b7\u03bb \u260e \u2706 \U0001f4de \U0001f4f1 M: T: P: F:"
    ),
    "_IDENTITY_WORDS": (
        "ssn ssns social security sin tin itin ein taxpayer tax_id tax_number national_id id_number identity tax taxes irs "
        "w-2 w2 1099"
    ),
    "_CARD_WORDS": "card cards visa mastercard amex discover cc ccn pan credit debit payment billing charge",
    "_NUMBER_WORDS": (
        "ssn ssns ss# ss_# ss_no ss_number s.s.n soc_sec soc.sec. socsec social_security social_security_number "
        "SocialSecurityNumber sin tin itin ein fein w-9 taxpayer tax_id taxid tax-id tax_payer_id tax_number steuer-id "
        "steuernummer idnr national_id national_insurance id_number id_no id_card identification_number identity nhs_number "
        "nhs_no nhs aadhaar aadhar cpf cnpj pesel dni nif bsn burgerservicenummer curp c\u00e9dula cuit kimlik personnummer "
        "personnr f\u00f8dselsnummer s\u00e9curit\u00e9_sociale personal_number passport passeport pasaporte reisepass "
        "license_number licence_no driver_license driver's_license drivers_license driving_licence medicare medicaid mrn "
        "patient_id member_number member_no employee_id emp_id customer_id customer_number customerId client_no student_id "
        "citizen_id policy_no policy_number insurance_number routing_number acct bank_account account_number account_no "
        "account account_is iban konto kontonummer a/c cuenta num\u00e9ro_de_compte nir rut cpr card cards visa mastercard "
        "amex cc ccn pan"
    ),
}


@pytest.mark.parametrize("name", sorted(WORDS))
def test_every_word_has_its_part_in_the_quick_check(name):
    words = getattr(pii_engine_module, name)
    for word in (word.replace("_", " ") for word in WORDS[name].split()):
        assert words.search(word), word
        assert pii_engine_module._WORD_PART.search(word.lower()), word
        if words.search(f"{word}_no"):
            assert pii_engine_module._WORD_PART.search(f"{word}_no".lower()), word


def test_the_headings_of_a_text_are_read_once():
    """Every line names a phone: the rows of a table are read once, not once per line."""
    reads = 0
    cells = pii_engine_module._cells

    def counted(line, joint):
        nonlocal reads
        reads += 1
        return cells(line, joint)

    text = "phone,1204500\n" * 2000 + "\n" + "phone\n1204500\n" * 2000
    pii_engine_module._cells = counted
    try:
        pii_engine_module._WordsAbout(text).say(len(text) - 8, len(text) - 1, False)
    finally:
        pii_engine_module._cells = cells
    assert reads < 10_000


@pytest.mark.parametrize("fields", [("note", "phone"), ("phone", "note"), ("note", "phone", "note")])
def test_the_scan_cache_does_not_answer_for_a_field_named_as_a_phone(fields, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", True)
    text = "Ana Lopez, 5550132, office 12 Berlin"
    httpx_mock.add_response(method="POST", json={"content": []}, is_reusable=True)
    for field in fields:
        call = {"type": "tool_use", "id": "t1", "name": "f", "input": {field: text}}
        body = {"model": "claude-x", "max_tokens": 9, "messages": [{"role": "assistant", "content": [call]}]}
        response = client.post("/v1/messages", headers={**BYOK, "X-Session-ID": "-".join(fields)}, json=body)
        assert response.status_code == 200, response.text
        sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"][0]["input"][field]
        assert ("5550132" in sent) == (field == "note"), (field, sent)


NATIONAL = {
    "France": "01 42 68 53 07", "France, dots": "01.42.68.53.07", "Germany": "030 901820", "Germany, slash": "030/901820",
    "Germany, mobile": "0151 23456789", "Australia": "0412 345 678", "Belgium": "0475 12 34 56", "Switzerland": "079 123 45 67",
    "Sweden": "070-123 45 67",
}


@pytest.mark.parametrize("country", sorted(NATIONAL))
@pytest.mark.parametrize("form", ["Tel: {}", "Tel. {}, office 12", "Mobile: {}", "Call me on {}.", "Nom;T\u00e9l\u00e9phone\nAna;{}\n"])
def test_a_national_number_in_groups_after_its_label_is_replaced(form, country, httpx_mock):
    assert _forwarded(form.format(NATIONAL[country]), httpx_mock) == form.format("[PHONE_1]")


@pytest.mark.parametrize(
    "text",
    [
        "Row 01 42 68 53 07, lot 030 901820 and 0412 345 678",
        "a\t01 42 68\t53 07\n02 11 22 33 44\n",
        "Call on 01.02.2026 at 10:30, or on 03 04 2026",
        "Mobile traffic 0.412 345",
    ],
)
def test_groups_of_digits_with_no_label_or_no_trunk_zero_are_sent_unchanged(text, httpx_mock):
    assert _forwarded(text, httpx_mock) == text
