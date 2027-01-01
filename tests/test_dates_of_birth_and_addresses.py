"""A date of birth after its label and a postal address are replaced, and restored in the reply.

Each proxy test sends a request through the proxy to a stub provider and reads what the provider
received, or what the client got back. A date is replaced as DATE_OF_BIRTH only after a label
that says it is one (the label stays); an ordinary date is forwarded as written. A street address
with its unit, US city, state and ZIP code, and a post office box, are replaced as POSTAL_ADDRESS;
prose and titles that hold a number and a capitalised word are forwarded as written. All values
are synthetic.
"""

from __future__ import annotations

import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import pii_engine

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)

# text -> the date of birth in it
DATES_OF_BIRTH = {
    "Patient DOB: 03/12/1980, seen today.": "03/12/1980",
    "dob=12.03.80": "12.03.80",
    '{"dob": "1980-03-12", "mrn": "none"}': "1980-03-12",
    "Date of Birth (MM/DD/YYYY): 12/31/1975": "12/31/1975",
    "date_of_birth: 1975/12/31": "1975/12/31",
    "Birth date - 31 December 1975": "31 December 1975",
    "Birthdate 19800312": "19800312",
    "D.O.B. 12-Mar-1980": "12-Mar-1980",
    "She was born on March 3rd, 1962 in Ohio.": "March 3rd, 1962",
    "born 4 July 1990": "4 July 1990",
    "His birthday is Sept. 9": "Sept. 9",
    "| DOB | 07/04/1976 |": "07/04/1976",
}

# Dates with no date-of-birth label, and labels with no valid date: forwarded as written.
NOT_DATES_OF_BIRTH = [
    "The release is on 03/12/2026 and the deadline is 2026-01-15.",
    "Version 1.2.3, built 2024-05-01T10:00:00Z.",
    "Meeting on March 3rd, 2025 at 10am; invoice dated 12-Mar-2024.",
    "DOB: 13/13/1980 and DOB: 1980-02-40 and born 32 March 1990",
    "The project was born in 2019. The doberman was born in a barn.",
    "Our birthday sale ends soon. Birthdate field is required.",
]

# text -> the address in it
ADDRESSES = {
    "Send it to 1600 Pennsylvania Avenue NW, Washington, DC 20500 please": "1600 Pennsylvania Avenue NW, Washington, DC 20500",
    "She lives at 221B Baker Street.": "221B Baker Street",
    "Ship to 742 Evergreen Terrace, Springfield, IL 62704-1234": "742 Evergreen Terrace, Springfield, IL 62704-1234",
    "Address: 123 Main St Apt 4B": "123 Main St Apt 4B",
    "Office: 500 Oak Court, Suite 200": "500 Oak Court, Suite 200",
    "mail PO Box 1234, Austin, TX 78701": "PO Box 1234, Austin, TX 78701",
    "P.O. Box 77": "P.O. Box 77",
    "12 Oak Street\nSpringfield, IL 62704": "12 Oak Street\nSpringfield, IL 62704",
    "87 W 42nd St, #12": "87 W 42nd St, #12",
    "4 Elm Rd. Call me after.": "4 Elm Rd.",
    "450 SUNSET BLVD, LOS ANGELES, CA 90028": "450 SUNSET BLVD, LOS ANGELES, CA 90028",
    # A street type that is also a title word, followed by a city outside the US: the street is
    # replaced and the city stays.
    "Ship to 9 Main Court, Toronto, ON today": "9 Main Court",
    "12 Rosewood Close, Manchester, UK": "12 Rosewood Close",
    "500 Oak Court\nVancouver, BC": "500 Oak Court",
}

NOT_ADDRESSES = [
    "The 9 Supreme Court justices agreed.",
    "5 Ways Remote Teams Drive Growth",
    "Top 10 Places To Drive",
    "I bought 3 apples and 2 bananas on the way home.",
    "we have 4 main points on the road map",
    "Chapter 3 Grand Way covers it.",
    "Return value: 200 OK. Step 2 Open Settings, then 3 Save Changes.",
    "in the inbox: 1 Way Out",
]


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)


def _sent(text: str, httpx_mock) -> str:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


@pytest.mark.parametrize("text", sorted(DATES_OF_BIRTH))
def test_a_date_of_birth_after_its_label_is_replaced_and_the_label_stays(text, httpx_mock):
    date = DATES_OF_BIRTH[text]

    sent = _sent(text, httpx_mock)

    assert sent == text.replace(date, "[DATE_OF_BIRTH_1]"), sent


@pytest.mark.parametrize("text", NOT_DATES_OF_BIRTH)
def test_a_date_without_a_date_of_birth_label_is_sent_as_written(text, httpx_mock):
    assert _sent(text, httpx_mock) == text


@pytest.mark.parametrize("text", sorted(ADDRESSES))
def test_a_postal_address_is_replaced(text, httpx_mock):
    address = ADDRESSES[text]

    sent = _sent(text, httpx_mock)

    each_line = "\n".join(f"[POSTAL_ADDRESS_{number}]" for number in range(address.count("\n") + 1, 0, -1))
    assert sent == text.replace(address, each_line), sent


@pytest.mark.parametrize("text", NOT_ADDRESSES)
def test_prose_with_a_number_and_a_capitalised_word_is_sent_as_written(text, httpx_mock):
    assert _sent(text, httpx_mock) == text


def test_tool_call_arguments_are_read_too(httpx_mock):
    arguments = json.dumps({"patient": {"dob": "1980-03-12", "address": "742 Evergreen Terrace, Springfield, IL 62704"}})
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    body = {
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "hi"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "save", "arguments": arguments}}],
            },
            {"role": "tool", "tool_call_id": "call_1", "content": "ok"},
        ],
    }

    response = client.post("/v1/chat/completions", headers=BYOK, json=body)

    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][1]["tool_calls"][0]["function"]["arguments"]
    assert "1980-03-12" not in sent and "Evergreen" not in sent and "62704" not in sent, sent
    assert '"dob"' in sent and '"address"' in sent, sent


@pytest.mark.parametrize(
    "setting, value",
    [
        ("DETECT_DATES_OF_BIRTH", False),
        ("DETECT_POSTAL_ADDRESSES", False),
        ("REDACTION_DISABLED_TYPES", "DATE_OF_BIRTH,POSTAL_ADDRESS"),
    ],
)
def test_each_type_can_be_turned_off(setting, value, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, setting, value)
    text = "DOB: 03/12/1980, home 742 Evergreen Terrace, Springfield, IL 62704"

    sent = _sent(text, httpx_mock)

    if setting == "DETECT_DATES_OF_BIRTH":
        assert sent == "DOB: 03/12/1980, home [POSTAL_ADDRESS_1]", sent
    elif setting == "DETECT_POSTAL_ADDRESSES":
        assert sent == "DOB: [DATE_OF_BIRTH_1], home 742 Evergreen Terrace, Springfield, IL 62704", sent
    else:
        assert sent == text, sent


# --- Restoring the reply ----------------------------------------------------------------------

RESTORING_MODES = {
    "tags": ("STRUCTURAL_TAG", False),
    "synthetic": ("SYNTHETIC", True),
    "stateless crypto": ("STATELESS_CRYPTO", False),
}
ALL_VALUES = "\n".join(list(DATES_OF_BIRTH)[:4] + list(ADDRESSES)[:6])


def _echo(stream: bool):
    """A stub provider that echoes the text it received, as JSON or one character per event."""

    def callback(request: httpx.Request) -> httpx.Response:
        received = json.loads(request.content)["messages"][0]["content"]
        if not stream:
            return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": received}}]})
        events = "".join(
            "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": piece}}]}) + "\n\n" for piece in received
        )
        return httpx.Response(200, content=(events + "data: [DONE]\n\n").encode(), headers={"content-type": "text/event-stream"})

    return callback


def _reply(response, stream: bool) -> str:
    if not stream:
        return response.json()["choices"][0]["message"]["content"]
    return "".join(
        (choice.get("delta") or {}).get("content") or ""
        for line in response.text.splitlines()
        if line.startswith("data: {")
        for choice in json.loads(line[6:]).get("choices", [])
    )


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
def test_every_value_is_restored_in_every_restoring_mode(mode, stream, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    httpx_mock.add_callback(_echo(stream), method="POST", url=OPENAI_CHAT)
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": ALL_VALUES}], "stream": stream}

    response = client.post(
        "/v1/chat/completions",
        headers={**BYOK, "X-Session-ID": f"dob-address-{mode}-{stream}", "X-Shield-Masking-Mode": header},
        json=body,
    )

    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    for value in list(DATES_OF_BIRTH.values())[:4] + list(ADDRESSES.values())[:6]:
        assert value not in sent, (value, sent)
    assert _reply(response, stream) == ALL_VALUES, sent


def test_the_synthetic_stand_ins_read_as_a_date_and_an_address():
    from faker import Faker

    fake = Faker()
    fake.seed_instance(7)
    iso = vault_module._stand_in(fake, "DATE_OF_BIRTH", 7, "1980-03-12")
    us = vault_module._stand_in(fake, "DATE_OF_BIRTH", 7, "03/12/1980")
    street = vault_module._stand_in(fake, "POSTAL_ADDRESS", 7, "742 Evergreen Terrace")

    assert vault_module._ISO_DATE.fullmatch(iso), iso
    assert len(us.split("/")) == 3, us
    assert street[0].isdigit() and " " in street, street


# --- Speed ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unit",
    ["DOB: ", "dob 1/", "born on March ", "12 Main ", "1 A B C D ", "PO Box 1 ", "12 Oak Court, Spring "],
    ids=repr,
)
def test_a_megabyte_of_pieces_is_scanned_in_linear_time(unit):
    text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]

    started = time.perf_counter()
    pii_engine.detect_spans(text, metered=False)
    elapsed = time.perf_counter() - started

    assert elapsed < 10, elapsed
