"""A bare number typed as the answer to a question is judged by the words of the question.

A support, HR or intake bot asks "What is your Social Security number?" and the user types nine
digits. The word that says what they are is in the message before. Only a short answer is read this way.
"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

BYOK = {"Authorization": "Bearer sk-proj-abc123"}
A_NUMBER = "536228147"
client = TestClient(app)


@pytest.fixture(autouse=True)
def default_settings(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", False)


def _sent(path: str, body: dict, httpx_mock, **headers: str) -> dict:
    httpx_mock.add_response(method="POST", json={"choices": []}, is_reusable=True)
    response = client.post(path, headers={**BYOK, **headers}, json=body)
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)


def _chat(question: str, answer: str) -> dict:
    messages = [("user", "Hi"), ("assistant", question), ("user", answer)]
    return {"model": "gpt-4o", "messages": [{"role": role, "content": text} for role, text in messages]}


# (the question, the answer, the number)
ANSWERS = [
    ("What is your Social Security number?", "536228147", "536228147"),
    ("Thanks. I need your SSN to go on.", "It's 536228147", "536228147"),
    ("Please enter your tax ID.", "123456789", "123456789"),
    ("And your taxpayer identification number (TIN)?", "123456789.", "123456789"),
    ("What's the best phone number to reach you?", "5550132", "5550132"),
    ("What's the best phone number to reach you?", "555 0132", "555 0132"),
    ("Your mobile number, please", "2345 6789", "2345 6789"),
    ("Which number can we call?", "4155550132", "4155550132"),
    ("Can I have your mobile number with the country code?", "31612345678", "31612345678"),
    ("What is your account number?", "12345678", "12345678"),
    ("What is your member ID?", "Sure, 12345678", "12345678"),
    ("What is your passport number?", "536228147", "536228147"),
    ("What are the last eight digits of your card?", "1234 5678", "1234 5678"),
    ("What is the number on the card?", "9900123456789015", "9900123456789015"),
    ("\u00bfCu\u00e1l es su n\u00famero de tel\u00e9fono?", "612345678", "612345678"),
    ("What number should we text?", "5550132", "5550132"),
    ("What is your account?", "12345678", "12345678"),
    ("I need your SSN to open the case. Can you share it?", "536228147", "536228147"),
    ("Please provide:\n- Full name\n- Phone number\n\nAnything else I should know?", "Ana, 5550132", "5550132"),
    ("Verification step 2 of 3: member ID", "12345678", "12345678"),
    ("I can help with that.\n\nFirst, what is your SSN?\nWe keep it safe.", "536228147\n", "536228147"),
]


@pytest.mark.parametrize("question, answer, number", ANSWERS)
def test_the_answer_to_a_question_about_a_person_is_replaced(question, answer, number, httpx_mock):
    sent = _sent("/v1/chat/completions", _chat(question, answer), httpx_mock)["messages"]
    assert number not in sent[2]["content"] and sent[1]["content"] == question


@pytest.mark.parametrize(
    "question, answer",
    [
        ("How many units?", "1204500"),
        ("What is the order total?", "536228147"),
        ("Which port?", "8080"),
        ("What was the tax?", "1204500"),
        ("Which order is it about?", "857436502"),
        # The word is about a number of its own, or in a sentence that asks for nothing.
        ("Subtotal 88898\nTax 731577946\nTotal 742009876", "768338986"),
        ("I'll call you at the number on file. How many seats do you need?", "1200000"),
        ("Your SSN is safe with us. What is your salary?", "1204500"),
        ("Tax is included. What price did you pay?", "536228147"),
        ("Thanks, I have your phone number. How many rows does the table have?", "1204500"),
        # A longer message says itself what its numbers are.
        ("What is your phone number?", "Let us do that later. First tell me why order 857436502 is not here yet."),
    ],
)
def test_other_answers_are_sent_unchanged(question, answer, httpx_mock):
    assert _sent("/v1/chat/completions", _chat(question, answer), httpx_mock)["messages"][2]["content"] == answer


@pytest.mark.parametrize(
    "message",
    [
        "name,ssn\nAna,219-88-6720",
        "name,ssn\nAna Lopez,536-22-8147\nBob Diaz,none",
        "name, ssn\nAna, 219-88-6720",
        "name;phone\nAna;(415) 555-0132",
        "name\tssn\n\nAna\t219-88-6720",
        "name,ssn,phone\nAna,219-88-6720,",
        "customer_id,phone,ssn\n20418,,",
        "name,ssn\n---,---\nDr. Ana Diaz,219-88-6720",
        "| Name | Phone |\n|---|---|\n| Ana | 415-555-0132 |",
        "Name | SSN\n--- | ---\nAna | 219-88-6720",
        "Here is the table.\n\nregion,customer_phone\nWest,415-555-0132",
        '"name","ssn"\n"Ana","219-88-6720"',
    ],
)
@pytest.mark.parametrize("answer", ["LIMIT = 219886721", "total 1204500"])
def test_a_heading_is_no_question(message, answer, httpx_mock):
    assert _sent("/v1/chat/completions", _chat(message, answer), httpx_mock)["messages"][2]["content"] == answer


@pytest.mark.parametrize(
    "message",
    [
        "SSN:",
        "SSN?",
        "Your SSN?",
        "Your SSN",
        "Name, SSN:",
        "name,ssn?",
        "Please enter your SSN",
        "Now, the SSN",
        "Next, your SSN",
        "Now the SSN",
        "Now the SSN.",
        "Last four of SSN",
        # One label, wherever it stands.
        "SSN",
        "Phone number\n",
        "**Tax ID**",
        "Thanks, Ana.\n\nSSN",
        "name,age\nAna,31\n\nMember ID",
        "SSN\n(digits only)",
        "**SSN**\nThis is used to verify who you are.",
        "### SSN\nType it below.",
        "| SSN |",
        # Two or more labels with no row under them.
        "name,ssn",
        "name\tssn",
        "| name | ssn |",
        "| name | ssn |\n|---|---|",
        "name;ssn\nThat is all.",
        "Name | SSN\nWe keep it safe.",
        # The row under them is a form to fill in.
        "SSN\tPhone\n000\t000",
        "| SSN | Phone |\n|---|---|\n| x | x |",
        "Use this format:\nname,ssn\nAna,XXXXXXXXX",
        "Use this format:\nname,ssn\nAna,000-00-0000",
        "Use this format:\nname,ssn\nAna,123-45-6789",
        "Name | SSN\n--- | ---\n___ | ___",
        "name,ssn\n,",
        "name,ssn\nN/A,...",
        "name,ssn\nname,ssn",
        "Next is SSN\nThen we are done.",
        "Let's start with a few details:\n* Full name\n* SSN\n* Date of birth",
        "Let's start with a few details:\n* **Full name**\n* **SSN**\n* **Date of birth**",
        "Let's start with a few details:\n1. Full name\n2. SSN\n3. Date of birth",
        "Let's start with a few details:\n\u2022 Full name\n\u2022 SSN\n\u2022 Date of birth",
        "A few details:\nFull name\nSSN\nDate of birth",
        "Two lines:\n* Name, SSN\n* City, email",
        "Necesito los siguientes datos:\n* Nombre\n* N\u00famero de tel\u00e9fono\n* Fecha de nacimiento",
        "Two more things\n- Full name\n- SSN",
        "SSN (nine digits)",
        "Please fill in the row:\nname,ssn\nWhat is your SSN?",
        "name,age\nAna,31\n\nSSN:",
    ],
)
def test_a_prompt_still_counts(message, httpx_mock):
    assert A_NUMBER not in _sent("/v1/chat/completions", _chat(message, A_NUMBER), httpx_mock)["messages"][2]["content"]


@pytest.mark.parametrize(
    "message",
    [
        "Please provide:\n1. Full name\n2. SSN\n3. Date of birth",
        "Please provide:\n\n1. **Full name**\n2. **SSN**\n3. **Date of birth**\n\nThanks!",
        "I need these:\n  9. Full name\n  10. SSN\n  11. Date of birth",
        "Can you send me the following?\nPlease include:\n1. Full name.\n2. SSN.\n3. Date of birth.",
        "\u00bfPuede enviarme estos datos?:\n1. Nombre\n2. N\u00famero de tel\u00e9fono\n3. Fecha de nacimiento",
        "Please provide: \n1. Nombre\n2. N\u00famero de tel\u00e9fono\n3. Fecha de nacimiento",
    ],
)
def test_an_item_of_a_numbered_list_asks(message, httpx_mock):
    sent = _sent("/v1/chat/completions", _chat(message, f"Ana Lopez, {A_NUMBER}"), httpx_mock)["messages"]
    assert A_NUMBER not in sent[2]["content"] and sent[1]["content"] == message


@pytest.mark.parametrize(
    "message",
    [
        "Your phone runs version 2. How many units did you sell?",
        "Your phone is on step 2.\nHow many units did you sell?",
        "Your phone is set up.\n1. Open the report\n2. Read the total\n\nWhat does it say?",
        "Please check:\n1. The report\n2. The total\n\nYour phone plan is active.",
    ],
)
def test_a_number_before_a_full_stop_is_no_question(message, httpx_mock):
    assert _sent("/v1/chat/completions", _chat(message, "1204500"), httpx_mock)["messages"][2]["content"] == "1204500"


def test_only_the_message_right_before_counts(httpx_mock):
    body = _chat("What is your SSN?", "Why do you need it?")
    body["messages"] += [{"role": "assistant", "content": "Never mind. How many units?"}, {"role": "user", "content": "1204500"}]
    assert _sent("/v1/chat/completions", body, httpx_mock)["messages"] == body["messages"]


PICTURE = {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}


@pytest.mark.parametrize(
    "between",
    [
        [{"role": "system", "content": "Be brief."}, {"role": "user", "content": A_NUMBER}],
        [{"role": "user", "content": "sure"}, {"role": "user", "content": A_NUMBER}],
        [{"role": "user", "content": [{"type": "text", "text": A_NUMBER}, PICTURE]}],
    ],
    ids=["a system message", "another message of the user", "a picture beside the answer"],
)
def test_the_nearest_earlier_message_of_the_model_counts(between, httpx_mock):
    body = {"model": "m", "messages": [{"role": "assistant", "content": "What is your SSN?"}, *between]}
    assert A_NUMBER not in json.dumps(_sent("/v1/chat/completions", body, httpx_mock))


def test_the_result_of_a_tool_is_no_answer(httpx_mock):
    call = {"type": "tool_use", "id": "t", "name": "f", "input": {}}
    body = {"model": "c", "max_tokens": 9, "messages": [
        {"role": "assistant", "content": [{"type": "text", "text": "I look for the phone number."}, call]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "1204500"}]},
    ]}
    assert _sent("/v1/messages", body, httpx_mock)["messages"] == body["messages"]


Q, A = "What is your Social Security number?", "536228147"
FORMATS = {
    "chat, parts": ("/v1/chat/completions", {"model": "m", "messages": [
        {"role": "assistant", "content": [{"type": "text", "text": Q}]}, {"role": "user", "content": [{"type": "text", "text": A}]}]}),
    "anthropic": ("/v1/messages", {"model": "m", "max_tokens": 9, "messages": [
        {"role": "assistant", "content": Q}, {"role": "user", "content": [{"type": "text", "text": A}]}]}),
    "responses": ("/v1/responses", {"model": "m", "input": [
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": Q}]},
        {"role": "user", "content": [{"type": "input_text", "text": A}]}]}),
    "gemini": ("/v1beta/models/g:generateContent", {"contents": [
        {"role": "model", "parts": [{"text": Q}]}, {"role": "user", "parts": [{"text": A}]}]}),
    "converse": ("/model/us.anthropic.claude-v1:0/converse", {"messages": [
        {"role": "assistant", "content": [{"text": Q}]}, {"role": "user", "content": [{"text": A}]}]}),
    "cohere v1": ("/v1/chat", {"message": A, "chat_history": [{"role": "USER", "message": "Hi"}, {"role": "CHATBOT", "message": Q}]}),
    "cohere v1, earlier": ("/v1/chat", {"message": "Hi", "chat_history": [
        {"role": "CHATBOT", "message": Q}, {"role": "USER", "message": A}]}),
    "anthropic, thinking and search": ("/v1/messages", {"model": "m", "max_tokens": 9, "messages": [
        {"role": "assistant", "content": [
            {"type": "thinking", "thinking": "Ask first.", "signature": "c2ln"}, {"type": "redacted_thinking", "data": "ZGF0YQ=="},
            {"type": "server_tool_use", "id": "s", "name": "web_search", "input": {"query": "x"}},
            {"type": "web_search_tool_result", "tool_use_id": "s", "content": []}, {"type": "text", "text": Q}]},
        {"role": "user", "content": A}]}),
    "converse, reasoning": ("/model/us.anthropic.claude-v1:0/converse", {"messages": [
        {"role": "assistant", "content": [{"reasoningContent": {"reasoningText": {"text": "Ask."}}}, {"text": Q}]},
        {"role": "user", "content": [{"text": A}]}]}),
    "cohere v2, thinking": ("/v2/chat", {"model": "m", "messages": [
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "Ask."}, {"type": "text", "text": Q}]},
        {"role": "user", "content": A}]}),
    "cohere v2": ("/v2/chat", {"model": "m", "messages": [{"role": "assistant", "content": Q}, {"role": "user", "content": A}]}),
    "ollama": ("/api/chat", {"model": "m", "messages": [{"role": "assistant", "content": Q}, {"role": "user", "content": A}]}),
}


@pytest.mark.parametrize("name", sorted(FORMATS))
def test_the_question_counts_in_every_format(name, httpx_mock):
    path, body = FORMATS[name]
    sent = json.dumps(_sent(path, body, httpx_mock))
    assert A not in sent and Q in sent


def test_the_scan_cache_does_not_answer_for_an_answer(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", True)
    answer = "Here you are, the number is 536228147"
    for question, replaced in (("Which order?", False), ("What is your SSN?", True)):
        sent = _sent("/v1/chat/completions", _chat(question, answer), httpx_mock, **{"X-Session-ID": "answers"})
        assert (A not in sent["messages"][2]["content"]) == replaced


def test_the_answer_is_restored_in_the_reply(httpx_mock):
    def reply(request):
        content = json.loads(request.content)["messages"][2]["content"]
        assert A not in content
        message = {"role": "assistant", "content": f"You wrote {content}."}
        return httpx.Response(200, json={"choices": [{"index": 0, "message": message}]})

    httpx_mock.add_callback(reply, method="POST")
    response = client.post("/v1/chat/completions", headers=BYOK, json=_chat(Q, A))
    assert response.json()["choices"][0]["message"]["content"] == f"You wrote {A}."
