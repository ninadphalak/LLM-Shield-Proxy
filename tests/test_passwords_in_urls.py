"""The password of a URL is replaced as PASSWORD and restored in the reply.

Each test sends a request through the proxy to a stub provider and reads what the provider
received, or what the client got back. The password is replaced: the scheme, the user and the
port stay as written, and so does the host unless the e-mail rule also reads it. A password after a label
(DB_PASS=, password:, --password) is read by the label rule (tests/test_labeled_secrets.py), and is
forwarded as before with DETECT_LABELED_SECRETS=false. Password values are written in pieces, so the
file holds no whole credential.
"""

from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)

# name -> (text, its password)
FORMS = {
    "postgres": ("DATABASE_URL=postgres://admin:S3cr3t" "Pass!@db.internal:5432/prod", "S3cr3t" "Pass!"),
    "mysql, IP host": ("mysql://app:Wint" "er2025!@10.0.0.5/app", "Wint" "er2025!"),
    "redis, empty user": ("redis://:Tr0ub" "4dor&3@cache:6380/0", "Tr0ub" "4dor&3"),
    "amqp": ("amqp://guest:gu3st" "!pw@rabbit:5672/", "gu3st" "!pw"),
    "mongodb+srv": ("mongodb+srv://app:M0ngo!" "pw@cluster0/db", "M0ngo!" "pw"),
    "https": ("curl https://bob:pa55" "word!@example.com/x", "pa55" "word!"),
    "jdbc": ("jdbc:postgresql://dbuser:Jdbc!" "Pass1@db:5432/app", "Jdbc!" "Pass1"),
    "unknown scheme": ("myproto://svc:Sv3!" "cret@broker:1234", "Sv3!" "cret"),
    "percent-encoded": ("postgres://admin:p%40ss" "%3Aw0rd@db:5432/x", "p%40ss" "%3Aw0rd"),
    "@ in the password": ("postgres://admin:p@ss" "!w0rd@db:5432/x", "p@ss" "!w0rd"),
    "IPv6 host": ("postgres://admin:V6!" "pass@[2001:db8::1]:5432/x", "V6!" "pass"),
    "digits and a comma": ("postgres://admin:42,Secret" "Pw!@db.internal:5432/prod", "42,Secret" "Pw!"),
    "digits and a semicolon": ("postgres://admin:2024;Win" "ter@db:5432/x", "2024;Win" "ter"),
}
_PLACEHOLDER = re.compile(r"\[PASSWORD_\d+\]")

NOT_PASSWORDS = [
    "https://user@host/x and git@githost:org/repo.git and ssh://git@host/repo",
    "mailto:a@b and Contact:bob@host and http://[::1]:8080/ and mysql://root:@localhost/x",
    "postgres://u:${DB_PASS}@db/x postgres://u:$DB_PASS@db/x postgres://%s:%s@%s/%s",
    "postgres://admin:%s@db/x and postgres://admin:%(password)s@db/x",
    "f'postgres://{user}:{password}@{host}/db' and postgres://u:****@db/x and postgres://u:xxxx@db/x",
    "postgresql://user:password@localhost/db and postgres://u:{{ pw }}@db/x",
    "docker://python:3.12@sha256:" + "ab" * 32,
    "postgres://u:ref_abcdefgh2345@db/x postgres://u:[REDACTED]@db/x",
    "parts = '://u:Secr3t!x@h'",
]

# A password after a label: read by the label rule, not by the URL rule.
LABELED = [
    "DB_PASS=Wint" "er2025!",
    "password: hunt" "er2",
    "mysqldump --user root --password Dump!" "pw7 app",
    'payload {"username": "bob", "password": "hunt' 'er22"}',
    "jdbc:mysql://db:3306/app?user=root&password=Q!pa" "ss42",
]


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


def _sent(body: dict, httpx_mock) -> dict:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post("/v1/chat/completions", headers=BYOK, json={"model": "gpt-4o", **body})
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)


def _check_replaced(name: str, sent: str) -> None:
    text, password = FORMS[name]
    assert password not in sent, sent
    # Other types (a host IP address) keep their own stand-ins.
    sent = re.sub(r"\[(?!PASSWORD)[A-Z_]+_\d+\]", "\1", _PLACEHOLDER.sub("\0", sent))
    assert sent == text.replace(password, "\0").replace("10.0.0.5", "\1").replace("2001:db8::1", "\1"), sent


@pytest.mark.parametrize("name", sorted(FORMS))
def test_a_url_password_in_message_text_is_replaced(name, httpx_mock):
    sent = _sent({"messages": [{"role": "user", "content": FORMS[name][0]}]}, httpx_mock)

    _check_replaced(name, sent["messages"][0]["content"])


@pytest.mark.parametrize("name", sorted(FORMS))
def test_a_url_password_in_tool_call_arguments_and_tool_results_is_replaced(name, httpx_mock):
    text = FORMS[name][0]
    arguments = json.dumps({"file": "line0\n" + text})
    call = {"id": "call_1", "type": "function", "function": {"name": "read_file", "arguments": arguments}}
    body = {
        "messages": [
            {"role": "user", "content": "check the config"},
            {"role": "assistant", "content": None, "tool_calls": [call]},
            {"role": "tool", "tool_call_id": "call_1", "content": text},
        ]
    }

    sent = _sent(body, httpx_mock)["messages"]

    _check_replaced(name, json.loads(sent[1]["tool_calls"][0]["function"]["arguments"])["file"].removeprefix("line0\n"))
    _check_replaced(name, sent[2]["content"])


def test_a_url_password_in_a_tool_call_id_or_an_image_url_is_sent_as_written(httpx_mock):
    # Ids and media URLs are read only by the formats of 1.8.0 and the key formats, as before.
    url = "postgres://admin:Wint" "er2025q!@db:5432/prod"
    image = "https://admin:Wint" "er2025q!@img.example/a.png"
    call = {"id": url, "type": "function", "function": {"name": "f", "arguments": "{}"}}
    body = {
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": url}, {"type": "image_url", "image_url": {"url": image}}]},
            {"role": "assistant", "content": None, "tool_calls": [call]},
            {"role": "tool", "tool_call_id": url, "content": "ok"},
        ]
    }

    sent = _sent(body, httpx_mock)["messages"]

    assert sent[0]["content"][1]["image_url"]["url"] == image
    assert sent[1]["tool_calls"][0]["id"] == url
    assert sent[2]["tool_call_id"] == url
    assert sent[0]["content"][0]["text"] == "postgres://admin:[PASSWORD_1]@db:5432/prod"


def test_a_url_written_with_json_escaped_slashes_is_read(httpx_mock):
    text = '{"dsn": "postgres:\\/\\/admin:Esc4ped' '!pw@db:5432\\/prod"}'

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == text.replace("Esc4ped" "!pw", "[PASSWORD_1]")


@pytest.mark.parametrize("text", NOT_PASSWORDS)
def test_urls_without_a_literal_password_are_forwarded(text, httpx_mock):
    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == text


@pytest.mark.parametrize("text", LABELED)
def test_a_password_after_a_label_is_replaced_by_the_label_rule_alone(text, httpx_mock, monkeypatch):
    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)["messages"][0]["content"]
    assert sent.count("[PASSWORD_1]") == 1 and "[PASSWORD_2]" not in sent, sent

    monkeypatch.setattr(settings, "DETECT_LABELED_SECRETS", False)
    assert _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)["messages"][0]["content"] == text


def test_a_key_after_a_label_is_still_replaced_by_the_key_rules(httpx_mock):
    key = "ghp_" + "Ab3dEf6hIj9lMn2pQr5tUv8xYz1bCd4fGh7j"
    sent = _sent({"messages": [{"role": "user", "content": "DB_PASS=" + key}]}, httpx_mock)

    assert key not in sent["messages"][0]["content"]
    assert "PASSWORD" not in sent["messages"][0]["content"]


# A URL password that is also another value keeps that value's type, as before.
KEEPS_ITS_TYPE = {
    # The e-mail rule reads "password@host.tld" as one address and replaces both, as before.
    "postgres://app:Wint" "er2025@db.example.com/x": "postgres://app:[EMAIL_1]/x",
    "postgres://app:10.0.0.5@db:5432/x": "postgres://app:[IP_ADDRESS_1]@db:5432/x",
    "https://x-access-token:ghp_" + "Ab3dEf6hIj9lMn2pQr5tUv8xYz1bCd4fGh7j" + "@git/o/r": (
        "https://x-access-token:[GITHUB_PAT_1]@git/o/r"
    ),
}


@pytest.mark.parametrize("text", sorted(KEEPS_ITS_TYPE))
def test_a_url_password_of_another_type_keeps_that_type(text, httpx_mock):
    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == KEEPS_ITS_TYPE[text]


# --- Restore ------------------------------------------------------------------------------

RESTORING_MODES = {
    "tags": ("STRUCTURAL_TAG", False),
    "synthetic": ("SYNTHETIC", True),
    "stateless crypto": ("STATELESS_CRYPTO", False),
}
ALL_FORMS = "\n".join(text for text, _password in FORMS.values())
_URL = re.compile(r"[a-z][a-z0-9+.\-]*://\S+")


def _echo(stream: bool):
    """A stub provider that echoes the text it received, as JSON or one character per event."""

    def callback(request: httpx.Request) -> httpx.Response:
        received = json.loads(request.content)["messages"][0]["content"]
        if not stream:
            return httpx.Response(
                200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": received}}]}
            )
        events = "".join(
            "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": piece}}]}) + "\n\n"
            for piece in received
        )
        return httpx.Response(
            200, content=(events + "data: [DONE]\n\n").encode(), headers={"content-type": "text/event-stream"}
        )

    return callback


def _round_trip(text: str, mode: str, session: str, stream: bool, httpx_mock) -> tuple[str, str]:
    httpx_mock.add_callback(_echo(stream), method="POST", url=OPENAI_CHAT)
    body: dict = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}], "stream": stream}
    response = client.post(
        "/v1/chat/completions", headers={**BYOK, "X-Session-ID": session, "X-Shield-Masking-Mode": mode}, json=body
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"], _reply(response, stream)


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
def test_every_form_is_restored_in_every_restoring_mode(mode, stream, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)

    sent, got = _round_trip(ALL_FORMS, header, f"url-passwords-{mode}-{stream}", stream, httpx_mock)

    for _text, password in FORMS.values():
        assert password not in sent, (password, sent)
    assert got == ALL_FORMS, (sent, got)


@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
def test_a_password_read_with_a_dotted_host_as_an_address_is_not_sent_in_part(mode, httpx_mock, monkeypatch):
    # The e-mail rule reads "pw@db.example.com" as an address, so the host is replaced too.
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    text = "postgres://app:S3cr3t" "!pw@db.example.com:5432/prod"

    sent, got = _round_trip(text, header, f"url-passwords-dotted-{mode}", False, httpx_mock)

    assert "S3cr3t" not in sent and "pw@" not in sent, sent
    assert sent.startswith("postgres://app:") and sent.endswith(":5432/prod"), sent
    assert got == text


def _parts(url: str):
    """Scheme, user, host, port and path, read as the URL standard reads them."""
    split = urlsplit(url.removeprefix("jdbc:"))
    return split.scheme, split.username, split.hostname, split.port, split.path


@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
@pytest.mark.parametrize("name", sorted(FORMS))
def test_a_url_keeps_its_parts_around_the_stand_in_and_parses_after_restore(name, mode, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    text, password = FORMS[name]
    original = _URL.search(text).group(0)

    sent, got = _round_trip(text, header, f"url-passwords-{name}-{mode}", False, httpx_mock)

    assert got == text
    assert _parts(_URL.search(got).group(0)) == _parts(original)
    stand_in = _URL.search(sent).group(0)
    user_end = original.index(password)
    assert stand_in[:user_end] == original[:user_end], stand_in
    replaced = stand_in[user_end : stand_in.rindex("@")]
    assert not set(replaced) & set("@:/?# "), replaced
    if synthetic:
        # A synthetic stand-in is plain URL text: the URL parses with the same parts.
        scheme, user, host, port, path = _parts(original)
        if host in ("10.0.0.5", "2001:db8::1"):
            host = urlsplit(stand_in).hostname
        assert _parts(stand_in) == (scheme, user, host, port, path), stand_in
        assert urlsplit(stand_in.removeprefix("jdbc:")).password == replaced


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
def test_a_url_password_in_a_reply_is_replaced_with_response_redaction_on(stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    reply = "Use postgres://app:Rep1y!" "pw@db:5432/app first."

    def provider(request: httpx.Request) -> httpx.Response:
        return _echo(stream)(httpx.Request("POST", OPENAI_CHAT, json={"messages": [{"content": reply}]}))

    httpx_mock.add_callback(provider, method="POST", url=OPENAI_CHAT)
    body: dict = {"model": "gpt-4o", "messages": [{"role": "user", "content": "which URL?"}], "stream": stream}
    response = client.post("/v1/chat/completions", headers=BYOK, json=body)
    assert response.status_code == 200, response.text

    assert _reply(response, stream) == "Use postgres://app:[PASSWORD_REDACTED]@db:5432/app first."


# A port, then "," or ";" and an address, as in a CSV row or a list, after a scheme: the text from
# the colon to the "@" is replaced as a URL password and the rest of the address as an e-mail
# address. Nothing of the address is sent, and the reply gets the original text back.
# text -> (the address, the words of it that must not be sent)
PORT_THEN_ADDRESS = {
    "https://api.example.com:443,ops@example.com": ("ops@example.com", ("ops",)),
    "redis://cache:6379;owner=bob@corp.com": ("bob@corp.com", ("owner", "bob", "corp")),
}


@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
@pytest.mark.parametrize("text", sorted(PORT_THEN_ADDRESS))
def test_an_address_after_a_port_and_a_comma_is_not_sent_and_comes_back(text, mode, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    address, words = PORT_THEN_ADDRESS[text]

    sent, got = _round_trip(text, header, f"port-then-address-{mode}-{len(text)}", False, httpx_mock)

    assert address not in sent, sent
    for word in words:
        assert word not in sent, (word, sent)
    assert got == text


def test_a_port_with_no_address_after_it_is_sent_as_written(httpx_mock):
    text = "see https://api.example.com:443 and ops@example.com"

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == "see https://api.example.com:443 and [EMAIL_1]"


# --- Settings -----------------------------------------------------------------------------

TWO_URLS = "redis://:Tr0ub" "4dor&3@cache:6380/0 and amqp://guest:gu3st" "!pw@rabbit:5672/"


def test_detect_passwords_false_sends_url_passwords_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "DETECT_PASSWORDS", False)

    sent = _sent({"messages": [{"role": "user", "content": TWO_URLS}]}, httpx_mock)

    assert sent["messages"][0]["content"] == TWO_URLS


def test_disabling_the_password_type_sends_url_passwords_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "PASSWORD")

    sent = _sent({"messages": [{"role": "user", "content": TWO_URLS}]}, httpx_mock)

    assert sent["messages"][0]["content"] == TWO_URLS


def test_an_allowed_password_is_kept_and_another_is_replaced(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "Tr0ub" "4dor&3")

    sent = _sent({"messages": [{"role": "user", "content": TWO_URLS}]}, httpx_mock)

    assert sent["messages"][0]["content"] == "redis://:Tr0ub" "4dor&3@cache:6380/0 and amqp://guest:[PASSWORD_1]@rabbit:5672/"


# --- Speed --------------------------------------------------------------------------------


@pytest.mark.parametrize("unit", ["a://", "x://u:p", "p://:@", "a://b:c@", "a:\\/\\/b:c@"], ids=repr)
def test_a_megabyte_of_url_pieces_is_scanned_in_linear_time(unit):
    text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]

    started = time.perf_counter()
    pii_engine.detect_spans(text, metered=False)
    elapsed = time.perf_counter() - started

    assert elapsed < 10, elapsed
