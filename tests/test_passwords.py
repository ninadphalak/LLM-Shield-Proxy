"""Passwords in URLs and after password labels are replaced as PASSWORD and restored in the reply.

Each test sends a request through the proxy to a stub provider and reads what the provider
received, or what the client got back. Only the password is replaced: the scheme, the user, the
host, the label and the quotes stay as written, so a URL still reads as one. A value that is code
(a variable, a call, a template, a type) is forwarded unchanged. Password values are written in
pieces, so the file holds no whole credential.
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
from llm_shield_proxy.engines import pii_engine as pii_engine_module
from llm_shield_proxy.engines.pii_engine import pii_engine

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)

# name -> (text, the passwords in it)
FORMS = {
    "postgres URL": ("DATABASE_URL=postgres://admin:S3cr3t" "Pass!@db.internal:5432/prod", ["S3cr3t" "Pass!"]),
    "mysql URL, IP host": ("mysql://app:Wint" "er2025!@10.0.0.5/app", ["Wint" "er2025!"]),
    "redis URL, empty user": ("redis://:Tr0ub" "4dor&3@cache:6380/0", ["Tr0ub" "4dor&3"]),
    "amqp URL": ("amqp://guest:gu3st" "!pw@rabbit:5672/", ["gu3st" "!pw"]),
    "https URL": ("curl https://bob:pa55" "word!@example.com/x", ["pa55" "word!"]),
    "jdbc URL": ("jdbc:postgresql://dbuser:Jdbc!" "Pass1@db:5432/app", ["Jdbc!" "Pass1"]),
    "unknown scheme": ("myproto://svc:Sv3!" "cret@broker:1234", ["Sv3!" "cret"]),
    "percent-encoded": ("postgres://admin:p%40ss" "%3Aw0rd@db:5432/x", ["p%40ss" "%3Aw0rd"]),
    "@ in the password": ("postgres://admin:p@ss" "!w0rd@db:5432/x", ["p@ss" "!w0rd"]),
    ".env line": ("DB_PASS=Wint" "er2025!", ["Wint" "er2025!"]),
    "password=": ("password=Wint" "er2025?", ["Wint" "er2025?"]),
    ".env line with a comma and a semicolon": ("SMTP_PASSWORD=ab,cd" ";e9", ["ab,cd" ";e9"]),
    "properties file, letters only": ("app.name=demo\nspring.datasource.password=letm" "einpw", ["letm" "einpw"]),
    "shell export": ("export PGPASSWORD=Pg!pa" "ss99", ["Pg!pa" "ss99"]),
    "MYSQL_PWD": ("MYSQL_PWD=My!sql" "pw1 mysql -u root", ["My!sql" "pw1"]),
    "letters only in an .env line": ("POSTGRES_PASSWORD=pgad" "minpw", ["pgad" "minpw"]),
    # In tool-call arguments json.dumps writes each character past ASCII as a "\uXXXX" escape.
    ".env line, accented": ("DB_PASS=P\u00e4ss" "wort1!", ["P\u00e4ss" "wort1!"]),
    ".env line, CJK first": ("DB_PASS=\u5bc6\u7801" "Abc123!", ["\u5bc6\u7801" "Abc123!"]),
    "YAML, accented": ("db:\n  password: Contrase\u00f1a" "99", ["Contrase\u00f1a" "99"]),
    "YAML": ("db:\n  password: Hunt" "er2!", ["Hunt" "er2!"]),
    "YAML, a line after": ("db:\n  password: Hunt" "er3!\n  user: app", ["Hunt" "er3!"]),
    ".env line, long": ("DB_PASS=" + "Lo0ng!" * 7, ["Lo0ng!" * 7]),
    "YAML environment": ("    environment:\n      POSTGRES_PASSWORD: s3cr" "etpw", ["s3cr" "etpw"]),
    "INI": ("[db]\npassword = Wint" "er2026", ["Wint" "er2026"]),
    "ADO": ("Server=db;Database=app;User Id=sa;Password=Str0ng!" "Pass;", ["Str0ng!" "Pass"]),
    "ODBC Pwd": ("Driver={ODBC};Server=db;Uid=sa;Pwd=Odbc#" "2024;", ["Odbc#" "2024"]),
    "query string": ("jdbc:mysql://db:3306/app?user=root&password=Q!pa" "ss42&ssl=true", ["Q!pa" "ss42"]),
    "--password VALUE": ("mysqldump --user root --password Dump!" "pw7 app", ["Dump!" "pw7"]),
    "--password=VALUE": ("pg_dump --password=Dump!" "pw8 app", ["Dump!" "pw8"]),
    "--dbpassword VALUE": ("tool --dbpassword Dump!" "pw9 app", ["Dump!" "pw9"]),
    "PASS: quoted": ("PASS: 'Hunt3r!" "x'", ["Hunt3r!" "x"]),
    "pass:=": ("pass:=S3cr3t" "!z", ["S3cr3t" "!z"]),
    "pass: annotated": ("pass: string = 'Hunt3r!" "y'", ["Hunt3r!" "y"]),
    "JSON in text": ('payload {"username": "bob", "password": "hunt' 'er22"}', ["hunt" "er22"]),
    "Python keyword": ('conn = connect(user="bob", password="hunt' 'er2!")', ["hunt" "er2!"]),
    "Python annotation": ('    password: str = "chan' 'geme"', ["chan" "geme"]),
    "PHP array": ("'password' => 'forge!" "123',", ["forge!" "123"]),
    "XML element": ("<password>mvn!" "Pass9</password>", ["mvn!" "Pass9"]),
    "after a label in prose": ("Username: bob Password: hunt" "er2", ["hunt" "er2"]),
}
URL_FORMS = [name for name, (text, _passwords) in FORMS.items() if "://" in text and "@" in text]
_PLACEHOLDER = re.compile(r"\[PASSWORD_\d+\]")

NOT_PASSWORDS = [
    "https://user@host/x and git@githost:org/repo.git and ssh://git@host/repo",
    "mailto:a@b and Contact:bob@host and http://[::1]:8080/ and mysql://root:@localhost/x",
    "postgres://u:${DB_PASS}@db/x postgres://u:$DB_PASS@db/x postgres://%s:%s@%s/%s",
    "f'postgres://{user}:{password}@{host}/db' and postgres://u:****@db/x and postgres://u:xxxx@db/x",
    "postgresql://user:password@localhost/db",
    "docker://python:3.12@sha256:" + "ab" * 32,
    "password=${DB_PASS}\npassword=$DB_PASS\npassword: {{ password }}\npassword=%s\npassword=<password>",
    "password={password}\npassword=os.environ['DB_PASS']\npassword = os.environ.get('DB_PASS')",
    "password=None\npassword: null\npassword=true\npassword=''\npassword: str\nDB_PASSWORD: SecretStr",
    "password: Optional[str] = None\npassword=password\npassword=args.password\npassword=getpass()",
    "Password: \nPassword:\nthe password is required\npassword must be 8 characters",
    "password=[PASSWORD_1]\npassword=ref_abcdefgh2345\npassword=********\npassword: xxxxxx",
    "def check(password: str) -> bool:\n    if not password:\n        user.set_password(raw_password)",
    'data["password"] = form.password\nPASSWORD_MIN_LENGTH=8\nPWD=/home/user\npwd: /srv/app',
    "first_pass = True\npass=1234 fail=0\nPASS: tests/test_a.py::test_b\n--- PASS: TestFoo (0.00s)",
    "usage: tool [--password PASSWORD]\n--password TEXT  The password\n--password-stdin",
    "parser.add_argument('--password', help='db password')\nread -s -p \"Password: \" pw",
    "${DB_PASSWORD:-changeme}\npassword: !vault |\npassword: *db_password\npassword: |",
    '{"password": "Passwort"}\n{"password": "string", "username": "string"}\npassword: hashedPassword',
    "{password: e, user: t}\npassword = pw\nif password == 'x':\npassword != other",
    "const password = req.body.password;\npassword: string;\npassword => $request->password,",
    "request: row.sentN === 0 ? 'pass' : 'fail',",
    'A hash after a label ("alice:sha256:...", "DB_PASS=md5:...") is a credential.',
    "def read(self, name, pwd=None):\n    def __init__(self, passwd=None):\n    'pwd': 'pwd#module-pwd',",
    'user, password = "wile", "coyote"',
    'query = "password="+pw+"&x"',
    "conn = connect(\n    user=user,\n    password=secret,\n)\nconnect(password=secret)\npassword=secret # set below",
    "def __init__(self, port, PASSWORD=None, timeout=None):\n    env = dict(POSTGRES_PASSWORD=db_password, USER=user)",
    "settings = dict(\n    DB_PASSWORD=None,\n    PASSWORD=True,\n    PGPASSWORD=password_from_env,\n)",
    "connect(host, PASSWORD=None,timeout=5)",
    "'password' => 'required|string|min:8|confirmed',\n'password' => ['required', 'confirmed'],",
    'postgres://u:ref_abcdefgh2345@db/x postgres://u:[REDACTED]@db/x password="ref_abcdefgh2345"',
    "DB_PASS=pre${SUFFIX}\npassword=abc{x}def",
    'raise ValueError("password: must be set")',
    "parts = '://u:Secr3t!x@h'",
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
    text, passwords = FORMS[name]
    for password in passwords:
        assert password not in sent, sent
    expected = text
    for password in passwords:
        expected = expected.replace(password, "\0")
    # Other types (a host IP address) keep their own stand-ins.
    sent = re.sub(r"\[(?!PASSWORD)[A-Z_]+_\d+\]", "\1", _PLACEHOLDER.sub("\0", sent))
    expected = expected.replace("10.0.0.5", "\1")
    assert sent == expected, sent


@pytest.mark.parametrize("name", sorted(FORMS))
def test_a_password_in_message_text_is_replaced(name, httpx_mock):
    sent = _sent({"messages": [{"role": "user", "content": FORMS[name][0]}]}, httpx_mock)

    _check_replaced(name, sent["messages"][0]["content"])


@pytest.mark.parametrize("name", sorted(FORMS))
def test_a_password_in_tool_call_arguments_and_tool_results_is_replaced(name, httpx_mock):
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


@pytest.mark.parametrize("text", NOT_PASSWORDS)
def test_code_templates_and_prose_are_forwarded_unchanged(text, httpx_mock):
    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == text


# A value after a password label that is also an address, a card or a digit run keeps its own
# type, and its span takes the digit group after it as it did before passwords were found.
GROWN = {
    "password=10.0.0.5 22": "password=[IP_ADDRESS_1]",
    "password=203.0.113.45 8080": "password=[IP_ADDRESS_1]",
    "password=4111" "1111" "1111" "1111 1234": "password=[CREDIT_CARD_1]",
    "pwd=1234567890" "1234567890 1234": "pwd=[LONG_DIGIT_RUN_1]",
    # A password that ends with an address grows as the address did.
    "DB_PASS=a,10.0.0.5 22": "DB_PASS=[PASSWORD_1]",
    # A password alone does not take a digit group after a space.
    "password=Secr3t!1 2345": "password=[PASSWORD_1] 2345",
}


@pytest.mark.parametrize("text", sorted(GROWN))
def test_a_value_of_another_type_after_a_label_keeps_its_type_and_its_digits(text, httpx_mock):
    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == GROWN[text]


def test_a_password_in_an_anthropic_request_is_replaced(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com")
    httpx_mock.add_response(
        method="POST", url="https://api.anthropic.com/v1/messages", json={"content": [{"type": "text", "text": "ok"}]}
    )
    url_form, label_form = FORMS["postgres URL"], FORMS[".env line"]
    body = {
        "model": "messages-model-1",
        "max_tokens": 10,
        "system": label_form[0],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": url_form[0]}]},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t1", "name": "bash", "input": {"command": "psql " + url_form[0]}},
            ]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": label_form[0]}]},
        ],
    }

    response = client.post("/v1/messages", headers={"x-api-key": "sk-ant-" "api03-test"}, json=body)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[-1].content.decode()
    for password in url_form[1] + label_form[1]:
        assert password not in sent, sent
    assert sent.count("[PASSWORD_") == 4, sent


# --- Restore ------------------------------------------------------------------------------

RESTORING_MODES = {
    "tags": ("STRUCTURAL_TAG", False),
    "synthetic": ("SYNTHETIC", True),
    "stateless crypto": ("STATELESS_CRYPTO", False),
}
ALL_FORMS = "\n".join(text for text, _passwords in FORMS.values())
ALL_PASSWORDS = [password for _text, passwords in FORMS.values() for password in passwords]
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

    sent, got = _round_trip(ALL_FORMS, header, f"passwords-{mode}-{stream}", stream, httpx_mock)

    for password in ALL_PASSWORDS:
        assert password not in sent, (password, sent)
    assert got == ALL_FORMS, (sent, got)


def _parts(url: str):
    """Scheme, user, host, port and path, read as the URL standard reads them."""
    url = url.removeprefix("jdbc:")
    split = urlsplit(url)
    return split.scheme, split.username, split.hostname, split.port, split.path


@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
@pytest.mark.parametrize("name", URL_FORMS)
def test_a_url_keeps_its_parts_around_the_stand_in_and_parses_after_restore(name, mode, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    text, (password,) = FORMS[name]
    original = _URL.search(text).group(0)

    sent, got = _round_trip(text, header, f"passwords-url-{name}-{mode}", False, httpx_mock)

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
        if host == "10.0.0.5":
            host = urlsplit(stand_in).hostname
        assert _parts(stand_in) == (scheme, user, host, port, path), stand_in
        assert urlsplit(stand_in.removeprefix("jdbc:")).password == replaced


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
@pytest.mark.parametrize("mode", ["SCRUB", "HMAC"])
def test_a_one_way_mode_replaces_every_form_and_gives_none_back(mode, stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "hmac-test-secret-not-a-real-one")

    sent, got = _round_trip(ALL_FORMS, mode, f"passwords-{mode}-{stream}", stream, httpx_mock)

    for password in ALL_PASSWORDS:
        assert password not in sent and password not in got, (password, sent, got)


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
def test_a_password_in_a_reply_is_replaced_with_response_redaction_on(stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    reply = "Use postgres://app:Rep1y!" "pw@db:5432/app or set DB_PASS=Rep1y!" "pw2 first."

    def provider(request: httpx.Request) -> httpx.Response:
        return _echo(stream)(httpx.Request("POST", OPENAI_CHAT, json={"messages": [{"content": reply}]}))

    httpx_mock.add_callback(provider, method="POST", url=OPENAI_CHAT)
    body: dict = {"model": "gpt-4o", "messages": [{"role": "user", "content": "which URL?"}], "stream": stream}
    response = client.post("/v1/chat/completions", headers=BYOK, json=body)
    assert response.status_code == 200, response.text
    got = _reply(response, stream)

    assert "Rep1y" not in got, got
    assert got == "Use postgres://app:[PASSWORD_REDACTED]@db:5432/app or set DB_PASS=[PASSWORD_REDACTED] first.", got


# --- Settings -----------------------------------------------------------------------------

LABEL_AND_URL = "DB_PASS=Wint" "er2025! and redis://:Tr0ub" "4dor&3@cache:6380/0"


def test_detect_passwords_false_sends_passwords_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "DETECT_PASSWORDS", False)

    sent = _sent({"messages": [{"role": "user", "content": LABEL_AND_URL}]}, httpx_mock)

    assert sent["messages"][0]["content"] == LABEL_AND_URL


def test_disabling_the_password_type_sends_passwords_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "PASSWORD")

    sent = _sent({"messages": [{"role": "user", "content": LABEL_AND_URL}]}, httpx_mock)

    assert sent["messages"][0]["content"] == LABEL_AND_URL


def test_an_allowed_password_is_kept_and_another_is_replaced(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "Tr0ub" "4dor&3")

    sent = _sent({"messages": [{"role": "user", "content": LABEL_AND_URL}]}, httpx_mock)

    assert sent["messages"][0]["content"] == "DB_PASS=[PASSWORD_1] and redis://:Tr0ub" "4dor&3@cache:6380/0"


# --- Speed --------------------------------------------------------------------------------


def test_test_output_and_prose_with_pass_reach_no_python_check(httpx_mock, monkeypatch):
    calls = []
    read_label = pii_engine_module._label_password
    monkeypatch.setattr(
        pii_engine_module, "_label_password", lambda text, at: (calls.append(text[at : at + 12]), read_label(text, at))[1]
    )
    text = (
        "=== RUN   TestParse\n--- PASS: TestParse (0.00s)\nPASS src/Button.test.tsx (5.1 s)\n"
        "PASS: tests/test_a.py::test_b\nWe pass the request on, and bypass the cache when the password is wrong."
    )

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == text
    assert calls == []


@pytest.mark.parametrize(
    "unit",
    ["password=", "pass", "a://", "x://u:p", "DB_PASS=a ", '"password": "', "--password ", "p://:@", "pwd:pwd:", "a://b:c@"],
    ids=repr,
)
def test_a_megabyte_of_label_and_url_pieces_is_scanned_in_linear_time(unit):
    text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]

    started = time.perf_counter()
    pii_engine.detect_spans(text, metered=False)
    elapsed = time.perf_counter() - started

    assert elapsed < 10, elapsed


# A label at the start of the text, or one or two characters in, is read the same whether or not
# the text ends in "$" (a shell prompt). "${NAME...}" before a label is a variable at any place.
_SECRET = "hunt" "er2Secret"
LABEL_AT_THE_START = {
    "at 0": f"DB_PASS={_SECRET}\nuser@host:~",
    "at 1, after {": "{DB_PASS=" + _SECRET + "}\nuser@host:~",
    "at 2, after {": " {DB_PASS=" + _SECRET + "}\nuser@host:~",
    "at 2, after a space": "x DB_PASS=" + _SECRET + "\nuser@host:~",
}


@pytest.mark.parametrize("prompt", ["$", ""], ids=["ends in $", "ends in ~"])
@pytest.mark.parametrize("name", sorted(LABEL_AT_THE_START))
def test_a_label_at_the_start_of_the_text_is_read_whatever_the_text_ends_with(name, prompt, httpx_mock):
    text = LABEL_AT_THE_START[name] + prompt

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == text.replace(_SECRET, "[PASSWORD_1]")


@pytest.mark.parametrize("prompt", ["$", ""], ids=["ends in $", "ends in ~"])
@pytest.mark.parametrize("text", ["${DB_PASSWORD:-" + _SECRET + "}", " ${DB_PASSWORD:-" + _SECRET + "}"], ids=["at 0", "at 1"])
def test_a_variable_at_the_start_of_the_text_is_left_alone(text, prompt, httpx_mock):
    text = text + "\nuser@host:~" + prompt

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == text


# A documented limit (LIMITATIONS.md): a label right after a dollar sign is read as a variable.
@pytest.mark.parametrize(
    ("text", "replaced"),
    [
        ("$DB_PASS=" + _SECRET, False),
        ("$DB_PASS: " + _SECRET, False),
        ("user@host:~$DB_PASS=" + _SECRET, False),
        ("$ DB_PASS=" + _SECRET + " ./run.sh", True),
        ("$ export DB_PASS=" + _SECRET, True),
    ],
)
def test_a_label_right_after_a_dollar_sign_is_read_as_a_variable(text, replaced):
    found = [(s[2], s[3]) for s in pii_engine.detect_spans(text)]

    assert found == ([("PASSWORD", _SECRET)] if replaced else [])
