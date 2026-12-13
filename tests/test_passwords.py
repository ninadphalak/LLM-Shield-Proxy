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
    "shell export": ("export PGPASSWORD=Pg!pa" "ss99", ["Pg!pa" "ss99"]),
    "MYSQL_PWD": ("MYSQL_PWD=My!sql" "pw1 mysql -u root", ["My!sql" "pw1"]),
    "letters only in an .env line": ("POSTGRES_PASSWORD=post" "gres", ["post" "gres"]),
    "YAML": ("db:\n  password: Hunt" "er2!", ["Hunt" "er2!"]),
    "YAML environment": ("    environment:\n      POSTGRES_PASSWORD: s3cr" "etpw", ["s3cr" "etpw"]),
    "INI": ("[db]\npassword = Wint" "er2026", ["Wint" "er2026"]),
    "ADO": ("Server=db;Database=app;User Id=sa;Password=Str0ng!" "Pass;", ["Str0ng!" "Pass"]),
    "ODBC Pwd": ("Driver={ODBC};Server=db;Uid=sa;Pwd=Odbc#" "2024;", ["Odbc#" "2024"]),
    "query string": ("jdbc:mysql://db:3306/app?user=root&password=Q!pa" "ss42&ssl=true", ["Q!pa" "ss42"]),
    "--password VALUE": ("mysqldump --user root --password Dump!" "pw7 app", ["Dump!" "pw7"]),
    "--password=VALUE": ("pg_dump --password=Dump!" "pw8 app", ["Dump!" "pw8"]),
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
