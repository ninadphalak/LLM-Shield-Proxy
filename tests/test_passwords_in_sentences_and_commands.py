"""A password named in a sentence, given to a program on its command line, or written without quotes in a
settings line is replaced whole, and the caller gets it back. Text about passwords is sent as written.

The values are made up.
"""

from __future__ import annotations

import json
import re
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.security import written_passwords

client = TestClient(app)
OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
_STAND_IN = re.compile(r"\[(?:PASSWORD|SECRET_KEY)_\d+\]")

# Chosen by people, and made by a generator.
VALUES = ["hunter2" "X9!", "Summer" "2024", "blue7" "horse", "Falcon!" "Tiger84", "k7ABoa2" "#hkW^", "Wint3r" "32x"]
_SENTENCES = """Hi, my password is {}, can you check why the login fails?
The password for the staging server is {}. Please don't share it.
The admin password on the NAS is currently {} but I want to change it.
log in with user bob and password {} then open settings
Use password {} for the test account.
I reset the password to {} yesterday
I changed my password from {} to something else
her password is "{}"
His netflix password's {}
what's the password? it's {}
pw {} thx
login bob, pass {}
Your new password is **{}**
Use `{}` as the admin password.
{} is the password for the VPN
Log in as ana (password: {}) and export the list
password (for the router): {}
Password is now: {}
| Password | {} |
Password:\\n{}
     7\\tPassword:\\n     8\\t{}\\n     9\\tend
Password:\\n\\n```\\n{}\\n```
<p>Your temporary password is <b>{}</b></p>
Das WLAN-Passwort lautet {}.
Ändere das Passwort auf {}
Kennwort: {}
Le mot de passe est {} depuis lundi
La contraseña es {} y el usuario es ana
la clave del wifi es {}
a senha é {}
La password del router è {}
het wachtwoord is {}
hasło to {}""".split("\n")
SENTENCES = [line.replace("\\n", "\n").replace("\\t", "\t") for line in _SENTENCES]  # "\n" stands for a line break
COMMANDS = [
    "mysql -h db -u root -p'{}' app < dump.sql",
    'mysqldump -uroot -p"{}" app',
    "docker exec db mysql -uroot -p'{}' -e 'show tables'",
    "ssh db \"mysql -uroot -p'{}' app\"",
    "sshpass -p '{}' ssh bob@db",
    "curl -s -u 'bob:{}' https://api.acme.io/v1/me",
    'curl --user "bob:{}" https://api.acme.io/v1/me',
    "curl -X GET https://api.acme.io/v1 \\\n  -u 'bob:{}' \\\n  -H 'Accept: text/plain'",
    "http -a 'bob:{}' GET api.acme.io/v1",
    "redis-cli -h cache -a '{}' ping",
    "docker login -u bob -p '{}' registry.acme.io",
    "az login -u bob -p '{}'",
    "mongosh -u app -p '{}' --host db",
    "sqlcmd -S db -U sa -P '{}' -Q 'select 1'",
    "smbclient //files/share -U 'bob%{}'",
    "unzip -P '{}' a.zip",
    "ldapsearch -D cn=admin -w '{}' -b dc=acme",
    "echo '{}' | sudo -S apt update",
    "echo 'bob:{}' | sudo chpasswd",
    "net user bob {} /add",
    "CREATE USER app IDENTIFIED BY '{}';",
    "ALTER USER app WITH PASSWORD '{}';",
    "requirepass {}",
    "machine api.acme.io login bob password {}",
]


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


def _sent_text(text: str, httpx_mock) -> str:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    response = client.post("/v1/chat/completions", headers=BYOK, json=body)
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


def _replaced(text: str) -> list[str]:
    return [matched for _start, _end, _kind, matched in pii_engine.detect_spans(text, metered=False)]


@pytest.mark.parametrize("template", SENTENCES + COMMANDS)
def test_the_password_alone_is_replaced(template):
    for value in VALUES:
        assert _replaced(template.replace("{}", value)) == [value]


@pytest.mark.parametrize("template", [SENTENCES[0], SENTENCES[19], COMMANDS[0], COMMANDS[5], COMMANDS[20]])
def test_the_text_around_it_is_sent_as_written(template, httpx_mock):
    text = template.replace("{}", VALUES[0])

    sent = _sent_text(text, httpx_mock)

    assert VALUES[0] not in sent
    assert _STAND_IN.sub("\0", sent) == text.replace(VALUES[0], "\0")


@pytest.mark.parametrize("before", ["-", "x\n-", "x\n+", "x\\n", "x\\n-", "x\\\\n+", "     3\t", "$ ", "RUN ", "/usr/bin/"])
def test_a_command_in_a_patch_or_in_a_string_of_code_is_read(before):
    assert _replaced(f"{before}mysql -p{VALUES[0]} app") == [VALUES[0]]
    assert _replaced(f"{before}password is {VALUES[0]}") == ([] if before == "/usr/bin/" else [VALUES[0]])


def test_a_password_without_the_quotes_it_needs_is_replaced_whole():
    assert _replaced("mysql -uroot -pS3c" "ret&x9 app") == ["S3c" "ret&x9"]
    assert _replaced("PGPASSWORD=S3c" "ret&x9 psql -h db") == ["S3c" "ret&x9"]
    assert _replaced("pg_restore --password S3c" "ret&x9 x.dump") == ["S3c" "ret&x9"]


@pytest.mark.parametrize(
    "text",
    """The password is required for all users.
mysqldump -u root -p3307 db1
the password field renamed to passwd2
My password is not working since yesterday.
The password is stored in the vault.
The password is SHA256-hashed before it is saved.
password is hashed using PBKDF2WithHmacSHA256
password is base64-encoded in the header
password is Base64
Your password is too short: use 12 characters.
The password is at least 8 characters long
The password must contain 8 characters, 1 digit and 1 symbol.
password should be at-least-12-chars
The password is valid for 90days
The passcode is 6 digits
Password for user postgres:
password is validated by check_password()
Use password authentication instead of keys.
Use password1 field for the first entry.
password field2 is empty
password to access db01
password in Chapter3 of the guide
password is missing in config2.yaml
the password is sent via HTTP/2 to auth0
the password is stored in users.password_hash
Password is the same as AWS_SECRET_2
The password is for ana@acme.test2
The password was changed on 2026-11-04.
Use the password manager 1Password
password reset link expires in 24h
you need to pass it as an additional argument to ClusterLoader2
pass the file to step3
getent passwd user42
pwd is /home/app2
The password is read from $DB_PASSWORD
Das Passwort ist mindestens 12stellig
Das Passwort ist abgelaufen seit 12.11.2026
Le mot de passe est obligatoire
La contraseña es incorrecta
la clave primaria es id_cliente2
def login(user, password=None):
assert password == expected_password2
const password = await hash(pw1);
if (password !== confirmPassword2) {
$('input:password').val2()
mysql -u root -p app
mysql -P 3306 -h db
mysql -uroot -proot app
docker run -p 8080:80 nginx1
docker login -u AWS --password-stdin registry
docker compose -p app2 up
curl -u $USER:$TOKEN https://api.acme.io
curl -u "$USER:$PASS" https://api.acme.io
curl -u user:password https://api.acme.io
curl -u <user>:<password> https://api.acme.io
curl -u elastic:elastic localhost
sshpass -p "$PW" ssh db
redis-cli -a "$REDIS_PASSWORD" ping
http GET localhost:8000/a1
GRANT SELECT ON app TO ana IDENTIFIED BY 'password'
echo "done1" | sudo tee /etc/x
mkdir -p src/app2 && mysql --version""".split("\n"),
)
def test_text_about_passwords_is_sent_as_written(text):
    assert _replaced(text) == []


# --- A settings line ------------------------------------------------------------------------------

SIGNS = ["aB3" "&x9kL", "aB3" ";x9kL", "aB3" "<x9kL", "aB3" "'x9kL", "aB3" '"x9kL', "$aB3" "x9!kL", "aBc" "(x9kL", "$2y$10$" "Nq8x.Ab/x"]


@pytest.mark.parametrize("value", SIGNS)
@pytest.mark.parametrize(
    "template",
    ["DB_USER=app\nDB_PASSWORD={}\nDB_PORT=1", "export DB_PASSWORD={}", "DB_PASSWORD={} # staging", "+DB_PASSWORD={}\n",
     "     3\tDB_PASSWORD={}\n", "spring.datasource.password={}", "db:\n  user: app\n  password: {}\n  port: 1", "- password: {}"],
)
def test_a_value_without_quotes_goes_to_the_end_of_its_line(template, value):
    assert _replaced(template.replace("{}", value)) == [value]


@pytest.mark.parametrize(
    "text",
    ["DB_PASSWORD=$DB_PASS", "DB_PASSWORD=$$DB_PASS", "DB_PASSWORD=${DB_PASS:-x}", "PASSWORD=$(cat /run/pw1)", "password=getpass.getpass()",
     'password: ENV["DB_PASSWORD1"]', 'token = attach(ctx1', '"token" => $tokens["oauth1"],', "password: !vault |", "password: *pw",
     "password: &#34;", "const password = a1<b2(c)"],
)
def test_code_in_a_settings_line_is_sent_as_written(text):
    assert _replaced(text) == []


def test_the_settings_behind_a_password_on_the_same_line_stay():
    assert _replaced("Password=Summer" "2024;Server=db1;Port=1") == ["Summer" "2024"]
    assert _replaced("password=Summer" "2024&user=ana") == ["Summer" "2024"]


# --- The way back -----------------------------------------------------------------------------------

GLUED = ["mysql -uroot -p{} app", "mysql -uroot -p{}", "7z x -p{} a.7z", "curl -u bob:{} https://api.acme.io", "(password: {})"]
ALL = "\n".join(template.replace("{}", value) for template, value in zip(GLUED + SENTENCES[:20] + COMMANDS, VALUES * 10))


def _echo(stream: bool, tool: bool):
    def callback(request: httpx.Request) -> httpx.Response:
        received = json.loads(request.content)["messages"][0]["content"]

        def message(piece: str) -> dict:
            if not tool:
                return {"content": piece}
            return {"tool_calls": [{"index": 0, "id": "call_1", "type": "function", "function": {"name": "run", "arguments": piece}}]}

        received = json.dumps({"command": received}) if tool else received
        if not stream:
            return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", **message(received)}}]})
        events = "".join("data: " + json.dumps({"choices": [{"index": 0, "delta": message(piece)}]}) + "\n\n" for piece in received)
        return httpx.Response(200, content=(events + "data: [DONE]\n\n").encode(), headers={"content-type": "text/event-stream"})

    return callback


@pytest.mark.parametrize("synthetic", [False, True])
@pytest.mark.parametrize("tool", [False, True])
@pytest.mark.parametrize("stream", [False, True])
def test_the_caller_gets_every_password_back(stream, tool, synthetic, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    httpx_mock.add_callback(_echo(stream, tool), method="POST", url=OPENAI_CHAT)
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": ALL}], "stream": stream}

    response = client.post("/v1/chat/completions", headers=BYOK, json=body)

    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    assert not any(value in sent for value in VALUES)
    chunks = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")] if stream else [response.json()]
    parts = [choice.get("delta") or choice.get("message") or {} for chunk in chunks for choice in chunk.get("choices", [])]
    if tool:
        arguments = "".join(call["function"].get("arguments", "") for part in parts for call in part.get("tool_calls") or [])
        assert json.loads(arguments)["command"] == ALL
    else:
        assert "".join(part.get("content") or "" for part in parts) == ALL


# --- Settings and speed -----------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["DETECT_PASSWORDS", "DETECT_LABELED_SECRETS"])
def test_the_settings_for_passwords_turn_it_off(name, monkeypatch):
    monkeypatch.setattr(settings, name, False)

    assert _replaced(f"my password is {VALUES[0]}\nmysql -p{VALUES[0]} app") == []


@pytest.mark.parametrize(
    "unit",
    ["password ", "password is ", "password for the big old house ", "password **", 'password "', "password is `", "password:\n", "pass ", "a is the password ",
     "password \\\\\\\"", "curl -u ", "curl '", 'curl \\"', "mysql -p", "mysql \\\n", "http curl docker ", "sshpass -p a&", "echo a", "identified by '",
     "login a password ", "\nPASSWORD=a&b", "PASSWORD=$a(", "password: a<"],
    ids=repr,
)
def test_the_time_grows_with_the_length_of_the_text(unit):
    def seconds(size: int) -> float:
        text = (unit * (size // len(unit) + 1))[:size]
        best = 9e9
        for _ in range(3):
            started = time.perf_counter()
            list(written_passwords.find(text, lambda value: True))
            best = min(best, time.perf_counter() - started)
        return best

    assert seconds(80_000) < 9 * seconds(20_000) + 0.1


def test_a_password_is_found_in_a_listing():
    listings = {
        "read": "12\trequirepass {}\n13\tport 6379", "grep": "./redis.conf:12:requirepass {}", "patch": "@@ -1,2 +1,2 @@\n-requirepass old\n+requirepass {}",
        "mail": "> Password:\n> {}\n> Thanks", "a patch of notes": "@@ -0,0 +1,2 @@\n+Password:\n+{}", "json": json.dumps({"text": "Password:\n{}\nThanks"}),
    }  # fmt: skip
    for listing in listings.values():
        for value in VALUES:
            vault, text = Vault(synthetic=True, session_id="s"), listing.replace("{}", value)
            sent = pii_engine.redact_text(text, vault)
            assert value not in sent, sent
            assert vault.rehydrate(sent) == text
