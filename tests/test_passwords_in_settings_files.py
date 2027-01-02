"""A password in a settings file is replaced, whatever ties it to its name.

"=" and ":" were read before. Kubernetes writes `name:` and `value:`, XML an element or two attributes,
PHP and most languages the next argument of a call, a Dockerfile a space, an export a column. All of
these sent the password as written.
"""

from __future__ import annotations

import json
import time

import pytest

from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

PASSWORDS = ["Summer" + "2024x", "blue-horse-77", "Tr0ub4dor" + "&3", "kT9vLp2q" + "Xw8rZ", "S3cret" + "!pass", "Zk8#pQ2" + "!vN5x"]
KEYS = ["k9f3zz81qq17" + "aa02bb33", "a8Kd93nVb27s" + "Lq0PzX4m"]
WORD = "correct" + "horse"

# {n} is the name, {v} the value.
FORMS = {
    "kubernetes": '        env:\n        - name: {n}\n          value: "{v}"\n        - name: MODE\n',
    "kubernetes, bare": "env:\n- name: {n}\n  value: {v}\n",
    "ecs": '{{"environment":[{{"name":"{n}","value":"{v}"}}]}}',
    "ecs in lines": '{{\n  "name": "{n}",\n  "value": "{v}"\n}}',
    "ecs in a string": '"{{\\"name\\": \\"{n}\\", \\"value\\": \\"{v}\\"}}"',
    "a field between": '{{"key": "{n}", "type": "secure", "value": "{v}"}}',
    "terraform": 'environment = [{{ name = "{n}", value = "{v}" }}]',
    "web.config": '<add key="{n}" value="{v}"/>',
    "spring": '<property name="{n}" value="{v}"/>',
    "php": "define( '{n}', '{v}' );",
    "python": 'value = os.getenv("{n}", "{v}")',
    "python, lines": 'config(\n    "{n}",\n    default="{v}",\n)',
    "java": 'props.put("{n}", "{v}");',
    "javascript": "const x = process.env.{n} || '{v}';",
    "php, fallback": "$x = $_ENV['{n}'] ?? '{v}';",
    "python, or": 'x = os.environ.get("{n}") or "{v}"',
    "ruby": "x: ENV.fetch('{n}') {{ '{v}' }}",
    "rust": 'env::var("{n}").unwrap_or("{v}".into())',
    "dockerfile": "FROM x\nENV {n} {v}\nRUN y\n",
    "apache": "  SetEnv {n} {v}\n",
}
# Forms in which a word of letters only is none to be sure of.
LOOSER = {
    "android": '<string name="{n}">{v}</string>',
    "hibernate": '<property name="{n}">{v}</property>',
    "markdown": "| user | {n} |\n|---|---|\n| ana | {v} |\n",
    "tabs": "name\t{n}\tteam\nana\t{v}\tx\nben\t{v}\ty\n",
    "builder": 'builder.{n}("{v}").build()',
}
LOGINS = {
    "csv": "user,{n}\nana,{v}\nben,{v}\n",
    "csv, quoted": '"email","{n}","team"\n"ana","{v}","a, b"\n',
    "semicolons": "login;{n}\nana;{v}\n",
}


VALUE_IN_BRACES = "blue77" + "Horse9"


def _sent(text: str) -> str:
    return pii_engine.redact_text(text, Vault(synthetic=True, session_id="s"))


@pytest.mark.parametrize("form", [*FORMS.values(), *LOOSER.values(), *LOGINS.values()], ids=[*FORMS, *LOOSER, *LOGINS])
def test_the_value_is_replaced_and_comes_back(form):
    for name, values in (("DB_PASSWORD", PASSWORDS), ("API_KEY", KEYS)):
        for value in values:
            vault, text = Vault(synthetic=True, session_id="s"), form.format(n=name, v=value)
            sent = pii_engine.redact_text(text, vault)
            assert value not in sent, sent
            assert vault.rehydrate(sent) == text
            assert len(sent.splitlines()) == len(text.splitlines())


def _lines(text, before):
    return "\n".join(before(number) + line for number, line in enumerate(text.split("\n"), 1))


# How an agent gets to see a file.
LISTINGS = {
    "read": lambda text: _lines(text, "{}\t".format),
    "read, arrows": lambda text: _lines(text, "{:6}\u2192".format),
    "cat -n": lambda text: _lines(text, "{:6}\t".format),
    "grep -n": lambda text: _lines(text, lambda number: f"{number}{':-'[number % 2]}"),
    "grep -rn": lambda text: _lines(text, lambda number: f"k8s/my-app.yaml{':-'[number % 2]}{number}{':-'[number % 2]}"),
    "grep -r": lambda text: _lines(text, lambda number: f"./conf/app.ini{':-'[number % 2]}"),
    "a new file in a patch": lambda text: "@@ -0,0 +1,9 @@\n" + _lines(text, lambda _: "+"),
    "a change in a patch": lambda text: "@@ -1,9 +1,9 @@\n" + _lines(text, lambda number: " -+"[number % 3]),
    "a quoted mail": lambda text: _lines(text, lambda _: "> "),
    "json": lambda text: json.dumps({"path": "a.txt", "content": text}),
    "a read in json": lambda text: json.dumps({"path": "a.txt", "content": _lines(text, "{}\t".format)}),
}


@pytest.mark.parametrize("listing", LISTINGS.values(), ids=LISTINGS)
def test_the_value_is_replaced_in_a_listing(listing):
    for form in [*FORMS.values(), *LOOSER.values(), *LOGINS.values(), "[client]\nuser = ana\n{n} = {v}\n", "localhost:5432:app:{n}:{v}\n"]:
        for value in [PASSWORDS[0], PASSWORDS[1], KEYS[1]]:
            vault, text = Vault(synthetic=True, session_id="s"), listing(form.format(n="DB_PASSWORD", v=value))
            sent = pii_engine.redact_text(text, vault)
            assert value not in sent, sent
            assert vault.rehydrate(sent) == text


def test_numbers_and_names_of_the_lines_themselves_stay():
    for text in ("user,password\n12-ana,Summer" + "2024x\n13-ben,kT9vLp2qXw8rZ", "password,user\n12:aB3xyz99,ana\n13:cD4xyz88,ben"):
        sent = _sent(text)
        assert "2024x" not in sent and "kT9v" not in sent and "aB3xyz99" not in sent


@pytest.mark.parametrize("form", [*FORMS.values(), *LOGINS.values()], ids=[*FORMS, *LOGINS])
def test_a_password_of_letters_only_where_a_value_must_follow(form):
    text = form.format(n="DB_PASSWORD", v=WORD)
    assert WORD not in _sent(text)


@pytest.mark.parametrize("text", [
    "<server><id>nexus</id><password>{}</password></server>",
    "<soap:Password Type=\"x\">{}</soap:Password>",
    'dataSource.setPassword("{}");',
    "client.withPassword('{}')",
    "[client]\nuser = ana\npassword = {}\n",
    "[db:vars]\nansible_password = {}",
    "localhost:5432:app:ana:{}\n",
    "*:*:*:ana:{}\n",
])  # fmt: skip
def test_more_places_of_a_password(text):
    for value in [*PASSWORDS, WORD]:
        assert value not in _sent(text.format(value)), text


@pytest.mark.parametrize("header", ["-H 'X-Api-Key: {}'", '-H "x-auth-token: {}"', "--header 'api_key:{}'", 'sh -c "curl -H \\"X-Api-Key: {}\\" $URL"'])
def test_a_key_in_a_header_of_curl(header):
    for key in [*KEYS, KEYS[0] + "cc44dd55ee66"]:
        assert key not in _sent(f"curl {header.format(key)} https://maps.example.com/v1")
    for text in ("X-Api-Key: $API_KEY", "token: string", "password: required", "X-Api-Key: YOUR_KEY_1"):
        assert _sent(f"curl -H '{text}' https://maps.example.com/v1") == f"curl -H '{text}' https://maps.example.com/v1"


@pytest.mark.parametrize("line", ["- {{name: DB_PASSWORD, value: {}}}", '{{name: "DB_PASSWORD", value: {}, x: 1}}'])
def test_an_entry_in_braces(line):
    assert VALUE_IN_BRACES not in _sent(line.format(VALUE_IN_BRACES))


def test_a_heading_of_two_words_and_a_line_without_a_section():
    for key in KEYS:
        assert key not in _sent(f"| service | API key |\n|---|---|\n| maps | {key} |\n")
    for value in PASSWORDS:
        assert value not in _sent(f"user = ana\npassword = {value}\n")


@pytest.mark.parametrize("text", [
    # Code that names a password.
    "password = get_password()\n", "password = user_password\n", "password = form.password\n", "password = password1\n",
    "password = newPassword\n", "token = next_token\n", "self.password = password\n", "pw = pw2\n",
    "set_password(user, password)", 'get_password("main")', 'validatePassword("abc")', "setPassword(password)", 'usePassword("x")',
    'getSecret("prod/db-1")', 'hash_password("x")', "const {password, token} = req.body;",
    'os.getenv("DB_PASSWORD", "")', 'os.getenv("DB_PASSWORD", None)', 'os.getenv("DB_PASSWORD", default)',
    "process.env.DB_PASSWORD || ''", "process.env.DB_PASSWORD || fallback", 'errors.password || "Required"',
    "Cache::put('reset_token', $resetToken, 3600);", "$this->payWithToken($a, $purchaseId);", '[{key: "payWithToken", value: function payWithToken() {}}]',
    '{key:"setPassword",value:function(t){return t}}', "{ key: 'password', value: process.env.PW }", '{ name: "token", value: undefined }',
    '{\n  name: "password",\n  value: form.password,\n}', "{name: password, value: field}",
    # Lists, types, columns and forms.
    'fields = ["password", "email", "name"]', '("password", "text", "submit")', 't("password", "Password")',
    'add_argument("password", "help")', "sa.Column('password', 'String')", 'validates("password", "presence")',
    '<input type="password" name="password" placeholder="Password">', '<label for="password">Password</label>',
    '<string name="forgot_password">Forgot?</string>', '<string name="password">Password</string>', "<password>string</password>",
    '<a href="/reset-password">here2</a>', "<th>Password</th><th>Token</th>", "<password></password>",
    # Placeholders and variables.
    "- name: DB_PASSWORD\n  value: $(DB_PASS)\n", '- name: DB_PASSWORD\n  value: "{{ .Values.pw }}"\n', "- name: DB_PASSWORD\n  value: \"\"\n",
    "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: db\n      key: password\n",
    '<add key="DbPassword" value="YOUR-PASSWORD"/>', "<password>${env.MAVEN_PW}</password>", "<password>********</password>",
    "ENV DB_PASSWORD $PW\n", "ENV DB_PASSWORD changeme\n", "define('DB_PASSWORD', 'password_here');", "define('DB_PASSWORD', getenv('PW'));",
    '{"name": "X-Api-Key", "value": "^[A-Za-z0-9]{16,32}$"}', 'OPTION("private-key", "PATH|URI")',
    # Tables and prose.
    "| Method | Password | OAuth |\n|---|---|---|\n| ssh | yes | no |\n| web | required | yes |\n",
    "| Field | Password | Notes |\n|---|---|---|\n| min | 8 | characters |\n", "token,count\nthe,120\nof,77\n",
    "| Token | Value |\n|---|---|\n| color-primary | #ffffff |\n", "The password, token and key are in the vault.\n",
    "main.c:12:5:error:expected\n", "app.py:120:self:name:Foo1\n", "tpm2:*:mfSTM:*:fw73.4.*:\n", "root:x:0:0:root:/root:/bin/bash\n",
])  # fmt: skip
def test_what_is_no_password_stays(text):
    assert _sent(text) == text


def test_only_the_heading_of_a_table_is_read_as_one():
    text = "user,password\n" + "".join(f"u{number},Summer{number}x\n" for number in range(50)) + "\nuser,Summer9x\n"
    sent = _sent(text)
    assert sent.startswith("user,password\n") and sent.count("Summer") == 0 or sent.endswith("user,Summer9x\n")
    assert all(f"u{number},Summer{number}x" not in sent for number in range(50))


@pytest.mark.parametrize("unit", [
    "password,token\n", "password\ttoken\tsecret\n", "pw," * 400 + "\n", "password" + " " * 60 + "\n", "password',\\n\\n\\n",
    "<password>x", 'name="password" ', "- name: DB_PASSWORD\n", "password" + "<" * 10, "a:1:b:c:", "getenv('password', ",
    "[a]\npassword = x\n", '"name":"password","a":"b","c":"d",', "x\npassword,token\n",
])  # fmt: skip
def test_the_time_grows_with_the_text(unit):
    def took(size: int) -> float:
        text, best = unit * (size // len(unit)), 9.0
        for _ in range(3):
            start = time.perf_counter()
            pii_engine.detect_spans(text)
            best = min(best, time.perf_counter() - start)
        return best

    assert took(80_000) < 8 * took(20_000) + 0.05


def test_the_switches_turn_it_off(monkeypatch):
    from llm_shield_proxy.core.config import settings

    text = FORMS["kubernetes"].format(n="DB_PASSWORD", v=PASSWORDS[0])
    monkeypatch.setattr(settings, "DETECT_PASSWORDS", False)
    assert _sent(text) == text
    monkeypatch.setattr(settings, "DETECT_PASSWORDS", True)
    monkeypatch.setattr(settings, "DETECT_LABELED_SECRETS", False)
    assert _sent(text) == text
