"""A password or a key after a label is replaced, and the label stays.

`DB_PASS=`, `password:`, `--password`, a JSON field named `password` and the like are replaced as
PASSWORD; `API_KEY=`, `client_secret:`, `GITHUB_TOKEN=`, `--token` and `Authorization: Bearer`
as SECRET_KEY. Only the value is replaced: the label, the separator and the quotes stay, so a
config file keeps its shape and the model can still read which setting it is. A value that is
no literal (a variable, a template, a placeholder, a path, a reference to a secret store, a type
name) is forwarded as written. Google, Stripe, Hugging Face and GitLab keys are found by their
prefix, as AWS_API_KEY. Secret values are written in pieces, so the file holds no whole credential.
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

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
ANTHROPIC_MESSAGES = "https://api.anthropic.com/v1/messages"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
CALLER_KEY = "sk-" + "ant-" + "api03-" + "labeled-secrets-test"

client = TestClient(app)

# name -> (text, the value that must not reach the provider, its type)
LABELED = {
    "env": ("DB_PASS=Wint" "er2025!", "Wint" "er2025!", "PASSWORD"),
    "env, letters only": ("DB_PASSWORD=letm" "einnow", "letm" "einnow", "PASSWORD"),
    "env, quoted with a space": ("DB_PASS='Wint" "er 2025!' # prod", "Wint" "er 2025!", "PASSWORD"),
    "export": ("export PGPASSWORD=s3cr" "et! && psql", "s3cr" "et!", "PASSWORD"),
    "yaml": ("database:\n  password: hunt" "er2\n  user: app", "hunt" "er2", "PASSWORD"),
    "yaml, letters only": ("  password: letm" "einnow\n", "letm" "einnow", "PASSWORD"),
    "properties": ("spring.datasource.password=Spr1ng" "!pw", "Spr1ng" "!pw", "PASSWORD"),
    "ini, spaced": ("[db]\npassword = Ini!" "pass9", "Ini!" "pass9", "PASSWORD"),
    "json": ('{"username": "bob", "password": "hunt' 'er22"}', "hunt" "er22", "PASSWORD"),
    "json, escaped quotes": ('{\\"password\\": \\"Esc4' 'ped!\\"}', "Esc4" "ped!", "PASSWORD"),
    "python literal": ('self.password = "Sup3' 'r!pw"', "Sup3" "r!pw", "PASSWORD"),
    "ruby hash": ("password => 'Rub7" "y!pw'", "Rub7" "y!pw", "PASSWORD"),
    "cli flag": ("mysqldump --user root --password Dump!" "pw7 app", "Dump!" "pw7", "PASSWORD"),
    "cli flag with =": ("mysql --password=Dump!" "pw8 -h db", "Dump!" "pw8", "PASSWORD"),
    "kubectl literal": ("kubectl create secret generic db --from-literal=password=Kub3" "pw!", "Kub3" "pw!", "PASSWORD"),
    "query string": ("jdbc:mysql://db:3306/app?user=root&password=Q!pa" "ss42&ssl=true", "Q!pa" "ss42", "PASSWORD"),
    "connection string": ("Server=db;User Id=sa;Password=Pass" "123!;Database=prod", "Pass" "123!", "PASSWORD"),
    "keystore": ("keyPassword=Stor" "e123!", "Stor" "e123!", "PASSWORD"),
    "passphrase": ("ssh_key_passphrase: correct-horse-" "battery-9", "correct-horse-" "battery-9", "PASSWORD"),
    "after a JSON escape": ("line1\\nDB_PASS=abc" "123!\\nNEXT=1", "abc" "123!", "PASSWORD"),
    # A "%" is a character of the password unless it starts a template ("%s", "%PW%").
    "percent at the end": ("DB_PASSWORD=Velv" "et181%", "Velv" "et181%", "PASSWORD"),
    "percent inside": ("password: uIZJ" "fO%V#lwY", "uIZJ" "fO%V#lwY", "PASSWORD"),
    "percent in json": ('{"password": "YX7O' 'j0CH%*D73V2zv"}', "YX7O" "j0CH%*D73V2zv", "PASSWORD"),
    "percent, digits and a letter": ("DB_PASSWORD=Tr0u" "bl3%41f", "Tr0u" "bl3%41f", "PASSWORD"),
    "percent and a conversion letter after digits": ("password: Ab9%" "12x!z", "Ab9%" "12x!z", "PASSWORD"),
    "a conversion inside a longer value": ("password: Tr0u" "bl3%s!", "Tr0u" "bl3%s!", "PASSWORD"),
    "a conversion at the end": ("DB_PASSWORD=MyP@" "ssw0rd%d", "MyP@" "ssw0rd%d", "PASSWORD"),
    # Words joined by a dot are a password after its label, unless they read as code (FORWARDED).
    "dot, before a semicolon": ("Password=Bleu" ".Ciel77;", "Bleu" ".Ciel77", "PASSWORD"),
    "dot, alone": ("Password=Wint" "er.Sun2025", "Wint" "er.Sun2025", "PASSWORD"),
    "dot, yaml": ("db:\n  password: bleu" ".ciel77\n  user: app", "bleu" ".ciel77", "PASSWORD"),
    "dot, yaml, letters only": ("db:\n  password: blue" ".summer\n", "blue" ".summer", "PASSWORD"),
    "dot, env, letters only": ("A=1\nDB_PASSWORD=Blue" ".Summer\nB=2", "Blue" ".Summer", "PASSWORD"),
    "dot, connection string": ("Server=db;User Id=sa;Password=Mai" ".Juin88;Database=prod", "Mai" ".Juin88", "PASSWORD"),
    "dot, query string": ("jdbc:mysql://db:3306/app?user=root&password=Lac" ".Vert42&ssl=true", "Lac" ".Vert42", "PASSWORD"),
    "dot, ini, spaced": ("[db]\npassword = Nord" ".Sud31", "Nord" ".Sud31", "PASSWORD"),
    "dot, PWD": ("UID=sa;PWD=Haut" ".Bas19;", "Haut" ".Bas19", "PASSWORD"),
    "dot, a word that is code elsewhere": ("pass=App" ".Winter25", "App" ".Winter25", "PASSWORD"),
    # A first word that is an ordinary noun reads as code only before a field name.
    "dot, a noun first, yaml": ("password: account" ".summer", "account" ".summer", "PASSWORD"),
    "dot, a noun first, capitals": ("Password=Client" ".Summer", "Client" ".Summer", "PASSWORD"),
    "dot, a noun first, connection string": ("User Id=sa;Password=session" ".summer;Database=prod", "session" ".summer", "PASSWORD"),
    "dot, a noun first, three words": ("password=user" ".blue.summer", "user" ".blue.summer", "PASSWORD"),
    "dot, a label word with digits": ("password=Blue" ".Pass77", "Blue" ".Pass77", "PASSWORD"),
    "dot, api key": ("API_KEY=ab12cd" ".ef34gh56", "ab12cd" ".ef34gh56", "SECRET_KEY"),
    "token": ("export GITHUB_TOKEN=abcd1234" "efgh5678", "abcd1234" "efgh5678", "SECRET_KEY"),
    "client secret": ("client_secret: 'a8f7d6s5" "a4q3'", "a8f7d6s5" "a4q3", "SECRET_KEY"),
    "api key": ('API_KEY="key-1234' '5678abcd"', "key-1234" "5678abcd", "SECRET_KEY"),
    "camel case": ('{"apiKey": "k3y-1234' '5678"}', "k3y-1234" "5678", "SECRET_KEY"),
    "cli token": ("vault login --token s.abcd1234" "efgh5678", "s.abcd1234" "efgh5678", "SECRET_KEY"),
    "bearer": ("curl -H 'Authorization: Bearer abc123def" "456ghi' https://x", "abc123def" "456ghi", "SECRET_KEY"),
    "basic": ('-H "Authorization: Basic dXNlcjpw' 'YXNzd29yZA=="', "dXNlcjpw" "YXNzd29yZA==", "SECRET_KEY"),
}
_STAND_IN = re.compile(r"\[(?:PASSWORD|SECRET_KEY)_\d+\]")

# Prefixed keys: (text, the key). Found by the key's own pattern, as AWS_API_KEY.
KEYS = {
    "google": "AIza" + "SyD-1234567890abcdefghijklmnopqrstu",
    "stripe secret": "sk_" + "live_" + "51Habcdefghijklmnopqrstuvwx",
    "stripe test": "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "stripe restricted": "rk_" + "live_" + "51Habcdefghijklmnopqrstu",
    "stripe webhook": "whsec_" + "abcdefghijklmnopqrstuvwxyz012345",
    "hugging face": "hf_" + "abcdefghijklmnopqrstuvwxyzABCDEFGH",
    "hugging face org": "api_" + "org_" + "abcdefghijklmnopqrstuvwxyzABCDEFGH",
    "gitlab personal": "glpat-" + "abcdefghij1234567890",
    "gitlab deploy": "gldt-" + "abcdefghij1234567890",
    "gitlab runner": "glrt-" + "abcdefghij1234567890",
    "gitlab routable": "glpat-" + "abcdefghij1234567890abcdefg" + ".01.0w1a2b3c4",
}

# Labels and values the model needs as written: none is a literal secret.
FORWARDED = [
    "max_tokens: 512",
    "eos_token: </s>",
    "page_token: CAESBggBEAEYAg",
    "next_token=abc123def456",
    "sort_key: created_at_2024",
    "public_key: AAAAB3NzaC1yc2E",
    "password_hash: abcd1234",
    "secretKeyRef:\n  name: db",
    "secret_name: db-creds",
    "PASSWORD_FILE=/run/secrets/db",
    "PWD=/home/user/project",
    "DB_PASS=${DB_PASS}",
    "DB_PASS=$DB_PASS",
    'password: "{{ .Values.db.password }}"',
    "password: %(password)s",
    'password = "%s"',
    "DB_PASS=%DB_PASS%",
    "password: ********",
    "password: <your-password>",
    "token: your_token_here",
    "password: changeme",
    '"password": null',
    '"password": ""',
    "password: !vault |",
    "password: ENC[AES256_GCM,data:abc]",
    "password: arn:aws:ssm:us-east-1:aws:parameter/db",
    "password: op://vault/db/password",
    "password = user_password",
    "connect(host, password=pw)",
    "password=os.environ['PW']",
    "const password = process.env.DB_PASSWORD;",
    "password = getpass()",
    "password=settings.DB_PASSWORD",
    "password=this.password2,",
    "connect(password=pw.password1)",
    "mysql_pwd=credentials.password2,",
    "this.password=e.target.value;",
    "password=form.field",
    "password: user.password,",
    "password: Sequelize.STRING,",
    "password: z.string()",
    "password = event.payload",
    "password = form.password",
    "password: session.token",
    "pwd = client.secret",
    "password=user.password_hash",
    "password: data.dbPassword",
    "password=user.passwordHash",
    "password=credentials.HASH",
    "password=response.data",
    "password = self.summer",
    "password=self.summer",
    "password: config.summer",
    "password = os.environ",
    "password=os.environ",
    "password = blue.summer",
    "token=module.exports.handler",
    "Password: see.the docs for the rules",
    "the password is Bleu" ".Ciel77",
    "if password == other:",
    "password: string;",
    "password?: string;",
    "password: PasswordField,",
    "Password: see below for the rules",
    "Your password: is required",
    "bypass=123456 compass: N12 passport: X1234567",
    "keyboard: qwerty123 monkey=banana123",
    "Password: [PASSWORD_1]",
    "password: ref_abcdefgh2345",
    "hf_hub_download(repo_id)",
    "postgres://u:${DB_PASS}@db/x",
]

# Parameters named like a secret: a bare value ends at the bracket that closes them, and what is left
# is a word that is never a secret.
SIGNATURES = [
    "def login(user, password=None):",
    "def f(user: str, password: str):",
    "def f(user: str, password: str) -> bool:",
    "def f(user, password=None)->bool:",
    "def f(user, password: Optional[str]):",
    "def f(user, password: Optional[str] = None):",
    "def login(\n    user: str,\n    password: str):\n    pass",
    "    password: str):",
    "function f(user: string, password: string) {",
    "const open = (user, password = null) => {",
    "const open = (user,password=null)=>{",
    "public login(user: string, password?: string): boolean {",
    "fun login(user: String, password: String): Boolean {",
    "func login(user: String, password: String) -> Bool {",
    "def login(user: String, password: String): Boolean = {",
    "fn login(user: &str, password: &str) -> bool {",
    "fn login(user: &str, password: String) -> bool {",
]

# A name before "):" can be a password in prose as well ("... password=sunshine): rotate it"). It is
# replaced, and the bracket and the colon stay, so the code keeps its shape: (text, name).
REPLACED_CLEANLY = [
    ("def connect(host, password=fallback):", "fallback"),
    ("def connect(password=DEFAULT_PASSWORD):", "DEFAULT_PASSWORD"),
    ("def f(user, password: Shape):", "Shape"),
    ("def f(user, password: Outer.Shape):", "Outer.Shape"),
    ("def connect(\n    host,\n    password=fallback):\n    pass", "fallback"),
    ("class A:\n    def login(self, user, token=missing):\n        return 1", "missing"),
    ("if verify(user, password=supplied):", "supplied"),
    ("if verify(user, password=pw):", "pw"),
    ("Client(url, api_key=supplied).chat()", "supplied"),
    ("def f(auth: Auth, key: str, api_key: ts.Node):", "ts.Node"),
    ("if verify(user, password=changeit):", "changeit"),
    ("the box (host db1, token: Blue" ".Summer): use it", "Blue" ".Summer"),
    ("if check(user, password=password2):", "password2"),
    ("const open = async (user: string, password: Shape): Promise<void> => {", "Shape"),
    ("fun login(user: String, password: String?): Boolean {", "String?"),
]

# Brackets of prose and Markdown: a password in them is replaced, however it is spelled.
PROSE_BRACKETS = [
    "Log in to **staging** (password: {}).",
    "Log in to **staging** (user app, password: {}).",
    "- **staging** (user app, password: {}): use it",
    "* **Admin** (login: root, password={}).",
    'Log in to "staging" (password: {}). Then',
    "`db1` (password: {}): x",
    "Log in to _staging_ (password: {}).",
    "See [wiki](https://w.example/x) (password: {}).",
    "- (password: {}): x",
    "> (password: {}): x",
    "Notes\n(password: {}): x",
    "On staging, (password: {}): x",
    "credentials for (user: a, password: {}).",
    "Admin (password: {}).",
    "Admin (user app, password: {}).",
    "Our lambda handler reads password={}: rotate it",
    "Error: login(user=app, password={}): timed out",
    "AuthFailure(password={}): timeout",
    "db.connect(password={}).execute()",
    "The script calls process(data\nLater in the thread, Bob wrote: password={}): keep it safe",
    "password={}): invalid",
    "the saved password={}): rotate it",
    "It worked with user=app and password={}): nobody knows why.",
    "The new one is below\npassword={}): use it today",
    "I ran open(5) and then password={}): it failed",
    "I ran get(user(5)) and then password: {}): it failed",
    "password = ({})",
]
# Built from words here, so that no whole credential stands in the file.
SPELLINGS = ["letm" "einnow", "Pass" "word123", "mypass" "word1", "hunt" "er2pass", "sun" "shine", "my_sec" "ret_pass"]

# A literal keeps being found where a bracket closes after it: (text, value, type).
CLOSED = [
    ('connect(password="hunt' 'er2pass"):', "hunt" "er2pass", "PASSWORD"),
    ("if connect(host, password=hunt" "er2pass):", "hunt" "er2pass", "PASSWORD"),
    ("the box (user app, password: hunt" "er2pass): use it", "hunt" "er2pass", "PASSWORD"),
    ("the box (user app, password: letm" "einnow): use it", "letm" "einnow", "PASSWORD"),
    ("log in (password: Wint" "er2025!) first", "Wint" "er2025!", "PASSWORD"),
    ("DB_PASS=letm)" "einnow", "letm)" "einnow", "PASSWORD"),
    ("open(user=u, password=letm)" "einnow) failed", "letm)" "einnow", "PASSWORD"),
    ("password: letm" "einnow):", "letm" "einnow", "PASSWORD"),
    ("the box (host db1, token: abcd" "1234efgh): use it", "abcd" "1234efgh", "SECRET_KEY"),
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


def _sent_text(text: str, httpx_mock) -> str:
    return _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)["messages"][0]["content"]


CODE_AFTER_A_NAME = [
    "const hashPassword = (password: string): string => {",
    "const hashPassword = async (password: string): Promise<string> => {",
    "export const verifyToken=(token:string)=>{",
    "const handlers={verifyToken:(token)=>{}}",
    "  onChangePassword: (value: string) => void,",
    "const verifyToken = await loadToken();",
    "const verifyToken = new TokenVerifier(options);",
    "const getApiKey = isProd ? readKey : askKey;",
    "const getApiKey = `${prefix}-key`;",
    'self.password = (password or "").strip()',
    "lambda user, password=None: user",
    "function login(user:string,password:string):void{",
]


def _found(text: str) -> list[tuple[str, str]]:
    return [(span[2], span[3]) for span in pii_engine.detect_spans(text, metered=False)]


# --- Found ----------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(LABELED))
def test_the_value_after_a_label_is_found_with_its_type(name):
    text, value, kind = LABELED[name]

    assert (kind, value) in _found(text), _found(text)


@pytest.mark.parametrize("name", sorted(LABELED))
def test_only_the_value_is_replaced_and_the_label_stays(name, httpx_mock):
    text, value, kind = LABELED[name]

    sent = _sent_text(text, httpx_mock)

    assert value not in sent, sent
    assert _STAND_IN.sub("\0", sent) == text.replace(value, "\0"), sent


@pytest.mark.parametrize("name", sorted(LABELED))
def test_the_value_in_tool_call_arguments_and_tool_results_is_replaced(name, httpx_mock):
    text, value, _kind = LABELED[name]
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

    assert value not in sent[1]["tool_calls"][0]["function"]["arguments"]
    assert value not in json.loads(sent[1]["tool_calls"][0]["function"]["arguments"])["file"]
    assert value not in sent[2]["content"]


@pytest.mark.parametrize("name", sorted(KEYS))
def test_a_prefixed_provider_key_is_replaced_as_a_key(name, httpx_mock):
    key = KEYS[name]

    assert _found(f"use {key} here") == [("AWS_API_KEY", key)]
    assert _sent_text(f"use {key} here", httpx_mock) == "use [AWS_API_KEY_1] here"


def test_a_prefixed_key_is_found_with_the_entropy_tier_off(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)

    for key in KEYS.values():
        assert _found(key) == [("AWS_API_KEY", key)], key


@pytest.mark.parametrize("text", FORWARDED)
def test_values_that_are_no_literal_secret_are_forwarded(text, httpx_mock):
    assert _sent_text(text, httpx_mock) == text


@pytest.mark.parametrize("text", SIGNATURES)
def test_a_function_signature_and_a_call_are_sent_as_written(text, httpx_mock):
    assert _sent_text(text, httpx_mock) == text


@pytest.mark.parametrize("text, name", REPLACED_CLEANLY)
def test_a_name_before_a_closing_bracket_is_replaced_and_the_bracket_stays(text, name, httpx_mock):
    sent = _sent_text(text, httpx_mock)

    start = text.rindex(name)
    assert _STAND_IN.sub("\0", sent) == text[:start] + "\0" + text[start + len(name) :]


@pytest.mark.parametrize("text, value, kind", CLOSED)
def test_a_literal_before_a_closing_bracket_is_replaced_alone(text, value, kind, httpx_mock):
    assert (kind, value) in _found(text), _found(text)
    assert _STAND_IN.sub("\0", _sent_text(text, httpx_mock)) == text.replace(value, "\0")


@pytest.mark.parametrize("value", SPELLINGS)
@pytest.mark.parametrize("text", PROSE_BRACKETS)
def test_a_password_in_the_brackets_of_prose_is_replaced(text, value):
    assert any(kind == "PASSWORD" and value in found for kind, found in _found(text.format(value)))


FIXED_WORDS = ["None", "null", "nil", "undefined", "True", "False", "true", "false"]
FIXED_TYPES = [
    "str", "string", "String", "int", "bool", "boolean", "bytes", "any", "Any", "object", "number", "SecretStr",
]
GRID_LABELS = ["password", "DB_PASSWORD", "pwd", "token", "api_key", "client_secret"]
GRID_VALUES = [
    *FIXED_WORDS, *FIXED_TYPES, "Optional[str]", "string[]", "String?", "NONE", "Str", "unknown", "hidden", "changeit",
    "your_password", "my_secret", "pw", "sunshine", "letm" "einnow", "blue_horse", "userToken", "key_name", "password2",
    "hunt" "er2pass", "Pass" "word123", "Wint" "er2025!", "Blue.Summer", "Summer.Sun25", "settings.DB_PASSWORD",
    "ts.Node", "os.getenv(X)", "ab)cd9efgh", "ab).cd9!x", "x9]kd)2efg", "a(b)c)d9ef", "$PW", "****", "'quo" "ted99'",
]
GRID_SEPARATORS = ["=", ": ", ":", " = ", " => "]
GRID_FOLLOWERS = [
    "", ")", "):", ").", "),", ") {", "){", ").execute()", ").name", ") =>", ")=>{", ")->x:", ")]", "}):", "});", "):\n  x", "]", " x",
]
GRID_CONTEXTS = [
    "{}", "name({}", "name(a=1, {}", "name(\n    a=1,\n    {}", "the box (user app, {}", "**box** (login: a, {}",
    "process(data\nLater: {}", "{{a: 1, {}", "--{}", "f = lambda a, {}",
]


def test_the_closing_bracket_only_makes_a_span_shorter(monkeypatch):
    """Against the reading without the cut: every value is found at the same place, never longer,
    and only the fixed words before a closing bracket are left alone. With `_own_end` answering the
    end of the value, nothing is cut, which is the reading before the rule."""
    from llm_shield_proxy.engines import pii_engine as engine

    texts = [
        (context.format(label + separator + value + follower), separator)
        for label in GRID_LABELS
        for separator in GRID_SEPARATORS
        for value in GRID_VALUES
        for follower in GRID_FOLLOWERS
        for context in GRID_CONTEXTS
    ]
    now = [engine._labeled_secrets(text) for text, _separator in texts]
    monkeypatch.setattr(engine, "_own_end", lambda value, follows: len(value))
    before = [engine._labeled_secrets(text) for text, _separator in texts]

    shorter = left = 0
    for (text, separator), old, new in zip(texts, before, now, strict=True):
        ends = {(start, kind): end for start, end, kind in new}
        assert {(start, kind) for start, _end, kind in old} >= set(ends), text
        for start, end, kind in old:
            if (start, kind) in ends:
                cut = ends[start, kind]
                assert start < cut <= end and (cut == end or text[cut] in ")]}"), text
                shorter += cut < end
            else:
                words = FIXED_WORDS + (FIXED_TYPES if ":" in separator else [])
                assert any(text.startswith(word, start) and text[start + len(word)] in ")]}" for word in words), text
                left += 1
    assert shorter and left


# A bare value that is one of these texts, whole, is syntax of code. Written out here, not taken from the rule.
CODE_TEXTS = [
    "(password:", "(token:", "(string:", "(value:", "(token?:", "(...args:", "(password", "(token", "(string",
    "(token:string)=", "(token)=", "(key,value)=", "({token:a})=", "()=",
    *(word + ":" for word in FIXED_WORDS), "string):void{", "string):void", "str):bool", "string):Promise",
]
# LiteLLM's reference to an environment variable: no secret, with quotes and without.
ENVIRON_TEXTS = ["os.environ/OPENAI_API_KEY", "os.environ/API_KEY", "os.environ/AZURE_KEY_2", "os.environ/db_password"]
NEAR_ENVIRON = [
    "os.environ/", "os.environ/certs/client.key", "os.environ/MY-API-KEY", "os.environ/2abcd", "xos.environ/API_KEY",
    "os.environ/API_KEY:x9Kq", "os.environ[API_KEY", "environ/API_KEY",
]
# Near to them, and a password can be written so: replaced as before.
NEAR_CODE = [
    "(hunt" "er2pass)", "(hunt" "er2pass", "(sunshine", "(sunshine)", "([sunshine", "lambda:", "(x9K:", "(x9K!mQ2vL", "(my-pass:", "([x9Kq", "([]x!9Kq",
    "(hunt" "er2)=", "(blue)=x", "(a)(b)=", "lambda2:", "sunshine:", "none:x9", "None:x9Kq", "str:", "string):hunt" "er2",
    "string):sunshine", "None):token", "string):void{x9", "x(password:", "async1!", "hunt" "er2:", "\U0001f511(a:", "(\U0001f511:",
]


def test_only_the_listed_code_texts_are_left_alone(monkeypatch):
    """Against the reading without the rule: every value is found at the same place, except when its own
    text is one of the listed ones, and nothing new is found."""
    from llm_shield_proxy.engines import pii_engine as engine

    texts = [
        context.format(label + separator + value + follower)
        for label in [*GRID_LABELS, "hashPassword", "verifyToken", "getApiKey"]
        for separator in GRID_SEPARATORS
        for value in [
            *CODE_TEXTS, *NEAR_CODE, *GRID_VALUES, *ENVIRON_TEXTS, *NEAR_ENVIRON, "'os.environ/API_KEY': abcd" "1234efgh",
            *(quote + inner + quote for quote in "\"'`" for inner in ENVIRON_TEXTS + NEAR_ENVIRON + ["os.environ/A B"]),
        ]
        for follower in ["", " x", ">{", "> x", ";", ", b", " = 1", "\nx", ")", "):"]
        for context in ["{}", "name(a=1, {}", "const f = {}", "the box (user app, {}", "f = lambda a, {}", "--{}"]
    ]
    now = [engine._labeled_secrets(text) for text in texts]
    monkeypatch.setattr(engine, "_is_code_syntax", lambda value, follows: False)
    monkeypatch.setattr(engine, "_ENVIRON_REFERENCE", re.compile(r"(?!)"))
    before = [engine._labeled_secrets(text) for text in texts]

    left = set()
    for text, old, new in zip(texts, before, now, strict=True):
        assert set(new) <= set(old), text
        for start, end, _kind in set(old) - set(new):
            assert text[start:end] in CODE_TEXTS + ENVIRON_TEXTS, text
            assert not text[start:end].endswith("=") or text[end] == ">", text
            left.add(text[start:end])
    assert {"(password:", "(...args:", "(token:string)=", "None:", "string):void{", *ENVIRON_TEXTS} <= left


@pytest.mark.parametrize("text", CODE_AFTER_A_NAME)
def test_code_after_a_name_that_ends_in_a_label_word_is_sent_as_written(text, httpx_mock):
    assert _sent_text(text, httpx_mock) == text


LITELLM_CONFIG = """model_list:
  - model_name: gpt-4o
    litellm_params:
      model: azure/gpt-4o
      api_base: os.environ/AZURE_API_BASE
      api_key: os.environ/AZURE_API_KEY  # read at start
  - model_name: claude
    litellm_params: {model: anthropic/claude, api_key: "os.environ/ANTHROPIC_API_KEY"}
general_settings:
  master_key: 'os.environ/LITELLM_MASTER_KEY'
  database_url: os.environ/DATABASE_URL
"""


@pytest.mark.parametrize("text", [LITELLM_CONFIG, json.dumps({"api_key": "os.environ/OPENAI_API_KEY"})])
def test_a_litellm_reference_to_an_environment_variable_is_sent_as_written(text, httpx_mock):
    assert _sent_text(text, httpx_mock) == text


def test_a_litellm_reference_in_a_json_field_is_sent_as_written(httpx_mock, monkeypatch):
    tool_input = {"api_key": "os.environ/OPENAI_API_KEY", "password": "os.environ/DB_PASSWORD"}

    assert _sent_tool_input(tool_input, httpx_mock, monkeypatch) == tool_input


@pytest.mark.parametrize("value", ["os.environ/certs/client.key", "'os.environ/MY KEY'", "sk-abcd" "1234efgh5678"])
def test_a_key_that_is_no_plain_reference_is_replaced(value, httpx_mock):
    sent = _sent_text(f"  api_key: {value}\n  master_key: os.environ/LITELLM_MASTER_KEY\n", httpx_mock)

    assert value.strip("'") not in sent and sent.endswith("master_key: os.environ/LITELLM_MASTER_KEY\n"), sent


ODD_VALUES = ["", "(", "()", "([{", "(" * 100_000, "(:", "\0", "(\0:", "(\ud83d:", "(\U0001f511:"]


@pytest.mark.parametrize("value", ODD_VALUES, ids=lambda value: ascii(value[:9]))
def test_an_odd_value_raises_nothing(value):
    for text in (f"password={value}", f"password={value}=>", f"password = {value} x"):
        pii_engine.detect_spans(text, metered=False)


@pytest.mark.parametrize("first", ["hunt" "er2pass", "None"])
def test_a_second_value_behind_the_bracket_stays_replaced(first, httpx_mock):
    # A bare name in a call is read as a variable, so a cut here would send the second value.
    second = "abcd" "1234efgh"

    assert second not in _sent_text(f"db(password={first}).open(token={second})", httpx_mock)


# --- Types and the entropy tier ---------------------------------------------------------------


def test_a_key_after_a_label_keeps_the_type_of_its_own_format(httpx_mock):
    github = "ghp_" + "Ab3dEf6hIj9lMn2pQr5tUv8xYz1bCd4fGh7j"
    stripe = KEYS["stripe secret"]

    sent = _sent_text(f"DB_PASS={github}\nSTRIPE_SECRET_KEY={stripe}", httpx_mock)

    assert sent == "DB_PASS=[GITHUB_PAT_1]\nSTRIPE_SECRET_KEY=[AWS_API_KEY_1]"


def test_the_label_stays_when_the_entropy_tier_reads_the_label_and_the_value_as_one_token(httpx_mock):
    # The entropy candidate takes "=" too, so "API_TOKEN=<value>" was one token, label and all.
    value = "Zq8" "Xw2Lm5Rt7Yp4Kd9Hs3Nf6"

    assert _sent_text(f"API_TOKEN={value}", httpx_mock) == "API_TOKEN=[SECRET_KEY_1]"


def test_a_value_that_is_also_an_address_keeps_that_type(httpx_mock):
    assert _sent_text("password: ops@example.com", httpx_mock) == "password: [EMAIL_1]"


# --- JSON fields ------------------------------------------------------------------------------


def _sent_tool_input(tool_input: dict, httpx_mock, monkeypatch) -> dict:
    """The input object of an Anthropic tool_use block, as it reached the provider."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com")
    body = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 64,
        "messages": [
            {"role": "user", "content": "connect"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "db", "input": tool_input}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "ok"}]},
        ],
    }
    httpx_mock.add_response(method="POST", url=ANTHROPIC_MESSAGES, json={"content": [], "role": "assistant"})

    response = client.post(
        "/v1/messages", headers={"x-api-key": CALLER_KEY, "anthropic-version": "2023-06-01"}, json=body
    )

    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][1]["content"][0]["input"]


def test_a_string_in_a_json_field_named_like_a_password_is_replaced_whole(httpx_mock, monkeypatch):
    secret = "Corr3ct horse!" "battery"
    token = "tok-" "9f8e7d6c5b4a"
    tool_input = {"host": "db.internal", "user": "app", "password": secret, "api_token": token, "port": 5432}

    sent = _sent_tool_input(tool_input, httpx_mock, monkeypatch)

    assert sent == {
        "host": "db.internal", "user": "app", "password": "[PASSWORD_1]", "api_token": "[SECRET_KEY_1]", "port": 5432
    }, sent


def test_each_string_in_a_list_under_a_password_field_is_replaced(httpx_mock, monkeypatch):
    first, second = "hunt" "er2horse", "s3cr" "3tpw9876"
    tool_input = {"password": [first, second], "notes": [first, "other1horse"]}

    sent = _sent_tool_input(tool_input, httpx_mock, monkeypatch)

    assert sent == {"password": ["[PASSWORD_1]", "[PASSWORD_2]"], "notes": ["[PASSWORD_1]", "other1horse"]}, sent


def test_a_json_field_with_a_placeholder_or_another_label_is_forwarded(httpx_mock, monkeypatch):
    tool_input = {"password": "${DB_PASS}", "token_type": "Bearer", "max_tokens": "512", "secretName": "db-creds"}

    assert _sent_tool_input(tool_input, httpx_mock, monkeypatch) == tool_input


def test_a_field_value_is_not_reused_from_the_scan_cache_for_other_text(httpx_mock, monkeypatch):
    # The same string under "password" and under "note": ordinary words are replaced only under the label.
    value = "plain words, " * 3
    tool_input = {"note": value, "password": value, "other": value}

    sent = _sent_tool_input(tool_input, httpx_mock, monkeypatch)

    assert sent == {"note": value, "password": "[PASSWORD_1]", "other": value}, sent


# --- Restore ----------------------------------------------------------------------------------

RESTORING_MODES = {
    "tags": ("STRUCTURAL_TAG", False),
    "synthetic": ("SYNTHETIC", True),
    "stateless crypto": ("STATELESS_CRYPTO", False),
}
ALL_LABELED = "\n".join(text for text, _value, _kind in LABELED.values())


def _echo(stream: bool):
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
def test_every_labeled_value_is_restored_in_every_restoring_mode(mode, stream, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    httpx_mock.add_callback(_echo(stream), method="POST", url=OPENAI_CHAT)
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": ALL_LABELED}], "stream": stream}

    response = client.post(
        "/v1/chat/completions",
        headers={**BYOK, "X-Session-ID": f"labeled-{mode}-{stream}", "X-Shield-Masking-Mode": header},
        json=body,
    )

    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    for _text, value, _kind in LABELED.values():
        assert value not in sent, (value, sent)
    assert _reply(response, stream) == ALL_LABELED


# --- Settings ---------------------------------------------------------------------------------

TWO = "DB_PASS=Wint" "er2025!\nGITHUB_TOKEN=abcd1234" "efgh5678!"


def test_detect_labeled_secrets_false_sends_labeled_values_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "DETECT_LABELED_SECRETS", False)
    plain = 'DB_PASS=Wint' 'er2025!\nAPI_KEY="notmuch' 'entropy"'

    assert _sent_text(plain, httpx_mock) == plain


def test_detect_passwords_false_sends_labeled_passwords_and_keeps_labeled_keys(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "DETECT_PASSWORDS", False)

    assert _sent_text(TWO, httpx_mock) == "DB_PASS=Wint" "er2025!\nGITHUB_TOKEN=[SECRET_KEY_1]"


def test_an_allowed_password_is_kept_and_a_labeled_key_never_is(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "Wint" "er2025!,abcd1234" "efgh5678!")

    assert _sent_text(TWO, httpx_mock) == "DB_PASS=Wint" "er2025!\nGITHUB_TOKEN=[SECRET_KEY_1]"


def test_disabling_the_password_type_sends_labeled_passwords(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "PASSWORD")

    assert _sent_text(TWO, httpx_mock) == "DB_PASS=Wint" "er2025!\nGITHUB_TOKEN=[SECRET_KEY_1]"


def test_a_labeled_value_in_a_tool_call_id_is_sent_as_written(httpx_mock):
    call_id = "call_DB_PASS=Wint" "er2025q"
    call = {"id": call_id, "type": "function", "function": {"name": "f", "arguments": "{}"}}
    body = {
        "messages": [
            {"role": "user", "content": "x"},
            {"role": "assistant", "content": None, "tool_calls": [call]},
            {"role": "tool", "tool_call_id": call_id, "content": "ok"},
        ]
    }

    sent = _sent(body, httpx_mock)["messages"]

    assert sent[1]["tool_calls"][0]["id"] == call_id
    assert sent[2]["tool_call_id"] == call_id


# --- Speed ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unit",
    ["password=", "password=a.b7;", "a_token=b", "password: x ", 'password="', "password='a ", "--password ", "\\npassword=a",
     "token=" + "a" * 300 + " ", "key" * 30 + "=x ", "Authorization: Bearer ",
     "password=abc): ", "(x password=ab1c): ", "password=(", "password=(a: ", "password=(" + "a" * 250 + ")=>",
     "password=hunt" "er2pass, "],
    ids=repr,
)
def test_a_megabyte_of_label_pieces_is_scanned_in_linear_time(unit):
    text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]

    started = time.perf_counter()
    pii_engine.detect_spans(text, metered=False)
    elapsed = time.perf_counter() - started

    assert elapsed < 10, elapsed


def test_a_label_longer_than_the_limit_is_not_split_into_words(monkeypatch):
    # The length limit comes before the word regex, so a long run of capitals is never fed to it.
    from llm_shield_proxy.engines import pii_engine as engine

    class Refuses:
        def findall(self, label):
            raise AssertionError(f"the word regex ran on a label of {len(label)} characters")

    monkeypatch.setattr(engine, "_LABEL_WORDS", Refuses())
    label = "A" * (engine._LABEL_MAX_CHARS + 1) + "password"

    assert engine._label_kind.__wrapped__(label) is None


def test_the_same_value_written_again_without_its_label_is_replaced_too():
    # "password: X ... X": the second X has no label, and until 1.13 it reached the provider.
    secret = "Wint" "er2025!"
    text = f"DB_PASS={secret}\nIf that fails, log in by hand with {secret}."
    spans = pii_engine.detect_spans(text)
    found = [text[start:end] for start, end, entity_type, _ in spans if entity_type == "PASSWORD"]
    assert found == [secret, secret]


def test_a_short_value_is_not_replaced_where_it_stands_without_its_label():
    # Under 8 characters a repeat is left alone: it may be a word that only looks like the value.
    short = "s3cr" "et!"
    text = f"DB_PASS={short} and {short} more"
    spans = pii_engine.detect_spans(text)
    assert [text[start:end] for start, end, entity_type, _ in spans if entity_type == "PASSWORD"] == [short]


def test_a_repeat_inside_a_longer_word_is_left_alone():
    secret = "Wint" "er2025!"
    text = f"DB_PASS={secret} then x{secret}"
    spans = pii_engine.detect_spans(text)
    assert len([span for span in spans if span[2] == "PASSWORD"]) == 1
