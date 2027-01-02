"""A text for people or code after the name of a secret is sent as written; a password there is still replaced."""

import json

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.security.texts_and_code import Texts, is_a_text, is_quoted_code


def sent(text: str) -> str:
    return pii_engine.redact_text(text, Vault(synthetic=True, session_id="texts"))


ENGLISH = {
    "login": "Log in",
    "email": "Email address",
    "password": "Password",
    "confirm_password": "Confirm password",
    "forgot_password": "Forgot your password?",
    "new_password": "New password",
    "password_changed": "Your password has been changed.",
    "wrong_password": "Wrong password",
    "password_hint": "At least 8 characters",
    "api_token": "API token",
    "secret": "Secret",
    "access_key": "Access key",
    "logout": "Log out",
}


@pytest.mark.parametrize("indent", (None, 2))
def test_a_language_file_is_sent_as_written(indent: int | None) -> None:
    text = json.dumps(ENGLISH, indent=indent)
    assert sent(text) == text


@pytest.mark.parametrize(
    "text",
    (
        '"new_password": "Neues Passwort"',
        '"reset_password": "Réinitialiser le mot de passe"',
        "'password' => 'Contraseña',",
        "password: Пароль",
        '"password": "パスワード"',
        '"new_password": "新密码"',
        '"password": "密码不能为空",\n"name": "名称不能为空",\n"email": "邮箱格式不正确",\n"login": "登录失败"',
        '"wrong_password": "كلمة المرور غير صحيحة"',
        '"new_password": "Nova palavra-passe"',
        '"new_password": "M\\u1eadt kh\\u1ea9u m\\u1edbi"',
        "reset.password=Passwort zurücksetzen",
        '"new_password" = "New password";',
        "password: 'Password must have 8 characters',",
        "'password' => 'These credentials do not match what we have on file here.',",
        '"api_key": "Chiave API"',
        '"delete_token": "Delete token {name}?"',
        '{"errors": {"password": "can\'t be blank"}}',
        '"password": "is too short"',
        '"password": "must be at least 8 characters"',
        '"password": "This field is required."',
        'errors.password = "Too weak"',
        '"token": "has expired"',
    ),
)
def test_a_text_with_the_word_for_it_is_sent_as_written(text: str) -> None:
    assert sent(text) == text


@pytest.mark.parametrize(
    "text",
    (
        "'password' => 'required|string|min:8|confirmed',",
        'password: "required|min:8",',
        "'password' => 'hashed',",
        '"password": "varchar(255)"',
        "'password' => Hash::make($request->password),",
        "'password' => Hash::make($request->input('password')),",
        "$token = (string) $request->token;",
        "'password' => (string) $row['password'],",
        "$secret = Str::random(40);",
        "'api_key' => self::SECRET_KEY,",
        "'verify_csrf_token' => VerifyCsrfToken::class,",
        "$accessToken = ApiToken::query()->where('user_id', $id)->first();",
        'let password = env::var("DB_PASSWORD")?;',
        "  password = random_password.db1.result",
        "  password = data.aws_ssm_parameter.db1.value",
        "password: 'input[name=\"password\"]',",
        "webhook.show_secret = !webhook.show_secret;",
    ),
)
def test_code_is_sent_as_written(text: str) -> None:
    assert sent(text) == text


PASSWORDS = (
    "hunter2",
    "sunshine",
    "Sunshine",
    "password1",
    "Summer2024x",
    "correct horse battery staple",
    "Correct horse battery staple",
    "Correct Horse Battery Staple",
    "correct horse battery staple 42",
    "korrekt pferd batterie klammer",
    "солнце лошадь батарея",
    "password 123",
    "парольсекрет",
    "我的密码是秘密",
    "密码是-77x",
    "密码77",
    "密码abc",
    "парольАбв",
    "contraseñaXy",
    "Password!",
    "!Passwort!",
    "Пароль!",
    "密码 77",
    "77密码",
    "I love my dog",
    "long river stone cat",
    "My strong horse",
    "kQ7vT2xLm9!b",
    "blue|green|red7",
)
# "sunshine" alone in quotes is no find of the rule for names where the word is a common one; the ones here are.
FORMS = (
    '{{"host": "db.acme.io", "port": 5432, "user": "app", "db_password": "{}", "ssl": true}}',
    "return [\n  'host' => 'db',\n  'password' => '{}',\n  'port' => 5432,\n];",
    'DB_PASSWORD="{}"',
    '[db]\nuser = "app"\npassword = "{}"\n',
    'db:\n  user: app\n  password: "{}"\n  port: 5432',
    'connect(user="ana", password="{}")',
)


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("password", PASSWORDS)
def test_a_password_in_settings_and_code_is_still_replaced(password: str, form: str) -> None:
    assert password not in sent(form.format(password))


@pytest.mark.parametrize("password", PASSWORDS)
def test_a_password_in_a_record_of_a_person_is_still_replaced(password: str) -> None:
    record = {"name": "Ana Lopez", "city": "New York", "title": "Vice President", "company": "Acme Inc", "password": password}
    record.update({"country": "United States", "street": "Main Street", "hotel": "Grand Hotel", "car": "Red Fiat", "pet": "Mr Whiskers"})
    assert password not in sent(json.dumps(record, ensure_ascii=False, indent=2))


def test_a_list_of_accounts_is_no_language_file() -> None:
    accounts = [{"title": f"My account at {shop}", "login": "Sign in with ana", "password": "I love my " + pet} for shop, pet in
                (("the bank", "old dog"), ("the shop", "red cat"), ("work", "grey horse"), ("the gym", "white bird"), ("the club", "green frog"))]  # fmt: skip
    text = sent(json.dumps(accounts, indent=1))
    assert "I love my" not in text


WITHOUT_THE_WORD = {"login": "Log in", "email": "Email address", "forgot": "Forgot something?", "welcome": "Welcome back!", "save": "Save changes",
                    "sent": "We have sent you an email", "error": "Something went wrong", "name": "Your name here", "terms": "Terms of use"}  # fmt: skip


@pytest.mark.parametrize("name", ("password", "wifi_password", "api_token", "secret"))
@pytest.mark.parametrize("password", ("Sunny Porch 42", "Sunny porch 42", "Blue horse 7", "42 Blue horses", "Old red barn 365", "Sonnige Veranda 42", "Солнце лошадь 42"))
def test_a_few_words_with_a_number_are_replaced_in_a_language_file(password: str, name: str) -> None:
    text = json.dumps({**WITHOUT_THE_WORD, name: password, "help": "Need help?"}, ensure_ascii=False, indent=2)
    hidden = sent(text)
    assert password not in hidden
    assert hidden.count("\n") == text.count("\n") and "We have sent you an email" in hidden


@pytest.mark.parametrize(
    "value",
    (
        "Choose what nobody knows",  # no number
        "At least 8 characters",
        "Min 8 characters",
        "Step 2: new password",
        "Passwort in 5 Minuten ändern",
        "Wir haben dir vor 5 Minuten geschrieben",  # more than four words
        "Noch {count} Versuche",
    ),
)
def test_other_texts_of_a_language_file_go_out_as_written(value: str) -> None:
    text = json.dumps({**WITHOUT_THE_WORD, "password": value, "help": "Need help?"}, ensure_ascii=False, indent=2)
    assert sent(text) == text


@pytest.mark.parametrize("call", ("Hash::make('{}')", "\\Hash::make('{}')", "Crypt::encryptString('{}')"))
def test_the_password_inside_a_call_is_replaced_and_the_call_stays(call: str) -> None:
    line = f"'password' => {call},"
    text = sent(line.format("Winter2031x"))
    assert "Winter2031x" not in text
    before, after = line.split("{}")
    assert text.startswith(before) and text.endswith(after)


def test_the_environment_and_a_command_hold_no_texts() -> None:
    assert "Mein Passwort" not in sent('DB_PASSWORD="Mein Passwort"')
    assert "Passwort neu" not in sent('mysql --password="Passwort neu"')


def test_code_hidden_nowhere_is_hidden_in_no_later_message() -> None:
    vault = Vault(synthetic=True, session_id="later")
    first = "'password' => 'required|min:8',\n'password' => Hash::make($request->password),\n\"new_password\": \"New password\""
    later = "Hash::make($pin) with required|min:8. New users, new password."
    assert pii_engine.redact_text(first, vault) == first
    assert pii_engine.redact_text(later, vault) == later


def test_everything_is_replaced_with_redact_lookalikes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    assert "New password" not in sent('"new_password": "New password"')
    assert "required|min:8" not in sent("'password' => 'required|min:8',")


def test_neighbours_decide_about_a_text_without_the_word() -> None:
    entries = "\n".join(f'"k{at}": "This is the text number {word}",' for at, word in enumerate("one two three four five six seven eight nine".split()))
    text = '"password": "Choose what nobody knows",\n' + entries
    assert is_a_text("Choose what nobody knows", "PASSWORD", around=(Texts(text), text.index("Choose")))
    assert not is_a_text("Choose what nobody knows", "PASSWORD")
    assert not is_a_text("choose what nobody knows", "PASSWORD", around=(Texts(text), text.index("Choose")))


def test_a_list_of_rules_needs_a_known_rule() -> None:
    assert is_quoted_code("required|min:8")
    assert not is_quoted_code("blue|green|red")
    assert not is_quoted_code("required")
