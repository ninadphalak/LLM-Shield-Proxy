"""A password with digits after a comma in a settings list is replaced; a variable is not.

`connect(user=u, password=pw)` and `user=app, password=hunter2pass` have the same shape, so only the
text of the value decides. The values are made up.
"""

from __future__ import annotations

import itertools
import re

import pytest

from llm_shield_proxy.engines import pii_engine as engine
from llm_shield_proxy.engines.vault import Vault

LISTS = [
    "host=db1, user=app, password={}, port=5432",
    "Connect with host=db1, PASSWORD={} please",
    "2026-12-01 10:02:11 login failed: user=bob, password={}, attempt=3",
    "db: {{host: db1, user: app, password: {}, port: 5432}}",
    "user: app, password: {}",
    "DB_USER=app, DB_PASSWORD={}",
    "region=eu, api_key={}, timeout=30",
]
PASSWORDS = ["hunter2pass", "Summer2025", "dragon77", "secret123", "Dr4gonmoon", "kT7mQ2xW9vB4nR6z",
             "s3cretpass", "s3cret2025", "s3cr3tpass", "s3curepass99"]

# Why each entry of the three word lists is there: a name or a status that would else be replaced.
NUMBERED = """passwordSha256 sha1digest hmacSha384 hmacSha512 md5digest aes128key aes256key rsa2048pem rsa4096pem
base32text base64text utf8bytes utf16text int32value int64value uint32value uint64value ed25519key x25519key x509cert
secp256k1 pbkdf2hash argon2hash oauth2token auth0token jwtHs256 jwtRs256 jwtEs256 pkcs8der varchar255 http2client
s3bucket s3bucket2 s3client s3secret k8stoken e2etoken ec2token b64token expired30d expires2025 rotated2025 error401 attempt12""".split()
NAMES = """pw password1 password2 token2 pw1 user_password hashed_pw2 access_token2 dep_token0 s3_connection
CancellationToken11 API_KEY_1 TOKEN_1 response1 fixture1 auth0Token k8sToken step1Result
sha256 utf8 base64 md5 v2 http2 oauth2 u64 varchar varchar2 string hashed expired missing required optional
valid changed None null""".split()
CODE = [
    "connect(host=h, password={}, port=p)", "return dict(user=u, token={})", "const {{ user, password={} }} = props",
    "{{user: u, password: {}}}", "f(self, token: {}, x: int)", "UPDATE users SET name=n, password={} WHERE id=1",
    "User.create! name: name, password: {}", "Table users: id: int, password: {}, created: date",
    "login ok: user=bob, password={}, mfa=on",
]
STILL_MISSED = {
    "letters only": "host=db1, password=letmeinnow, port=1",
    "one digit at the end": "host=db1, password=letmein1, port=1",
    "one digit before a capital": "host=db1, password=Hunter2Pass, port=1",
    "fewer than 8 characters": "host=db1, password=hunter2, port=1",
    "an underscore": "host=db1, password=blue_horse_77, port=1",
    "two digits after a word that names a secret": "host=db1, password=Password12, port=1",
    "a technical name": "host=db1, password=passwordSha256, port=1",
    "a technical start": "host=db1, password=k8sadmin2025, port=1",
    "a status word": "host=db1, password=expired30d, port=1",
    "the first setting, with colons": "password: hunter2pass, user: app, host: db1",
    "the first setting, in braces with colons": "{password: hunter2pass, user: app}",
    "the first setting, in round brackets": "connect settings (password=hunter2pass, host=db1, user=app)",
    "spaces around =": "host = db1, password = hunter2pass, port = 1",
}


def _sent(text: str) -> str:
    vault = Vault("settings-list")
    sent = engine.pii_engine.redact_text(text, vault)
    assert vault.rehydrate(sent) == text
    return sent


@pytest.mark.parametrize("text", LISTS)
@pytest.mark.parametrize("password", PASSWORDS)
def test_a_password_with_digits_in_a_settings_list_is_replaced_and_restored(text, password):
    before, after = text.format(password).split(password)

    sent = _sent(text.format(password))

    assert password not in sent
    assert before in sent and sent.endswith(after)


@pytest.mark.parametrize("text", CODE)
def test_a_variable_a_type_or_a_status_after_a_comma_is_sent_as_written(text):
    for name in NAMES + NUMBERED:
        assert _sent(text.format(name)) == text.format(name)


def test_every_word_of_the_fixed_lists_has_an_example():
    used = " ".join(NUMBERED).lower()
    words = engine._NUMBERED_NAMES | engine._STATUS_WORDS | set(engine._NUMBERED_STARTS)
    assert [word for word in sorted(words) if word not in used] == []


@pytest.mark.parametrize("text", STILL_MISSED.values(), ids=STILL_MISSED)
def test_what_is_still_taken_for_a_variable(text):
    # Stated in LIMITATIONS.md. Not wanted, but a variable looks the same.
    assert _sent(text) == text


def test_nothing_found_before_is_lost_and_only_listed_values_with_digits_are_new(monkeypatch):
    # Compared with this same code, the value test off; that was checked against the earlier detector on 646,272 texts.
    # 57,288 texts, 2,376 new values, none lost. Without the value test the detector reads a label after a comma as it did before.
    before = ["", "x, ", "f(a=b, ", "f(", "{user: u, ", "x,\n", "x, --"]
    labels = ["password", "DB_PASSWORD", "api_key", '"token"']
    separators = ["=", ": ", ":", " = ", " : ", "=>"]
    values = PASSWORDS + NAMES[:14] + ["letmeinnow", "Ab1!cdef9", "'hunter2pass'", "abc12pass", "summer.sun25", "${PW}", "123456789"]
    after = ["", ", port=1", ")", "):", "}", ".x()", "(a)", " = other!9x", "; b", " and more", ", token=zz9!zz9z"]
    texts = ["".join(parts) for parts in itertools.product(before, labels, separators, values, after)]
    new = [engine._labeled_secrets(text) for text in texts]
    monkeypatch.setattr(engine, "_is_word_with_digits", lambda value: False)
    old = [engine._labeled_secrets(text) for text in texts]
    monkeypatch.undo()

    added = [(text, span) for text, was, now in zip(texts, old, new) for span in now if span not in was]

    assert [text for text, was, now in zip(texts, old, new) if not set(was) <= set(now)] == []
    assert len(texts) > 40_000 and len(added) > 1_000
    for text, (start, end, _kind) in added:
        assert engine._is_word_with_digits(text[start:end]), text
        assert re.search(r""",[ ]["]?(password|DB_PASSWORD|api_key|token)["]?(=|: ?)$""", text[:start]), text


@pytest.mark.parametrize(
    ("value", "replaced"),
    [("", False), ("a1" * 5_000, False), ("1234567890", True), ("пароль2025года", True), ("hunter٢٣pass", True), ("ünter22pass", True)],
    ids=["empty", "10,000 characters", "digits only", "Cyrillic", "Arabic digits", "an umlaut"],
)
def test_odd_values_raise_nothing(value, replaced):
    # The last four were replaced before too: a name in code is ASCII and does not start with a digit.
    text = f"host=db1, password={value}, port=5432"

    assert (_sent(text) != text) is replaced
