"""`POSTGRES_PASSWORD: postgres` does not hide which database a compose file runs.

A password is replaced where it is written again without its label. When it is a word that also names the image,
the user or the database, all of them got one made-up word: `image: ref_x:16`, `ref_x://ref_x:ref_x@db`. The
model could no longer tell what the file is about.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault


def _sent(text):
    vault = Vault(synthetic=False)
    sent = pii_engine.redact_text(text, vault)
    assert vault.rehydrate(sent) == text
    return sent


@pytest.mark.parametrize(
    "text",
    [
        "image: postgres:16\nPOSTGRES_USER: postgres\nPOSTGRES_PASSWORD: {}\nURL: postgres://postgres:{}@db:5432/postgres",
        "image: wordpress:latest\nWORDPRESS_DB_PASSWORD: {}\n- ./wordpress:/var/www/html".replace("{}", "wordpress", 0),
        "MYSQL_PASSWORD={}\nMYSQL_USER=petclinic\npackage org.samples.petclinic;",
        '{{"user": "petclinic", "password": "{}"}} petclinic',
        "image: bitnami/postgres:16\nPOSTGRES_PASSWORD={}\n",
    ],
)
def test_only_the_password_is_replaced(text):
    word = next(word for word in ("postgres", "wordpress", "petclinic") if word in text)
    assert _sent(text.format(word, word)) == text.format("[PASSWORD_1]", "[PASSWORD_1]")


@pytest.mark.parametrize(
    "text, secret",
    [
        ("password: hunterhunter\nI typed hunterhunter", "hunterhunter"),  # names nothing
        ("user: Tr0ub4dor77\npassword: Tr0ub4dor77\nI typed Tr0ub4dor77", "Tr0ub4dor77"),  # no plain word
        ("user: ana\npassword: correcthorsebatterystaple\ncorrecthorsebatterystaple", "correcthorsebatterystaple"),
        ("username: hunterhunter2\npassword: hunterhunter\nI typed hunterhunter", "hunterhunter"),
    ],
)
def test_any_other_password_is_still_replaced_everywhere(text, secret):
    sent = _sent(text)
    assert secret not in sent.replace("hunterhunter2", "")


def test_the_version_of_a_package_is_no_password():
    text = '"generate-password": "^1.7.1", "password-strength": "10.0.12", "left-pad": "^1.7.1"'
    assert _sent(text) == text
    assert "1.7.1b" not in _sent('"password": "1.7.1b"')
