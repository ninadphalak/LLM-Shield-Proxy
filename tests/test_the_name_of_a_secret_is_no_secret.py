"""`GRANT = "refresh_token"` holds the name of a kind of secret, and no secret.

Such a value was replaced, and then everywhere in the text: `def refresh(self, refresh_token: str)` reached the model
as `def refresh(self, ref_x: str)`. Code for OAuth and for any API with a key is full of these names.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

NAMES = [
    'GRANT_TYPE_REFRESH_TOKEN = "refresh_token"\ndef refresh(self, refresh_token: str): ...',
    '{"token_endpoint_auth_method": "client_secret_post", "client_secret": "client_secret"}',
    'ENV_API_KEY = "ACME_API_KEY"\nos.environ["ACME_API_KEY"]',
    'AUTH_TOKEN: "ACME_AUTH_TOKEN"',
    '{"input_token": "nextToken", "output_token": "nextToken"}',
    "ssl_password='key_password'",
    # In a notebook the line goes on in JSON after the comma.
    '"    api_key=OPENAI_API_KEY,\\n",\n"    token=db_token,\\n"',
    "--token-type access_token --password-field db_password",
]
SECRETS = [
    ('refresh_token = "9fK2mQ7xLpV4"', "9fK2mQ7xLpV4"),
    ('SECRET_KEY = "my-dev-secret-77"', "my-dev-secret-77"),
    ('client_secret: "acme_prod_secret_key"', "acme_prod_secret_key"),
    ("API_KEY=ACME-7731-LIVE-KEYS", "ACME-7731-LIVE-KEYS"),
    ('"    api_key=Winter_Token_77,\\n"', "Winter_Token_77"),
    ("DB_PASSWORD=Winter_Token", "Winter_Token"),
    ("DB_PASSWORD=access_token1", "access_token1"),
]


@pytest.mark.parametrize("text", NAMES)
def test_a_name_is_sent_as_written(text):
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == text


@pytest.mark.parametrize("text, secret", SECRETS)
def test_a_secret_is_still_replaced(text, secret):
    assert secret not in pii_engine.redact_text(text, Vault(synthetic=False))
