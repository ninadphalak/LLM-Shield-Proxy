"""The proxy does not start on a published or trivial SHIELD_ENCRYPTION_KEY.

`.env.example` shipped `SHIELD_ENCRYPTION_KEY=000...0` (64 hex zeros) and the proxy accepted
it. STATELESS_CRYPTO tokens are AES-GCM under that key, so with a public key anyone who sees
a token, the provider included, can read the value inside it.
"""

from __future__ import annotations

import base64
import re
import secrets
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import crypto_vault

ROOT = Path(__file__).resolve().parents[1]
GENERATE = 'python -c "import secrets; print(secrets.token_hex(32))"'

WEAK_KEYS = {
    "the old .env.example key": "0" * 64,
    "zero bytes as base64": base64.b64encode(bytes(32)).decode(),
    "one repeated byte": "ab" * 32,
    "one repeated character": "x" * 48,
    "a key published in this repository's tests": "0123456789abcdef0123456789abcdef",
}


REMOVED = "ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY"


@pytest.fixture(autouse=True)
def _fresh_key_state(monkeypatch):
    monkeypatch.delenv(REMOVED, raising=False)
    monkeypatch.setattr(settings, "_settings_files_read", ())
    crypto_vault.zeroize_crypto_material()
    yield
    crypto_vault.zeroize_crypto_material()


def test_env_example_ships_no_usable_secret_and_says_how_to_make_one():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    values = dict(re.findall(r"^(SHIELD_ENCRYPTION_KEY|SHIELD_WATERMARK_SECRET)=(.*)$", text, flags=re.M))
    assert values == {"SHIELD_ENCRYPTION_KEY": "", "SHIELD_WATERMARK_SECRET": ""}
    assert GENERATE in text


@pytest.mark.parametrize("kind", sorted(WEAK_KEYS))
def test_startup_refuses_a_weak_key_and_says_how_to_generate_one(monkeypatch, kind):
    key = WEAK_KEYS[kind]
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", key)
    with pytest.raises(RuntimeError) as refused:
        with TestClient(app):
            pass
    message = str(refused.value)
    assert message.startswith("SHIELD_ENCRYPTION_KEY ")
    assert GENERATE in message
    assert "every replica at once" in message
    assert REMOVED not in message, "the refusal still offers the removed override"
    key_quoted = key in message
    assert not key_quoted, "the refusal repeats the key"


SHORT_KEY = "short-but-mixed-key"  # 19 bytes, not repeated, not published


def test_a_short_key_starts_with_one_error_line(monkeypatch, caplog):
    # 1.7.3 started with such a key; a patch release must too.
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", SHORT_KEY)
    with caplog.at_level("ERROR"):
        with TestClient(app) as client:
            assert client.get("/healthz").status_code == 200
    lines = [r for r in caplog.records if "shorter than 32 bytes" in r.getMessage()]
    assert len(lines) == 1 and lines[0].levelname == "ERROR"
    message = lines[0].getMessage()
    assert "SHIELD_ENCRYPTION_KEY" in message and GENERATE in message and "STATELESS_CRYPTO" in message
    quoted = SHORT_KEY in caplog.text
    assert not quoted, "the log repeats the key"


def test_a_short_key_is_still_refused_for_stateless_crypto(monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", SHORT_KEY)
    with pytest.raises(ValueError):
        crypto_vault.get_crypto_dek()
    with TestClient(app, raise_server_exceptions=False) as client:
        reply = client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer sk-proj-abc", "X-Session-ID": "s1",
                     "X-Shield-Masking-Mode": "STATELESS_CRYPTO"},
            json={"model": "m", "messages": [{"role": "user", "content": "Mail jane.doe@example.com today."}]},
        )
    assert reply.status_code >= 500
    assert not httpx_mock.get_requests(), "a request was forwarded without its key"


def test_a_reload_may_install_a_short_key(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", secrets.token_hex(32))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text(f"shield_encryption_key: '{SHORT_KEY}'\n", encoding="utf-8")
    settings.reload()
    installed = settings.SHIELD_ENCRYPTION_KEY == SHORT_KEY
    assert installed


def test_a_generated_key_starts_and_round_trips(monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", secrets.token_hex(32))
    httpx_mock.add_callback(
        lambda request: __import__("httpx").Response(
            200, json={"choices": [{"message": {"role": "assistant", "content": _first_token(request)}}]}
        ),
        method="POST",
        url="https://api.openai.com/v1/chat/completions",
    )
    with TestClient(app) as client:
        reply = client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer sk-proj-abc", "X-Session-ID": "s1",
                     "X-Shield-Masking-Mode": "STATELESS_CRYPTO"},
            json={"model": "m", "messages": [{"role": "user", "content": "Mail jane.doe@example.com today."}]},
        )
    assert reply.status_code == 200
    forwarded = httpx_mock.get_requests()[0].content.decode()
    assert "[ENC_v2_" in forwarded
    leaked = "jane.doe@example.com" in forwarded
    assert not leaked
    restored = reply.json()["choices"][0]["message"]["content"] == "jane.doe@example.com"
    assert restored


def _first_token(request) -> str:
    found = re.search(r"\[ENC_v2_[A-Za-z0-9_\-=]+\]", request.content.decode())
    return found.group(0) if found else ""


def test_an_unset_key_still_starts(monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", None)
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200


def _leave_removed_setting(monkeypatch, tmp_path, where: str) -> str:
    """Sets the override removed in 1.9.0 in `where`; returns how messages name that place."""
    if where == "environment":
        monkeypatch.setenv(REMOVED, "true")
        return "the environment"
    path = tmp_path / where
    line = f"{REMOVED.lower()}: true\n" if where == "config.yaml" else f"{REMOVED}=true\n"
    path.write_text(line, encoding="utf-8")
    monkeypatch.setattr(settings, "_settings_files_read", (str(path),))
    return str(path)


@pytest.mark.parametrize("where", ["environment", ".env", "config.yaml"])
def test_the_removed_override_no_longer_starts_a_weak_key(monkeypatch, tmp_path, where):
    named = _leave_removed_setting(monkeypatch, tmp_path, where)
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", "0" * 64)
    with pytest.raises(RuntimeError) as refused:
        with TestClient(app):
            pass
    message = str(refused.value)
    assert f"{REMOVED} was removed in 1.9.0 and has no effect; remove it from {named}." in message
    assert GENERATE in message and "\n" not in message
    assert "0" * 64 not in message


@pytest.mark.parametrize("where", ["environment", ".env", "config.yaml"])
def test_the_removed_override_with_a_good_key_starts_with_one_warning(monkeypatch, tmp_path, caplog, where):
    named = _leave_removed_setting(monkeypatch, tmp_path, where)
    with caplog.at_level("WARNING"):
        with TestClient(app) as client:
            assert client.get("/healthz").status_code == 200
    lines = [r for r in caplog.records if REMOVED in r.getMessage()]
    assert len(lines) == 1 and lines[0].levelname == "WARNING"
    assert f"removed in 1.9.0 and has no effect; remove it from {named}." in lines[0].getMessage()


def test_an_empty_removed_setting_is_not_reported(monkeypatch, tmp_path):
    path = tmp_path / ".env"
    path.write_text(f"{REMOVED}=\n", encoding="utf-8")
    monkeypatch.setattr(settings, "_settings_files_read", (str(path),))
    assert settings.removed_settings_text() == ""


def test_every_place_the_removed_setting_is_set_is_named(monkeypatch, tmp_path):
    monkeypatch.setenv(REMOVED, "true")
    env_file, yaml_file = tmp_path / ".env", tmp_path / "config.yaml"
    env_file.write_text(f"{REMOVED}=true\n", encoding="utf-8")
    yaml_file.write_text(f"{REMOVED.lower()}: false\n", encoding="utf-8")
    monkeypatch.setattr(settings, "_settings_files_read", (str(env_file), str(yaml_file)))
    places = f"the environment and {env_file} and {yaml_file}."
    assert settings.removed_settings_text().endswith(f"remove it from {places}")


def test_stateless_crypto_never_encrypts_under_a_weak_key(monkeypatch):
    # A weak key that reached the process some other way than startup (a hot reload).
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", "0" * 64)
    with pytest.raises(ValueError):
        crypto_vault.get_crypto_dek()


def test_a_reload_cannot_install_a_weak_key(monkeypatch, tmp_path):
    good = secrets.token_hex(32)
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", good)
    monkeypatch.chdir(tmp_path)
    weak = "shield_encryption_key: '" + "0" * 64 + "'\n"
    # The override removed in 1.9.0 does not let a reload install it either.
    (tmp_path / "config.yaml").write_text(weak + f"{REMOVED.lower()}: true\n", encoding="utf-8")
    monkeypatch.setenv("SHIELD_ENCRYPTION_KEY", good)
    settings.reload()
    kept = settings.SHIELD_ENCRYPTION_KEY == good
    assert kept
