"""Coding-agent tool results: hashes and ids are not rewritten, and every replacement comes back.

Each test sends a request through the proxy to a stub provider. The restore tests echo the
redacted text back, so the client must get its own text back in every masking mode that
restores, streamed and not. Key-shaped values are built from parts at run time.
"""

from __future__ import annotations

import base64
import json
import random

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import header_scan
from tests.test_overlapping_detections import RESTORING_MODES, _one_by_one, _round_trip
from tests.test_tier1_misses import _guard_redacted, _reply_seen_by_client

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)


def _hex(seed: int, length: int) -> str:
    rng = random.Random(seed)
    return "".join(rng.choice("0123456789abcdef") for _ in range(length))


SHA = "4bae2c7d83a1194be5ecbe624469ec85053e4b81"


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)


def _forwarded(text: str, httpx_mock) -> str:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


# --- A replacement never runs over a space or into the next word ------------------------------

AWS_KEY = "AK" + "IA" + "Q4IV4ZSFS22U95W1"


@pytest.mark.parametrize(
    "text, expected",
    [
        (f"{SHA} 4bae2c7d83 feat(duckdb): x", "[SECRET_KEY_1] 4bae2c7d83 feat(duckdb): x"),
        (f"{SHA} 42 files changed", "[SECRET_KEY_1] 42 files changed"),
        (f"key {AWS_KEY} 12 files", "key [AWS_API_KEY_1] 12 files"),
    ],
    ids=["hash then a word", "hash then a number", "key then a number"],
)
def test_a_secret_replacement_stops_at_the_space(text, expected, httpx_mock):
    assert _forwarded(text, httpx_mock) == expected


def test_a_phone_number_still_takes_the_rest_of_its_digit_groups(httpx_mock):
    assert _forwarded("call 3333 3333 3333 now", httpx_mock).count("3333") == 0


# The phone and card patterns stop before a group that "_" or a letter follows; the growth after
# the match still takes that group, as in 1.8.0.
GLUED_NUMBERS = {
    "phone then underscore": ("Call +1 415 555 7532_ now", "7532"),
    "card then underscore": ("cc=4111 1111 1111 1111_", "1111_"),
    "phone then a letter": ("tel +1 415 555 7532x", "7532"),
}


@pytest.mark.parametrize("shape", sorted(GLUED_NUMBERS))
def test_a_number_glued_to_a_word_is_replaced_whole(shape, httpx_mock):
    text, last_group = GLUED_NUMBERS[shape]
    assert last_group not in _forwarded(text, httpx_mock)


@pytest.mark.parametrize("shape", sorted(GLUED_NUMBERS))
@pytest.mark.parametrize("mode", ["tags", "stateless crypto"])
def test_a_number_glued_to_a_word_is_restored(shape, mode, httpx_mock, monkeypatch):
    """Bracketed stand-ins come back. A synthetic stand-in glued to a word is the documented limit."""
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    text, last_group = GLUED_NUMBERS[shape]

    sent, got = _round_trip(text, header, f"glued-number-{mode}-{shape}", httpx_mock)

    assert last_group not in sent and got == text, (sent, got)


def test_identifiers_still_grow_a_key_over_a_space_as_in_1_8():
    """Session ids, tool names and other identifiers keep the 1.8.0 growth."""
    assert header_scan.replace_identifier_spans(f"{AWS_KEY} 12 x", "<R>") == "<R> x"


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
def test_a_hash_before_a_word_is_restored_in_every_restoring_mode(mode, stream, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    text = f"{SHA} 4bae2c7d83 feat(duckdb): x\nuuid=09758340-03ed-404b-ab12-a8ee4e83fa40 ok"

    sent, got = _round_trip(text, header, f"code-{mode}-{stream}", httpx_mock, _one_by_one if stream else None)

    assert SHA not in sent, sent
    assert got == text, (sent, got)


# --- A phone number inside an id is not a phone number -----------------------------------------

UUID = "123e4567-e89b-12d3-a456-426614174000"


@pytest.mark.parametrize(
    "text",
    [f"uuid={UUID}", f"id {UUID.upper()} ok", "run a8ee4e83-fa40-4910-9888-2446a091dc7d done"],
    ids=["uuid", "upper-case uuid", "uuid with digit groups"],
)
def test_digits_inside_a_uuid_are_left_alone(text, httpx_mock):
    assert _forwarded(text, httpx_mock) == text


@pytest.mark.parametrize(
    "text, phone",
    [
        (f"call 415-555-2671 about {UUID}", "415-555-2671"),
        ("4155552671-4155552672-4155552673-4155552674", "4155552671"),
        (f"X-Api-Key: {UUID}", "426614174000"),
    ],
    ids=["phone next to a uuid", "phones joined by dashes, no letter", "uuid next to a key word, as in 1.8.0"],
)
def test_a_phone_number_next_to_an_id_is_still_replaced(text, phone, httpx_mock):
    sent = _forwarded(text, httpx_mock)
    assert phone not in sent and "[PHONE_" in sent, sent


# A number joined to a UUID by a dash is not part of it, and a run of hex groups that is not
# exactly 8-4-4-4-12 is not a UUID: both are replaced as in 1.8.0, and restored.
JOINED_TO_AN_ID = {
    "phone before a uuid, in a file name": (f"recordings/+14155552671-{UUID}.wav", "4155552671"),
    "card before a uuid, in a path": (f"/pay/4111111111111111-{UUID}", "4111111111111111"),
    "phone after a uuid": (f"{UUID}-415-555-2671", "555-2671"),
    "spaced card after a uuid": (f"{UUID}-4111 1111 1111 1111 y", "1111 1111"),
    "digit run after a hex trace id": (f"trace {_hex(11, 16)}-{_hex(12, 16)}-1234567890123456789012", "1234567890"),
    "phone after 8 hex digits": ("415-555-2671-ab12cd34ef56ab78", "555-2671"),
}


@pytest.mark.parametrize("shape", sorted(JOINED_TO_AN_ID))
@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
def test_a_number_joined_to_an_id_is_replaced_and_restored(shape, mode, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    text, value = JOINED_TO_AN_ID[shape]

    sent, got = _round_trip(text, header, f"joined-{mode}-{shape}", httpx_mock)

    assert value not in sent, sent
    # Before a UUID the number's growth takes "-123" of "123e4567", as in 1.8.0, so a synthetic
    # stand-in is glued to "e4567" and stays in the reply (the documented limit, as in 1.8.0).
    if not (synthetic and shape in {"card before a uuid, in a path", "phone before a uuid, in a file name"}):
        assert got == text, (sent, got)


# --- Hashes whose syntax says they are hashes ---------------------------------------------------

H64, H40, H40B, H32, H128 = _hex(1, 64), _hex(2, 40), _hex(3, 40), _hex(4, 32), _hex(5, 128)


def _b64(size: int) -> str:
    """Base64 of `size` random bytes with no "/", so the digest is one token."""
    rng = random.Random(size)
    while "/" in (value := base64.b64encode(rng.randbytes(size)).decode()):
        pass
    return value


B256, B384, B512 = _b64(32), _b64(48), _b64(64)

# name: (text, the digest, the same digest next to a key-like word). Every exempted shape has a row.
SHAPES = {
    "uv.lock sha256": (f'{{ url = "x.whl", hash = "sha256:{H64}", size = 1 }}', H64, f'api_key = "sha256:{H64}"'),
    "pip --hash": (f"    --hash=sha256:{H64} \\", H64, f"  token: sha256:{H64}"),
    "sha1 prefix": (f"blob sha1:{H40} ok", H40, f"?secret=sha1:{H40}"),
    "sha512 prefix": (f"digest sha512:{H128}", H128, f"Authorization: Bearer sha512:{H128}"),
    "md5 prefix": (f"etag md5:{H32}", H32, f'"password": "md5:{H32}"'),
    "image digest": (f"FROM python@sha256:{H64} AS base", H64, f"FROM python@sha256:{H64} # private"),
    "sha256 integrity": (f'<script integrity="sha256-{B256}"></script>', B256, f'credential="sha256-{B256}"'),
    "sha384 integrity": (f'<link integrity="sha384-{B384}">', B384, f"auth: sha384-{B384}"),
    "sha512 integrity": (f'  "integrity": "sha512-{B512}",', B512, f'  "apiKey": "sha512-{B512}",'),
    "git log commit line": (f"commit {H40} (HEAD -> main)\nAuthor: Dev", H40, f"commit {H40} (HEAD -> fix/token)"),
    "git diff index line": (f"diff --git a/auth.py b/auth.py\nindex {H40}..{H40B} 100644", H40, f"index {H40}..{H40B} # key"),
    "git index short digits": ("index 2044483..4912611 100644\n--- a/x", "2044483", "index 2044483..4912611 pwd"),
    "git Merge line": (f"commit {H40B}\nMerge: {H40} 5d2c9f1\nAuthor: Dev", H40, f"Merge: {H40} 5d2c9f1 secret"),
}


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_hash_in_its_own_syntax_is_left_alone(shape, httpx_mock):
    text, _digest, _keyed = SHAPES[shape]
    assert _forwarded(text, httpx_mock) == text


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_the_same_hash_next_to_a_key_word_is_replaced(shape, httpx_mock):
    _text, digest, keyed = SHAPES[shape]
    sent = _forwarded(keyed, httpx_mock)
    assert digest not in sent and digest[:16] not in sent, sent


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_bare_value_of_the_same_length_is_replaced(shape, httpx_mock):
    _text, digest, _keyed = SHAPES[shape]
    sent = _forwarded(f"value {digest} end", httpx_mock)
    assert digest not in sent and digest[:16] not in sent, sent


def test_a_hash_under_a_key_word_on_the_line_above_is_replaced(httpx_mock):
    sent = _forwarded(f"api_keys:\n  - sha256:{H64}\n", httpx_mock)
    assert H64 not in sent, sent


# Every text path reads through the same detector: the guard API and a provider reply with
# response redaction on. The secret after the hash is replaced on each.
OTHER_PATHS = {
    "guard api": lambda text, m, p: _guard_redacted(text, p),
    "model reply": lambda text, m, p: _reply_seen_by_client(text, m, p),
}


@pytest.mark.parametrize("path", sorted(OTHER_PATHS))
def test_other_paths_leave_the_hash_and_replace_the_secret(path, httpx_mock, monkeypatch):
    secret = "gh" + "p_" + _hex(10, 36)
    seen = OTHER_PATHS[path](f"FROM python@sha256:{H64}\nRUN login {secret}", httpx_mock, monkeypatch)
    assert f"sha256:{H64}" in seen and secret not in seen, seen


def test_a_secret_after_a_hash_on_the_same_line_is_replaced(httpx_mock):
    secret = "sk" + "-proj-" + _hex(9, 48)
    sent = _forwarded(f"FROM python@sha256:{H64} {secret}", httpx_mock)
    assert sent == f"FROM python@sha256:{H64} [AWS_API_KEY_1]", sent


def test_syntax_hashes_redact_replaces_them_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SYNTAX_HASHES", "redact")
    sent = _forwarded(SHAPES["uv.lock sha256"][0], httpx_mock)
    assert H64 not in sent and "[SECRET_KEY_1]" in sent, sent


def test_a_lock_file_with_more_hashes_than_the_vault_holds_is_forwarded(httpx_mock, monkeypatch):
    """The vault limit refuses a request that would add more values than it holds. Hashes it
    leaves alone add none, so a lock file passes; with SYNTAX_HASHES=redact the refusal names
    the limit's setting."""
    monkeypatch.setattr(settings, "VAULT_MAX_ENTRIES_PER_SESSION", 20)
    lock = "\n".join(f'{{ url = "p{i}.whl", hash = "sha256:{_hex(100 + i, 64)}" }}' for i in range(30))
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": lock}]}
    headers = {**BYOK, "X-Session-ID": "lock-file"}
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    assert client.post("/v1/chat/completions", headers=headers, json=body).status_code == 200

    monkeypatch.setattr(settings, "SYNTAX_HASHES", "redact")
    refused = client.post("/v1/chat/completions", headers={**headers, "X-Session-ID": "lock-file-2"}, json=body)
    assert refused.status_code == 413 and "VAULT_MAX_ENTRIES_PER_SESSION" in refused.text, refused.text
