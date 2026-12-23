"""Coding-agent tool results: hashes and ids are not rewritten, and every replacement comes back.

Each test sends a request through the proxy to a stub provider. The restore tests echo the
redacted text back, so the client must get its own text back in every masking mode that
restores, streamed and not. Key-shaped values are built from parts at run time.
"""

from __future__ import annotations

import base64
import json
import random
import time

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import Settings, request_policy_ctx, settings
from llm_shield_proxy.engines import header_scan, syntax_hashes
from tests import test_tier1_misses as tier1_misses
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
    # The hash tests below are about SYNTAX_HASHES=keep, the default since 1.13.0; redact is
    # tested at the end.
    monkeypatch.setattr(settings, "SYNTAX_HASHES", "keep")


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
    text = f"{SHA} 4bae2c7d83 feat(duckdb): x\nrun 09758340-03ed-404b-ab12-a8ee4e83fa40 ok"

    sent, got = _round_trip(text, header, f"code-{mode}-{stream}", httpx_mock, _one_by_one if stream else None)

    assert SHA not in sent, sent
    assert got == text, (sent, got)


# --- A phone number inside an id is not a phone number -----------------------------------------

UUID = "123e4567-e89b-12d3-a456-426614174000"


@pytest.mark.parametrize(
    "text",
    [f"id: {UUID}", f"id {UUID.upper()} ok", "run a8ee4e83-fa40-4910-9888-2446a091dc7d done"],
    ids=["uuid", "upper-case uuid", "uuid with digit groups"],
)
def test_digits_inside_a_uuid_are_left_alone(text, httpx_mock):
    assert _forwarded(text, httpx_mock) == text


@pytest.mark.parametrize(
    "text, phone",
    [
        (f"call 415-555-2671 about {UUID}", "415-555-2671"),
        ("4155552671-4155552672-4155552673-4155552674", "4155552671"),
        (f"Api key {UUID}", "426614174000"),
    ],
    ids=["phone next to a uuid", "phones joined by dashes, no letter", "uuid next to a key word, as in 1.8.0"],
)
def test_a_phone_number_next_to_an_id_is_still_replaced(text, phone, httpx_mock, monkeypatch):
    # After "Api key" the last digits of the UUID are a bare number, which is sent unchanged by default.
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", text.startswith("Api key"))
    sent = _forwarded(text, httpx_mock)
    assert phone not in sent and "[PHONE_" in sent, sent


def test_a_uuid_after_a_key_label_is_replaced_whole_as_a_key(httpx_mock):
    # Read as the value of the label since labeled secrets (tests/test_labeled_secrets.py).
    assert _forwarded(f"X-Api-Key: {UUID}", httpx_mock) == "X-Api-Key: [SECRET_KEY_1]"


# A number joined to a UUID by a dash is not part of it, and a run of hex groups that is not
# exactly 8-4-4-4-12 is not a UUID: both are replaced as in 1.8.0, and restored.
JOINED_TO_AN_ID = {
    "phone before a uuid, in a file name": (f"recordings/+14155552671-{UUID}.wav", "4155552671"),
    "card before a uuid, in a path": (f"/pay/4111111111111111-{UUID}", "4111111111111111"),
    "phone after a uuid": (f"{UUID}-415-555-2671", "555-2671"),
    "spaced card after a uuid": (f"{UUID}-4111 1111 1111 1111 y", "1111 1111"),
    "digit run after a hex trace id": (f"trace {_hex(11, 16)}-{_hex(12, 16)}-1234567890123456789012", "1234567890"),
    "phone after 8 hex digits": ("415-555-2671-ab12cd34ef56ab78", "555-2671"),
    "8-4-4-4-8 is not a uuid": (f"id {UUID[:24]}42661417 ok", "42661417"),
    "uuid after a dash": (f"req-{UUID} ok", "426614174000"),
}


@pytest.mark.parametrize("shape", sorted(JOINED_TO_AN_ID))
@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
def test_a_number_joined_to_an_id_is_replaced_and_restored(shape, mode, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)  # a bare number is sent unchanged by default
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
    "commit in prose": (f"Merged commit {H40} into main.", H40, f"Merged commit {H40} with the token"),
    "sha256 named in prose": (f"sha256 of the release tarball: {H64}", H64, f"sha256 of the api key: {H64}"),
    "sha1 named in prose": (f"SHA1 of the file = {H40} ok", H40, f"sha1 of the secret = {H40} ok"),
}


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_hash_in_its_own_syntax_is_left_alone(shape, httpx_mock):
    text, _digest, _keyed = SHAPES[shape]
    assert _forwarded(text, httpx_mock) == text


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_the_same_hash_next_to_a_key_word_is_replaced(shape, httpx_mock, monkeypatch):
    # Seven digits are a bare number, which is sent unchanged by default.
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", shape == "git index short digits")
    _text, digest, keyed = SHAPES[shape]
    sent = _forwarded(keyed, httpx_mock)
    assert digest not in sent and digest[:16] not in sent, sent


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_bare_value_of_the_same_length_is_replaced(shape, httpx_mock, monkeypatch):
    # Seven digits are a bare number, which is sent unchanged by default.
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", shape == "git index short digits")
    _text, digest, _keyed = SHAPES[shape]
    sent = _forwarded(f"value {digest} end", httpx_mock)
    assert digest not in sent and digest[:16] not in sent, sent


def test_a_hash_under_a_key_word_on_the_line_above_is_replaced(httpx_mock):
    sent = _forwarded(f"api_keys:\n  - sha256:{H64}\n", httpx_mock)
    assert H64 not in sent, sent


def test_the_guard_api_leaves_the_hash_and_replaces_the_secret(httpx_mock, monkeypatch):
    secret = "gh" + "p_" + _hex(10, 36)
    seen = _guard_redacted(f"FROM python@sha256:{H64}\nRUN login {secret}", monkeypatch)
    assert f"sha256:{H64}" in seen and secret not in seen, seen


def _streamed_reply(text: str, httpx_mock, monkeypatch) -> str:
    """A provider reply streamed one character per event, with response redaction on."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    events = "".join(
        "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": c}}]}) + "\n\n" for c in text
    )
    httpx_mock.add_response(
        method="POST", url=OPENAI_CHAT, text=events + "data: [DONE]\n\n", headers={"content-type": "text/event-stream"}
    )
    body = {"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "go"}]}
    raw = client.post("/v1/chat/completions", headers=BYOK, json=body).text
    return "".join(
        (choice.get("delta") or {}).get("content") or ""
        for line in raw.splitlines()
        if line.startswith("data: {")
        for choice in json.loads(line[6:]).get("choices", [])
    )


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
def test_a_reply_is_read_as_in_1_8(stream, httpx_mock, monkeypatch):
    """Response redaction scans a held window of a stream, too short for the key-word check,
    so a reply keeps the 1.8.0 rules, streamed or not."""
    for reply in (f"api_key {'x' * 50} md5:{H32} ok", f"digest sha256:{H64} ok"):
        httpx_mock.reset()
        if stream:
            seen = _streamed_reply(reply, httpx_mock, monkeypatch)
        else:
            seen = _reply_seen_by_client(reply, httpx_mock, monkeypatch)
        assert H32 not in seen and H64 not in seen, seen


# Near misses: a shape that is a little off is no shape, and is replaced as in 1.8.0.
NEAR_MISSES = {
    "sha256 prefix, 32 hex": (f"digest sha256:{H32} ok", H32),
    "sha256 prefix, 48 hex": (f"digest sha256:{H64[:48]} ok", H64[:48]),
    "sha256 prefix, 128 hex": (f"digest sha256:{H128} ok", H128),
    "sha256 prefix, slash after": (f"blob sha256:{H64}/x", H64),
    "sha512 integrity, short": (f"integrity sha512-{B512[:40]}", B512[:40]),
    "commit mid-line, 32 hex": (f"the commit {H32} fixed it", H32),
    "commit glued to a word": (f"recommit {H40} now", H40),
    "sha256 named, 40 hex": (f"sha256 of the file: {H40} ok", H40),
    "sha256 named, no space after the name": (f"sha256x of it: {H64} ok", H64),
    "commit line, 32 hex": (f"commit {H32}\nAuthor: Dev", H32),
    "commit line, 64 hex": (f"commit {H64}\nAuthor: Dev", H64),
}


@pytest.mark.parametrize("shape", sorted(NEAR_MISSES))
def test_a_near_miss_of_a_hash_shape_is_replaced(shape, httpx_mock):
    text, digest = NEAR_MISSES[shape]
    assert digest not in _forwarded(text, httpx_mock)


# A hash right after a label that is not a lock-file or manifest hash label is a credential:
# a users file, an htpasswd-like line, an env file.
CREDENTIAL_LABELS = [
    f"alice:sha256:{H64}",
    f"admin:md5:{H32}",
    f"DB_PASS=md5:{H32}",
    f"SESSION=sha256:{H64}",
    f"Cookie: sid=sha256:{H64}",
    f"WIFI_PSK=sha256:{H64}",
    f"HMAC=sha256:{H64}",
    f"SALT=sha1:{H40}",
    f"JWT=sha256:{H64}",
    f"CRED=sha256:{H64}",
    f"the passphrase is sha256:{H64}",
    f"X-Upload-Signature: sha256:{H64}",
    f"credentials:\n  prod:\n    value: sha256:{H64}",
]


@pytest.mark.parametrize("text", CREDENTIAL_LABELS)
def test_a_hash_after_a_credential_label_is_replaced(text, httpx_mock):
    sent = _forwarded(text, httpx_mock)
    assert H64 not in sent and H32 not in sent and H40 not in sent, sent


@pytest.mark.parametrize(
    "text",
    [f'"digest": "sha256:{H64}",', f"Digest: sha256:{H64}", f'"Id": "sha256:{H64}",', f"  image: app@sha256:{H64}"],
)
def test_a_hash_after_a_manifest_label_is_left_alone(text, httpx_mock):
    assert _forwarded(text, httpx_mock) == text


def test_a_secret_glued_to_a_hash_by_a_dash_is_replaced(httpx_mock):
    """The entropy span runs past the commit line's hash, so it is kept whole."""
    rng = random.Random(13)
    secret = "Q" + "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789") for _ in range(47))
    sent = _forwarded(f"commit {H40}-{secret}\nAuthor: Dev", httpx_mock)
    assert secret[:16] not in sent and secret[-16:] not in sent, sent


def test_a_region_another_detection_overlaps_is_not_left_alone():
    """Defence for custom patterns: any detection of another type inside a shape voids it."""
    spans = [(10, 30, "SECRET_KEY", "x" * 20), (12, 20, "EMPLOYEE_ID", "y" * 8)]
    assert syntax_hashes.without_regions(spans, [(5, 40)], syntax_hashes.HASH_EXEMPT_TYPES) == spans
    assert syntax_hashes.without_regions(spans[:1], [(5, 40)], syntax_hashes.HASH_EXEMPT_TYPES) == []


def test_a_key_glued_inside_an_integrity_string_is_replaced(httpx_mock):
    key = "AK" + "IA" + "Q4IV4ZSFS22U95W1"
    integrity = "sha512-" + B512[:20] + key + B512[40:]
    assert len(integrity) == len("sha512-" + B512)
    sent = _forwarded(f"  integrity {integrity}\n", httpx_mock)
    assert key not in sent and key[4:] not in sent, sent


def test_a_key_growth_does_not_count_an_underscore_as_a_word(httpx_mock):
    assert _forwarded(f"key {AWS_KEY}.12_x", httpx_mock) == "key [AWS_API_KEY_1]_x"


# A value that is only a hash, with no text around it: a JSON value whose key the check cannot
# see. It is replaced as in 1.8.0 on every structured path.
def test_a_structured_value_that_is_only_a_hash_is_replaced(httpx_mock):
    values = [f"sha256:{_hex(20 + i, 64)}" for i in range(5)]
    body = {
        "model": "gpt-4o",
        "metadata": {"user_api_key": values[0]},
        "tools": [{"type": "function", "function": {"name": "deploy", "parameters": {
            "type": "object", "properties": {"api_key": {"type": "string", "default": values[1]}}}}}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": values[2]}]},
            {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function", "function": {
                "name": "deploy", "arguments": json.dumps({"api_key": values[3]})}}]},
            {"role": "tool", "tool_call_id": "c1", "content": json.dumps({"DB_PASSWORD": values[4]})},
        ],
    }
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    assert client.post("/v1/chat/completions", headers=BYOK, json=body).status_code == 200
    sent = httpx_mock.get_requests()[-1].content.decode()
    assert not [value for value in values if value[7:] in sent], sent


def test_an_anthropic_tool_input_that_is_only_a_hash_is_replaced(httpx_mock, monkeypatch):
    anthropic = "https://api.anthropic.com"
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", anthropic)
    values = [f"sha256:{_hex(30 + i, 64)}" for i in range(3)]
    body = {"model": "claude-x", "max_tokens": 10, "messages": [
        {"role": "user", "content": "deploy"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "deploy",
                                           "input": {"api_key": values[0], "env": {"DB_PASSWORD": values[1]}}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                                      "content": [{"type": "text", "text": values[2]}]}]},
    ]}
    httpx_mock.add_response(method="POST", url=f"{anthropic}/v1/messages", json={"content": []})
    headers = {"x-api-key": "sk-" + "ant-" + "api03-" + "callers-test-key", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
    assert client.post("/v1/messages", headers=headers, json=body).status_code == 200
    sent = httpx_mock.get_requests()[-1].content.decode()
    assert not [value for value in values if value[7:] in sent], sent


def test_an_mcp_argument_that_is_only_a_hash_is_replaced(httpx_mock, monkeypatch):
    value = f"sha256:{_hex(40, 64)}"
    monkeypatch.setattr(tier1_misses, "NEW_FORMAT_TEXT", value)
    assert value[7:] not in tier1_misses._through_mcp(httpx_mock, monkeypatch)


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


# --- Worst cases for every pattern and scan in syntax_hashes ------------------------------------

WORST_CASES = {
    "200,000 dashes": "-" * 200_000,
    "dash, colon and 200,000 tabs": "-:" + "\t" * 200_000,
    "Merge line with 30,000 groups": "Merge: " + " ".join(["abcdef1"] * 30_000) + "x",
    "index line with 200,000 hex digits": "index " + "a" * 200_000,
}


@pytest.mark.parametrize("case", sorted(WORST_CASES))
def test_every_pattern_is_linear_on_its_worst_case(case):
    """Each pattern and scan takes about 0.03 s here on these inputs. The label pattern this
    module used before took 11 s on 20,000 dashes and grows with the square of the length
    (about 1,100 s for 200,000), so a bound of 2 s leaves a margin of hundreds either way."""
    text = WORST_CASES[case]
    piece = text + f" alice:sha256:{H64} "
    line = (piece * (1_000_000 // len(piece) + 1))[:1_000_000]
    patterns = [shape[2] for shape in syntax_hashes.SYNTAX_HASH_SHAPES] + [syntax_hashes._UUID, syntax_hashes._NAMED_INSIDE]
    for sample in (text, line):
        started = time.perf_counter()
        for pattern in patterns:
            list(pattern.finditer(sample))
        syntax_hashes._label_before(sample)
        syntax_hashes.syntax_hash_regions(sample)
        syntax_hashes.uuid_regions(sample)
        assert time.perf_counter() - started < 2.0, case


# --- The default keeps every hash shape; SYNTAX_HASHES=redact replaces them as 1.12.0 did ------


@pytest.fixture
def default_setting(monkeypatch):
    monkeypatch.setattr(settings, "SYNTAX_HASHES", Settings.model_fields["SYNTAX_HASHES"].default)


def test_the_default_is_keep():
    assert Settings.model_fields["SYNTAX_HASHES"].default == "keep"


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_by_default_a_hash_in_its_own_syntax_is_left_alone(shape, httpx_mock, default_setting):
    text, _digest, _keyed = SHAPES[shape]
    assert _forwarded(text, httpx_mock) == text


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_with_redact_a_hash_in_its_own_syntax_is_replaced_as_in_1_12(shape, httpx_mock, monkeypatch):
    # Seven digits are a bare number, which is sent unchanged by default.
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", shape == "git index short digits")
    monkeypatch.setattr(settings, "SYNTAX_HASHES", "redact")
    text, digest, _keyed = SHAPES[shape]
    sent = _forwarded(text, httpx_mock)
    assert digest not in sent and digest[:16] not in sent, sent


def test_by_default_the_uuid_and_space_rules_still_apply(httpx_mock, default_setting):
    text = f"{SHA} 4bae2c7d83 feat(duckdb): x id {UUID} ok"
    assert _forwarded(text, httpx_mock) == f"[SECRET_KEY_1] 4bae2c7d83 feat(duckdb): x id {UUID} ok"


def test_a_role_can_opt_in_to_redact(default_setting):
    """SYNTAX_HASHES in a role of policies.yaml applies to that role's keys only."""
    from llm_shield_proxy.engines.pii_engine import pii_engine

    text = f'{{ url = "x.whl", hash = "sha256:{H64}" }}'
    assert pii_engine.detect_spans(text) == []
    token = request_policy_ctx.set({"SYNTAX_HASHES": "redact"})
    try:
        assert pii_engine.detect_spans(text)
    finally:
        request_policy_ctx.reset(token)
