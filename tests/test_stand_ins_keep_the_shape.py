"""A synthetic stand-in for a hash or a number keeps the shape of the original.

A commit hash used to reach the provider as an AWS access key id ("AKIA..."), and a build or
order number as a formatted phone number. Each test sends a request through the proxy to a
stub provider and reads what the provider received and what the client got back.
"""

from __future__ import annotations

import json
import random
import re

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import PIIEngine, pii_engine
from tests.fake_redis import FakeRedisServer

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
client = TestClient(app)

H40 = "4bae2c7d83f1e0a9b6c5d4e3f2a1b0c9d8e7f6a5"
H64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
# Real forms; the part in brackets is the value the detectors replace.
MARKED = [
    f"commit [{H40}]", f"COMMIT [{H40.upper()}]", "git checkout [83f1e0a9b6c5d4e3f2a1b0c9d8e7f6a54bae2c7d]",
    "tree [0c9d8e7f6a54bae2c7d83f1e0a9b6c5d4e3f2a1b]", "sha1: [2fd4e1c67a2d28fced849ee1bb76e7391b93eb12]",
    f"sha256 [{H64}] app.tar", f"image@sha256:[{H64[::-1]}]", '"traceId": "[4bf92f3577b34da6a3ce929d0e0e4736]"',
    "X-Request-Id: [9b2c1f0e7d6a4b3c8e5f1a2b3c4d5e6f]", "Trace id [0af7651916cd43dd8448eb211c80319c]",
    'ETag: "[33a64df551425fcc55e4d42a148795d9f25f89d4]"', "ref [3F2504E04F8911D39A0C0305E82C3301] x",
    "request [3f2504e04f8911d39a0c0305e82c3301] failed", "ObjectId([507f1f77bcf86cd799439011])",
    "Build [20250304.7] passed", "order [20250304123] shipped", "Order [100045678912] placed",
    "build #[1234567] green", "ticket [4567890123] open", "ts [1733990400] ok", "epoch [1733990400123]",
    "version 1.12.[20250304]", "id [123456789012] done", "account [000123456789]",
    "tracking [9400111899223197428490]", "row [98765432101234567890123] x", "serial [7654321.001]",
    "user [98765432] joined", "build [2025-0304-1177] ok", "invoice INV [2025 0304 1177] paid",
]
FORMS = [(m.replace("[", "").replace("]", ""), m[m.index("[") + 1 : m.index("]")]) for m in MARKED]


@pytest.fixture(autouse=True)
def synthetic(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    # These hashes are here to be replaced: the shape of their stand-ins is what is tested.
    monkeypatch.setattr(settings, "SYNTAX_HASHES", "redact")
    # So are these numbers, which are sent unchanged by default.
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)


def _shape(value: str):
    if re.fullmatch(r"\d[\d._/: -]*", value):
        return re.sub(r"\d", "9", value)
    if re.fullmatch(r"[0-9a-f]+|[0-9A-F]+", value):
        return (value.lower() == value, len(value), value.isdigit(), value.isalpha())
    return None


def _post(text: str, httpx_mock, session: str, stream: bool = False, reply=None, headers=None):
    """Sends `text`. The stub echoes it, as JSON or one character per event, or sends `reply(received)`."""

    def callback(request: httpx.Request) -> httpx.Response:
        received = json.loads(request.content)["messages"][0]["content"]
        if not stream:
            message = reply(received) if reply else {"content": received}
            return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", **message}}]})
        pieces = reply(received) if reply else [{"content": c} for c in received]
        events = "".join("data: " + json.dumps({"choices": [{"index": 0, "delta": p}]}) + "\n\n" for p in pieces)
        return httpx.Response(200, content=(events + "data: [DONE]\n\n").encode(), headers={"content-type": "text/event-stream"})

    httpx_mock.add_callback(callback, method="POST", url=OPENAI_CHAT)
    body: dict = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}], "stream": stream}
    response = client.post("/v1/chat/completions", headers={**BYOK, "X-Session-ID": session, **(headers or {})}, json=body)
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"], response


def _streamed_text(response) -> str:
    """The content and the tool-call arguments of a streamed reply, joined."""
    deltas = [c.get("delta") or {} for line in response.text.splitlines() if line.startswith("data: {")
              for c in json.loads(line[6:]).get("choices", [])]
    return "".join((d.get("content") or "") + "".join(t["function"].get("arguments") or "" for t in d.get("tool_calls") or [])
                   for d in deltas)


def _stand_in(text: str, original: str, sent: str) -> str:
    start = text.index(original)
    stand_in = sent[start : start + len(original)]
    assert sent == text[:start] + stand_in + text[start + len(original) :], sent
    return stand_in


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("text,original", FORMS, ids=[text for text, _ in FORMS])
def test_a_hash_or_number_gets_a_stand_in_of_its_own_shape_and_comes_back(text, original, stream, httpx_mock):
    sent, response = _post(text, httpx_mock, f"shape-{stream}", stream)

    stand_in = _stand_in(text, original, sent)
    assert stand_in != original
    assert _shape(stand_in) == _shape(original) is not None, (original, stand_in)
    assert (_streamed_text(response) if stream else response.json()["choices"][0]["message"]["content"]) == text


@pytest.mark.parametrize("text,original", [FORMS[0], FORMS[14], FORMS[28]], ids=["hex", "build number", "dashed number"])
def test_a_stand_in_cut_at_every_offset_of_a_stream_comes_back(text, original, httpx_mock):
    start = text.index(original)
    for cut in range(start + 1, start + len(original)):
        reply = lambda received, cut=cut: [{"content": received[:cut]}, {"content": received[cut:]}]  # noqa: E731
        sent, response = _post(text, httpx_mock, f"shape-cut-{cut}", True, reply)
        assert _stand_in(text, original, sent) != original
        assert _streamed_text(response) == text, cut


def test_two_hashes_get_two_stand_ins_and_one_hash_twice_gets_one(httpx_mock):
    other = H40[::-1]
    words = _post(f"commit {H40} reverts {other}; see {H40}", httpx_mock, "shape-pairs")[0].split()

    assert words[1] == words[5] != words[3]
    assert {words[1], words[3]}.isdisjoint({H40, other})
    assert _post(f"show {H40}", httpx_mock, "shape-pairs")[0] == f"show {words[1]}"


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
def test_a_stand_in_the_model_puts_in_tool_call_arguments_is_restored(stream, httpx_mock):
    def reply(received):
        arguments = json.dumps({"commit": received.split()[-1], "build": received.split()[1]})
        call = {"index": 0, "id": "c1", "type": "function", "function": {"name": "show", "arguments": arguments}}
        if not stream:
            return {"content": None, "tool_calls": [call]}
        first = {"tool_calls": [{**call, "function": {"name": "show", "arguments": ""}}]}
        return [first] + [{"tool_calls": [{"index": 0, "function": {"arguments": c}}]} for c in arguments]

    sent, response = _post("Build 20250304.7 failed at commit " + H40, httpx_mock, f"shape-tools-{stream}", stream, reply)
    assert H40 not in sent and "20250304.7" not in sent
    arguments = _streamed_text(response) if stream else response.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(arguments) == {"commit": H40, "build": "20250304.7"}


def test_other_values_keep_the_stand_in_of_their_type(httpx_mock, monkeypatch):
    """E-mail addresses, SSNs, cards, IP addresses, key formats, numbers written as phone numbers,
    mixed-case tokens and hex longer than 64 digits get the stand-in of their type."""
    monkeypatch.setattr(vault_module, "_synthetic_for", lambda fake, entity_type, seed: f"std{seed % 10**12}")
    values = [
        "jane.doe@example.com", "123-45-6789", "4111 1111 1111 1111", "10.20.30.40",
        "AK" + "IA" + "IOSFODNN7EXAMPLQ", "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5",
        "415-555-0132", "+1 (415) 555-0132", "555-0132", "Zx8Kq2LmP9vR4tW7yB1nC5dF3gH6jJ0s", (H64 * 2)[:128],
    ]
    sent, _ = _post("\n".join(f"{v} ." for v in values), httpx_mock, "shape-unchanged")

    parts = [line.rstrip(" .") for line in sent.split("\n")]
    assert len(parts) == len(values)
    for value, part in zip(values, parts):
        assert re.fullmatch(r"std\d+", part), (value, part)


def _luhn_valid(digits: str) -> bool:
    total = sum(int(d) if i % 2 == 0 else (2 * int(d) - 9 if int(d) > 4 else 2 * int(d)) for i, d in enumerate(digits[::-1]))
    return total % 10 == 0


def test_a_drawn_stand_in_is_never_a_card_number_or_an_ssn_or_a_short_number():
    for seed in range(20000):
        for original in ("4111111111111111", "1234-5678-9012-3456", "123 45 6789", "2025030412345"):
            stand_in = vault_module._same_shape(original, seed, "digits")
            assert stand_in != original
            digits = re.sub(r"\D", "", stand_in or "")
            assert not (13 <= len(digits) <= 19 and _luhn_valid(digits)), (original, stand_in)
            assert not re.fullmatch(r"\d{3}[ -]\d{2}[ -]\d{4}", stand_in or "")
    shorts = [("123456", "digits"), ("12-34.56", "digits"), ("4bae2c", "hex"), ("4bae2c7d83", "digits")]
    assert [vault_module._same_shape(value, 1, shape) for value, shape in shorts] == [None] * 4
    assert len(vault_module._same_shape("4bae2c7", 1, "hex") or "") == 7


def _hex_draw(seed: int) -> str:
    return f"{random.Random(seed).getrandbits(28):07x}"


def test_a_draw_equal_to_the_original_or_without_its_letters_or_digits_is_drawn_again():
    digits, hex_value = f"{random.Random(1).randrange(10**7):07d}", _hex_draw(0)
    for original, seed, shape in ((digits, 1, "digits"), (hex_value, 0, "hex")):
        stand_in = vault_module._same_shape(original, seed, shape)
        assert stand_in is not None and stand_in != original and len(stand_in) == 7, (original, stand_in)
    # First draws of only digits and of only letters: the stand-in of "4bae2c7" has both.
    for seed in (next(s for s in range(9999) if _hex_draw(s).isdigit()), next(s for s in range(9999) if _hex_draw(s).isalpha())):
        stand_in = vault_module._same_shape("4bae2c7", seed, "hex") or ""
        assert re.fullmatch(r"[0-9a-f]{7}", stand_in) and not stand_in.isdigit() and not stand_in.isalpha(), (seed, stand_in)


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
def test_the_provider_never_gets_the_original_when_the_first_draw_equals_it(stream, httpx_mock, monkeypatch):
    original = f"{random.Random(1).randrange(10**7):07d}"
    monkeypatch.setattr(vault_module.Vault, "_synthetic_seed", lambda self, value, entity_type: 1)
    sent, response = _post(f"build #{original} green", httpx_mock, f"shape-equal-{stream}", stream)

    assert original not in sent and re.fullmatch(r"build #\d{7} green", sent), sent
    assert (_streamed_text(response) if stream else response.json()["choices"][0]["message"]["content"]) == f"build #{original} green"


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("b_first", [False, True], ids=["A left of B", "B left of A"])
def test_a_stand_in_is_never_a_value_the_session_already_holds(b_first, stream, httpx_mock, monkeypatch):
    """B's first draw is A, another order number of the same request. Values are minted from
    the right: when A is minted first, B gets another stand-in. When B is minted first, A is
    not known yet and reaches the provider as B's stand-in; both still come back right."""
    a, b = f"{random.Random(7).randrange(10**7):07d}", "4815162"
    seeds = {b: 7, a: 8}
    monkeypatch.setattr(vault_module.Vault, "_synthetic_seed", lambda self, value, entity_type: seeds.get(value, 9 + len(value)))
    assert vault_module._same_shape(b, 7, "digits") == a
    text = f"order {b} pending; order {a} shipped" if b_first else f"order {a} pending; order {b} shipped"
    sent, response = _post(text, httpx_mock, f"shape-other-{b_first}-{stream}", stream)

    numbers = re.findall(r"\d{7}", sent)
    assert len(set(numbers)) == 2 and b not in numbers and (a not in numbers or not b_first), sent
    assert (_streamed_text(response) if stream else response.json()["choices"][0]["message"]["content"]) == text


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("tail", [" (ms)", " - ok", " .", " "])
def test_a_13_digit_stand_in_before_a_space_comes_back_with_response_redaction_on(tail, stream, httpx_mock, monkeypatch):
    """The card rule of the reply scan takes the space (and a dash) after a 13-digit number.
    The stand-in is still restored, and a card number the model writes is still redacted."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    card = "4111" + "1111" + "1111" + "1111"

    def reply(received):
        content = f"{received}{tail}\ncard {card}\n"
        return [{"content": c} for c in content] if stream else {"content": content}

    sent, response = _post("ts 1733990400123", httpx_mock, f"shape-card-span-{stream}", stream, reply)
    got = _streamed_text(response) if stream else response.json()["choices"][0]["message"]["content"]
    assert re.fullmatch(r"ts \d{13}", sent) and "1733990400123" not in sent, sent
    assert got.startswith(f"ts 1733990400123{tail}\ncard ") and card not in got and "[CREDIT_CARD_REDACTED]" in got, got


def test_the_next_event_of_another_field_after_a_13_digit_stand_in_is_not_redacted(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    sent, response = _post("ts 1733990400123", httpx_mock, "shape-card-span-note", True, lambda received: [{"note": received}, {"note": " (ms)"}])
    notes = [json.loads(line[6:])["choices"][0]["delta"].get("note") for line in response.text.splitlines() if line.startswith("data: {")]
    assert notes == [sent, " (ms)"], notes


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
def test_a_phone_number_in_another_national_format_gets_other_digits_in_the_same_groups(stream, httpx_mock):
    text = "call me at 020 7946 0958 today"
    sent, response = _post(text, httpx_mock, f"shape-uk-{stream}", stream)

    stand_in = _stand_in(text, "020 7946 0958", sent)
    assert re.fullmatch(r"\d{3} \d{4} \d{4}", stand_in) and stand_in != "020 7946 0958", sent
    assert (_streamed_text(response) if stream else response.json()["choices"][0]["message"]["content"]) == text


def test_a_custom_type_keeps_the_stand_in_of_its_type_whatever_its_name_holds(httpx_mock, monkeypatch, tmp_path):
    """A custom value shows neither its length nor what it is made of, even when the rule's
    name holds KEY, TOKEN, PAT (as in DISPATCH), PHONE or DIGIT."""
    monkeypatch.setattr(vault_module, "_synthetic_for", lambda fake, entity_type, seed: f"std{seed % 10**12}")
    names = ["PATIENT_ID", "INTERNAL_TOKEN", "DISPATCH_REF", "BADGE_DIGITS", "DESK_PHONE", "VAULT_KEY"]
    values = ["ab12c4e6a8b0", "cd34e6f8a0b2", "ef56a8b0c2d4", "1234_5678", "20250304.77", "fe98dc76ba54"]
    rules = [{"name": n, "pattern": r"\b" + re.escape(v) + r"\b"} for n, v in zip(names, values)]
    patterns = tmp_path / "patterns.yaml"
    patterns.write_text(yaml.safe_dump({"custom_patterns": rules}))
    monkeypatch.setattr(settings, "CUSTOM_REGEX_PATH", str(patterns))
    engine = PIIEngine()
    monkeypatch.setattr(pii_engine, "_global_strict_profile", engine._global_strict_profile)
    monkeypatch.setattr(pii_engine, "entity_types", engine.entity_types)

    sent, _ = _post(" ; ".join(values), httpx_mock, "shape-custom")

    assert [bool(re.fullmatch(r"std\d+", part)) for part in sent.split(" ; ")] == [True] * len(values), sent


def test_types_without_a_kept_shape_get_the_stand_in_of_their_type(monkeypatch):
    monkeypatch.setattr(vault_module, "_synthetic_for", lambda fake, entity_type, seed: "std")
    types = ["PERSON", "EMAIL", "PASSWORD", "CREDIT_CARD", "AWS_API_KEY", "GITHUB_PAT", "SLACK_TOKEN", "JWT_TOKEN", "UK_NINO"]
    for entity_type in types:
        assert {vault_module._stand_in(None, entity_type, 1, v) for v in (H40, "20250304123")} == {"std"}, entity_type


@pytest.mark.parametrize("mode", ["STATELESS_CRYPTO", "STRUCTURAL_TAG"])
def test_the_tag_and_stateless_crypto_modes_do_not_change(mode, httpx_mock):
    text = f"commit {H40} build 20250304.7"
    sent, response = _post(text, httpx_mock, f"shape-mode-{mode}", headers={"X-Shield-Masking-Mode": mode})

    assert H40 not in sent and "20250304.7" not in sent and not re.search(r"[0-9a-f]{40}|\d{8}\.\d", sent), sent
    assert ("[ENC_v2_" if mode == "STATELESS_CRYPTO" else "[SECRET_KEY_1]") in sent, sent
    assert response.json()["choices"][0]["message"]["content"] == text


def _redis_vaults(session: str, count: int = 2):
    """Vaults of one session on `count` replicas sharing one fake Redis, loaded before any mint."""
    server = FakeRedisServer()
    stores = []
    for _ in range(count):
        store = vault_module.RedisVaultStore("redis://fake")
        store._sync_client, store._async_client = server.sync_client(), server.async_client()  # type: ignore[assignment]
        stores.append(store)
    vaults = [store.get_vault(session, "key-1") for store in stores]
    for vault in vaults:
        vault.synthetic = True
    return stores[0], vaults


def test_an_older_and_a_newer_replica_minting_one_hash_at_once_both_restore(monkeypatch):
    """A rolling upgrade: the old stand-in (AKIA) and the new one (hex) of one value both come back."""
    store, (old, new) = _redis_vaults("shape-rolling")
    with monkeypatch.context() as patch:
        patch.setattr(vault_module, "_same_shape", lambda original, seed, shape: None)
        old_token = old.get_or_create_token(H40, "SECRET_KEY")
    new_token = new.get_or_create_token(H40, "SECRET_KEY")

    assert old_token.startswith("AKIA") and re.fullmatch(r"[0-9a-f]{40}", new_token) and new_token != H40
    later = store.get_vault("shape-rolling", "key-1")
    for token in (old_token, new_token):
        assert later.rehydrate(f"see {token} now", retention_length=0) == f"see {H40} now"


def test_a_redis_vault_never_draws_a_value_it_already_holds(monkeypatch):
    a, b = f"{random.Random(7).randrange(10**7):07d}", "4815162"
    monkeypatch.setattr(vault_module.Vault, "_synthetic_seed", lambda self, value, entity_type: {b: 7}.get(value, 9 + len(value)))
    store, (vault,) = _redis_vaults("shape-redis-other", 1)
    vault.get_or_create_token(a, "PHONE")

    later = store.get_vault("shape-redis-other", "key-1")
    later.synthetic = True
    assert later.get_or_create_token(b, "PHONE") not in {a, b}
