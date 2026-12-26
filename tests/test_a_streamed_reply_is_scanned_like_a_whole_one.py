"""A streamed reply gets the same markers as the same reply sent whole (ENABLE_RESPONSE_PII_REDACTION).

A value can be found by the text beside it: "password: ", "Authorization: Bearer ", "date of birth: ".
In a stream that text was sent, and forgotten, before the value was scanned, so the value was shown.
The scan now reads each piece with the 128 characters before it and at least RESPONSE_PII_SCAN_WINDOW
characters after it, and decides once.
"""

from __future__ import annotations

import json
import random
import re

import httpx
import pytest
from pytest_httpx import IteratorStream

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault
from llm_shield_proxy.engines.json_text import JsonReader
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming import reply_scan
from llm_shield_proxy.streaming.reply_scan import ReplyScan
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, _JsonStringVaultView, drain_window
from tests.test_guard_router import _drive_stream
from tests.test_text_sent_past_a_stream_window import CHANNELS, _body, _texts, client
from tests.test_the_reply_scan_leaves_stand_ins import _splits, _whole

WINDOW = 64
PHONE = "+49 30 1234567"
VALUES = {
    "PHONE": PHONE,
    "SSN": "219-09-9999",
    "CREDIT_CARD": "4111 1111 1111 1111",
    "IP_ADDRESS": "203.0.113.77",
    "IBAN": "GB29NWBK60161331926819",
    "EMAIL": "anna.berg@firma.example",
    "PERSON": "Anna Berg",
}
TAIL = " You can change it later in the settings page if you need to, and tell the team when it is done."
LONG_KEY = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
# What the model writes, with the stand-in of a caller's value at its kind in braces.
REPLIES = {
    "link text after an address": 'Here. <a href="https://docs.example.com/p?x=kim4821@northwind.io">2457 Cedar Avenue</a> ok' + TAIL,
    "mailto link": 'Write to <a href="mailto:kim4821@northwind.io">+47 41 282913</a> ok, or come by in person any day this week.',
    "tel link": 'Call <a href="tel:+4741282913">+47 41 282913</a> ok, or come by in person any day this week.',
    "Markdown link": "Write to [+47 41 282913](mailto:kim4821@northwind.io) ok, or come by in person any day this week.",
    "e-mail, then an address": "Contact kim4821@northwind.io, 2457 Cedar Avenue, Austin, TX 78701 for the visit on Monday, and ask.",
    "signature": "Best regards,\nKim\nkim4821@northwind.io\n+47 41 282913\n2457 Cedar Avenue, Austin, TX 78701\n" + TAIL,
    "password in prose": "The new account is ready. The temporary password: Tr0ub4dor3x\n" + TAIL,
    "password in Markdown": "The new account is ready.\n\n**Username:** kim\nPassword: `Tr0ub4dor&3x`\n" + TAIL,
    "YAML": "database:\n  host: db.example.com\n  user: app\n  password: Tr0ub4dor3x\n  port: 5432\n" + TAIL,
    "JSON text": '{"user": "app", "password": "Tr0ub4dor&3x", "port": 5432, "note": "change it after the first start, please"}',
    "settings file": "DB_USER=app\nDB_PASSWORD=Tr0ub4dor3x\nDB_PORT=5432\n" + TAIL,
    "key header": "Use this header: X-Api-Key: tango-fox-9917-delta in each call." + TAIL,
    "bearer": "curl -H 'Authorization: Bearer tango-fox-9917-delta' https://api.example.com/v1" + TAIL,
    "date of birth": "The patient, date of birth: March 12, 1980, was seen on Monday." + TAIL,
    "born on": "She was born on 12 March 1980 in Leeds." + TAIL,
    "two settings, one long": "aws lambda update --environment Variables={DB_PASSWORD=hunter2pass,API_KEY=" + LONG_KEY + "}\n" + TAIL,
    "URL password": "Use postgres://app:hunter2pass@{IP_ADDRESS}:5432/db now." + TAIL,
    "invisible character": "Mail kim\u200b4821@northwind.io or {PHONE}, please\uff0c ok." + TAIL,
    "full-width at": "Caf\u00e9 \u2026 kim4821\uff20northwind.io\u3002 password:\u00a0Tr0ub4dor3x\n" + TAIL,
    "unusual characters, no value": "It\u2019s fine\u2026 1\u00a0000\u00a0km, \u00bd done \u2122 e\u0301t\u0065\u0301." + TAIL,
    "JSON numbers": '{"account": 5500005555555559, "n": -5, "note": "call {PHONE} 24 hours", "password": "Tr0ub4dor3x", "z": [4155550132, 1]}',
    "JSON in prose": 'Here: {"account": 5500005555555559, "ok": true} ' + TAIL,
    "image": "![x](https://e.example/b.png) and {EMAIL}, password: `Tr0ub4dor3x`" + TAIL,
    "own value, then a number": "Call {PHONE} 24 hours before. Mail kim4821@northwind.io now." + TAIL,
    # Four digits of the model's card were shown: the hold joined them to the number before.
    "own SSN, then a card": "Hello, here is it: {SSN} 5500 0055 5555 5559 and then more text" + TAIL,
    "own card, then a card": "Hello, here is it: {CREDIT_CARD} 5500 0055 5555 5559 and then more text" + TAIL,
    "own IP address, then a card": "Hello, here is it: {IP_ADDRESS} 5500 0055 5555 5559 and then more text" + TAIL,
    # The whole password was shown when the hold did not see the stand-in after it.
    "a password that goes on into a stand-in": "DB_PASSWORD=hunter2pass={PHONE}" + TAIL,
    "ellipsis in a host": "DATABASE_URL=postgres://app:hunter2pass@\u2026rds.amazonaws.com:5432/db" + TAIL,
    "ellipsis in an e-mail": "Write to kim4821@north\u2026wind.io today." + TAIL,
}


@pytest.fixture(autouse=True)
def _scan_on(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")


def _reply(name: str, vault: Vault) -> str:
    return re.sub(r"\{([A-Z_]+)\}", lambda kind: vault.get_or_create_token(VALUES[kind[1]], kind[1]), REPLIES[name])


def _unsent(buffer: SSERehydrationBuffer) -> int:
    return len(getattr(buffer, "unsent", buffer.content_buffer))


def _differ(text: str, vault, splits) -> list:
    """The streams that are not the whole reply. No event may send text whose next WINDOW characters are not read."""
    whole, bad = _whole(text, vault), []
    for chunks in splits:
        buffer, sent, read = SSERehydrationBuffer(vault), "", 0
        for chunk in chunks:
            sent += buffer.process_delta_text(chunk)
            read += len(chunk)
            if _unsent(buffer) < min(read, WINDOW):
                bad.append(("sent too early", chunks[:3], sent))
        sent += buffer.process_delta_text("", is_final=True)
        if sent != whole:
            bad.append((chunks[:3], sent))
    return bad


@pytest.mark.parametrize("name", REPLIES)
def test_every_split_of_a_stream_equals_the_whole_reply(name):
    for session in ("s", "7"):
        vault = Vault(session_id=session)
        text = _reply(name, vault)
        assert _differ(text, vault, _splits(text, 60)) == []


@pytest.mark.parametrize("name", REPLIES)
def test_the_whole_reply_hides_the_models_values(name):
    """What the test above compares with."""
    vault = Vault(session_id="s")
    out = _whole(_reply(name, vault), vault)
    hidden = "Tr0ub4dor|hunter2|tango-fox|" + LONG_KEY + r"|kim\W?4821|March|2457|282913|5559"
    assert not re.search(hidden, out) and ("_REDACTED]" in out) == (name != "unusual characters, no value")


@pytest.mark.parametrize("length", [22, 200, 3000])
def test_a_stateless_token_of_any_usual_length_is_restored(length):
    vault = StatelessCryptoVault()
    own = ("a" * length + "@firma.example")[-length:]
    token = vault.get_or_create_token(own, "EMAIL")
    text = f"Mail {token} or m={token}&x=1 {{\"a\":\"{token}\"}} password: Tr0ub4dor3x\n{TAIL}"
    assert _whole(text, vault).count(own) == 3
    sizes = (1, 3, 7, 64) if length < 3000 else (64, 500)
    splits = [[text[i : i + size] for i in range(0, len(text), size)] for size in sizes]
    splits += [[text[:at], text[at:]] for at in range(1, len(text), 1 + len(text) // 200)]
    assert _differ(text, vault, splits) == []


def _mixed_reply(rng: random.Random, vault: Vault) -> str:
    digits = lambda n: str(rng.randrange(2, 9)) + "".join(rng.choices("0123456789", k=n - 1))  # noqa: E731
    word = lambda n: "".join(rng.choices("abcdefghkmnpqrstuvwxyz", k=n))  # noqa: E731
    fill = ["Here is what I found so far. ", "\n\n1. ", "\n- ", "| a | b |\n| ", "The total is 1,250.00 EUR. ", "It took 24 hours. ",
            '<a href="https://docs.example.com/p?x=1">here</a> ', "See https://example.com/help for more. ", "500 "]
    around = ["{} ", "{}, ", "({}) ", "ID={}\n", "CUSTOMER_REF={}\n", "`{}` ", '<a href="mailto:{}">{}</a> ', "**{}** ", "{} 24/7. "]
    secret = ["password: {}\n", "DB_PASSWORD={}\n", '"api_key": "{}", ', "Password: `{}`. "]
    text = ""
    for _ in range(rng.randrange(4, 9)):
        model = [f"{word(5)}{digits(3)}@{word(6)}.io", f"+47 {digits(2)} {digits(6)}", f"{digits(3)}-{digits(3)}-{digits(4)}",
                 f"{digits(4)} Cedar Avenue, Austin, TX 78701", "5500 0055 5555 5559", "219-09-1234"]
        kind = rng.choice(list(VALUES))
        text += rng.choice(fill) + rng.choice([
            rng.choice(around).replace("{}", vault.get_or_create_token(VALUES[kind], kind)),
            rng.choice(around[:6]).replace("{}", rng.choice(model)),
            rng.choice(secret).replace("{}", f"K{word(4)}&{digits(3)}{word(3)}"),
            rng.choice(["Date of birth: March 12, 1980. ", "She was born on 12 March 1980. ", ""]),
        ])
    return text


@pytest.mark.parametrize("seed", range(40))
def test_a_stream_of_mixed_values_equals_the_whole_reply(seed):
    vault = Vault(session_id=str(seed))
    text = _mixed_reply(random.Random(seed), vault)
    assert _differ(text, vault, list(_splits(text))[len(text) - 1 :] + [[text[:at], text[at:]] for at in range(1, len(text), 9)]) == []


def test_a_key_longer_than_the_window_has_one_marker():
    rng = random.Random(1)
    text = "# settings\nAPI_KEY=" + "".join(rng.choices("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", k=240)) + "\nREGION=west\n" + TAIL
    vault = Vault(session_id="s")
    assert _whole(text, vault).count("_REDACTED]") == 1
    assert _differ(text, vault, _splits(text, 5)) == []


@pytest.mark.parametrize("size", [1, 3, 64])
@pytest.mark.parametrize("stateless", [False, True])
def test_the_hold_is_bounded(size, stateless):
    """Also for a run that a stand-in starts with, and for a token that never ends."""
    vault = StatelessCryptoVault() if stateless else Vault(synthetic=False)
    if not stateless:
        vault._register_restorable("maria", "4444 now")
    runs = ["4" * 6000, "".join(str(i % 10) for i in range(6000)), "QUJD" * 1500, "e" + "\u0301" * 6000]
    limit = 2 * WINDOW + 15
    if stateless:
        runs, limit = ["[ENC_v2_" + "Ab3-" * 5000, "[ENC_v2_ is how one starts. " * 200], 8192 + limit
    for run in runs:
        buffer = SSERehydrationBuffer(vault)
        for at in range(0, len(run), size):
            buffer.process_delta_text(run[at : at + size])
            assert _unsent(buffer) <= limit
        buffer.process_delta_text("", is_final=True)


def test_an_event_that_failed_is_taken_out_of_the_scan_again():
    vault = Vault(session_id="s")
    text = REPLIES["YAML"]
    for at in range(1, len(text)):
        buffer = SSERehydrationBuffer(vault)
        sent = buffer.process_delta_text(text[:at])
        before = buffer.held
        buffer.process_delta_text(" password: another-9917 " * 9)
        buffer.held = before
        assert sent + buffer.process_delta_text(text[at:], is_final=True) == _whole(text, vault)


# Over HTTP: the provider answers with the stand-in it was sent. (a) a label and its value, (b) the
# caller's phone and another number, (c) a value of the model that the events cut in two.
WRITTEN = "Call {} 24 hours before.\npassword: Tr0ub4dor3x\nMail kim4821@northwind.io, and tell the team when all of that is done."
EXPECTED = "Call {} 24 hours before.\npassword: [PASSWORD_REDACTED]\nMail [EMAIL_REDACTED], and tell the team when all of that is done."
AUTH = {"Authorization": "Bearer " + "sk-" + "proj-" + "stream-scan-test"}
ROUTES = {**{channel: (channel, "https://api.openai.com") for channel in CHANNELS}, "chat on Messages": ("messages", "https://api.anthropic.com")}


def _said(body: str) -> str:
    lines = (line.removeprefix("data: ") for line in body.split("\n"))
    return "".join("".join(_texts(json.loads(line))) for line in lines if line.startswith("{"))


def _cuts(size: int):
    """Every split of a text of `size` characters in two, and one character per event."""
    return [(0, at, size) for at in range(1, size)] + [tuple(range(size + 1))]


@pytest.mark.parametrize("route", ROUTES)
def test_every_streamed_route_hides_what_a_whole_reply_hides(httpx_mock, monkeypatch, route):
    channel, upstream = ROUTES[route]
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)
    path, write = CHANNELS[channel]
    path = "/v1/chat/completions" if route == "chat on Messages" else path
    written, expected = ('{{"a":"%s"}}' % text.replace("\n", "\\n") if "tool" in channel else text for text in (WRITTEN, EXPECTED))
    ends = "\n" if channel == "ollama" else "\n\n"
    cuts: tuple = ()

    def answer(request: httpx.Request) -> httpx.Response:
        own = re.search("mail (.+?) end", request.content.decode())[1]
        assert own != PHONE
        text = written.format(own)
        at = [min(cut, len(text)) for cut in cuts[:-1]] + [len(text)]
        frames = [("" if channel == "ollama" else "data: ") + json.dumps(write(text[a:b])) + ends for a, b in zip(at, at[1:])]
        kind = "application/x-ndjson" if channel == "ollama" else "text/event-stream"
        return httpx.Response(200, headers={"content-type": kind}, stream=IteratorStream([frame.encode() for frame in frames]))

    httpx_mock.add_callback(answer, method="POST", is_reusable=True)
    bad = []
    for cuts in _cuts(len(written.format(PHONE))):
        response = client.post(path, headers=AUTH, json=_body(path, f"mail {PHONE} end"))
        assert response.status_code == 200, response.text
        if (said := _said(response.text)) != expected.format(PHONE):
            bad.append((cuts[1], said))
    assert bad == []


@pytest.mark.parametrize("size", [1, 5, 30])
def test_two_choices_in_one_stream_do_not_mix(httpx_mock, size):
    def answer(request: httpx.Request) -> httpx.Response:
        text = WRITTEN.format(re.search("mail (.+?) end", request.content.decode())[1])
        pieces = [text[i : i + size] for i in range(0, len(text), size)]
        # The second choice runs two events behind the first.
        events = [[(0, a), (1, b)] for a, b in zip(pieces + ["", ""], ["", ""] + pieces)]
        frames = [json.dumps({"choices": [{"index": i, "delta": {"content": t}} for i, t in event]}) for event in events]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, text="".join(f"data: {f}\n\n" for f in frames))

    httpx_mock.add_callback(answer, method="POST")
    response = client.post("/v1/chat/completions", headers=AUTH, json=_body("", f"mail {PHONE} end"))
    events = [json.loads(line[6:]) for line in response.text.split("\n") if line.startswith("data: {")]
    for index in (0, 1):
        said = [c["delta"].get("content") or "" for event in events for c in event["choices"] if c["index"] == index]
        assert "".join(said) == EXPECTED.format(PHONE)


@pytest.mark.parametrize("reply", [WRITTEN, *(REPLIES[n].replace("{PHONE}", "{}") for n in ("YAML", "bearer", "date of birth")),
                                   "env: DB_HOST=a DB_PASSWORD=hunter2pass API_PASSWORD=Tr0ub4dor3x MAIL=kim4821@northwind.io" + TAIL])
def test_a_step_of_the_guard_route_keeps_a_label_with_its_value(monkeypatch, reply):
    """The server keeps nothing between two steps, so the label comes back in `carry`."""
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    headers = {"X-Session-ID": "guard-reply-scan", "Authorization": "Bearer dev-key"}
    own = client.post("/v1/guard/redact", headers=headers, json={"texts": [PHONE]}).json()["texts"][0]
    text = reply.replace("{}", own)
    whole = client.post("/v1/guard/rehydrate", headers=headers, json={"texts": [text]}).json()["texts"][0]
    expected = _whole(whole, Vault(session_id="s")) if "{}" not in reply else EXPECTED.format(PHONE)
    bad = [cut[1] for cut in _cuts(len(text)) if "".join(_drive_stream([text[a:b] for a, b in zip(cut, cut[1:])], headers)) != expected]
    assert bad == []


@pytest.mark.parametrize("window, distance", [(32, 24), (64, 56), (128, 72)])
@pytest.mark.parametrize("label", ["password:", "api_key:", "Authorization: Bearer"])
def test_the_guard_route_finds_a_value_as_far_from_its_label_as_the_limits_say(monkeypatch, label, window, distance):
    """LIMITATIONS.md: the label starts at most the window less 8 characters before the value, and never more than 72."""
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "RESPONSE_PII_SCAN_WINDOW", window)
    assert distance == min(window - 8, 72)
    headers = {"X-Session-ID": "guard-label-distance", "Authorization": "Bearer dev-key"}
    before = "Here:\n" + label.ljust(distance)
    text = f"{before}tango-fox-9917-delta\n{TAIL}" + TAIL[: window - 32]
    expected = _whole(text, Vault(session_id="s"))
    assert "tango" not in expected
    bad = [cut[1] for cut in _cuts(len(text)) if "".join(_drive_stream([text[a:b] for a, b in zip(cut, cut[1:])], headers)) != expected]
    assert bad == []


@pytest.mark.asyncio
async def test_a_stream_behind_envoy(monkeypatch):
    pytest.importorskip("grpclib", reason="ext_proc needs the ext-proc extra")
    from tests.test_values_in_ext_proc_reply_urls import _frames, _Streaming

    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", "ab12" * 16)
    for cut in _cuts(len(WRITTEN))[::4] + _cuts(len(WRITTEN))[-1:]:
        exchange = _Streaming(
            "/v1/chat/completions",
            lambda own: _frames("chat", [WRITTEN.format(own)[a:b] for a, b in zip(cut, (*cut[1:-1], None))]),
            value="anna.berg@firma.example",
        )
        assert _said((await exchange.run()).decode()) == EXPECTED.format("anna.berg@firma.example"), cut


# A failure inside the scan, but outside the detectors: where it is raised.
FAILS = {"marker in JSON": (reply_scan, "keep_reply_json"), "model's part": (reply_scan, "_of_the_model"),
         "JSON reader": (JsonReader, "read"), "cut": (ReplyScan, "_cut"), "restore": (Vault, "restore_prefix"),
         "last restore": (SSERehydrationBuffer, "_restore_start")}


def _failing(monkeypatch, part: str) -> list:
    """The next call of that part fails once "now" is in the list, and takes it out."""
    place, name = FAILS[part]
    armed, real = [], getattr(place, name)

    def fails(*args, **kwargs):
        if armed and (part != "last restore" or "is_final" in kwargs):
            raise RuntimeError(armed.pop())
        return real(*args, **kwargs)

    monkeypatch.setattr(place, name, fails)
    if place is Vault:
        monkeypatch.setattr(_JsonStringVaultView, name, fails)  # the vault of tool arguments
    return armed


def _spoken(first: int, last: int) -> str:
    return "".join(f"w{number}w " for number in range(first, last))


@pytest.mark.parametrize("part", [part for part in FAILS if part != "cut"])
@pytest.mark.parametrize("before", ["", "DB_PASSWORD=hunter2pass, ", "see ![a](https://e.example/"])
def test_a_failure_at_the_last_text_loses_nothing_of_it(monkeypatch, part, before):
    armed = _failing(monkeypatch, part)
    vault = Vault(session_id="s")
    vault.get_or_create_token(PHONE, "PHONE")
    text = before + _spoken(0, 20) + "or kim4821@northwind.io and that is all."
    for mode in ("FAIL_OPEN", "FAIL_CLOSED"):
        monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
        buffer = SSERehydrationBuffer(vault)
        sent = "".join(map(buffer.process_delta_text, [text[i : i + 5] for i in range(0, len(text), 5)]))
        armed.append("now")
        if mode == "FAIL_CLOSED":
            with pytest.raises(RuntimeError if "restore" in part else reply_scan.ReplyScanFailed):
                drain_window(buffer)
            continue
        sent += drain_window(buffer)
        assert not armed and not buffer.is_holding
        # The scan's own failure sends the held end as it came, as a failed detector does.
        end = "[EMAIL_REDACTED]" if "restore" in part else "kim4821@northwind.io"
        assert sent == text.replace("hunter2pass", "[PASSWORD_REDACTED]").replace("kim4821@northwind.io", end)


@pytest.mark.parametrize("at", ["middle", "end"])
@pytest.mark.parametrize("part", FAILS)
@pytest.mark.parametrize("channel", CHANNELS)
def test_a_failure_in_a_stream_loses_and_repeats_no_text(httpx_mock, monkeypatch, channel, part, at):
    if (part, at) in (("cut", "end"), ("last restore", "middle")):
        pytest.skip("not called there")
    armed = _failing(monkeypatch, part)
    path, write = CHANNELS[channel]
    texts = [_spoken(at, at + 6) + "a@b.example " for at in range(0, 60, 6)]

    def answer(request: httpx.Request) -> httpx.Response:
        def frames():
            for number, text in enumerate(texts):
                if at == "middle" and number == 5:
                    armed.append("now")
                yield ((json.dumps(write(text)) + "\n") if channel == "ollama" else f"data: {json.dumps(write(text))}\n\n").encode()
            if at == "end":
                armed.append("now")

        kind = "application/x-ndjson" if channel == "ollama" else "text/event-stream"
        return httpx.Response(200, headers={"content-type": kind}, stream=IteratorStream(frames()))

    httpx_mock.add_callback(answer, method="POST", is_reusable=True)
    for mode in ("FAIL_OPEN", "FAIL_CLOSED"):
        monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
        if (mode, at) == ("FAIL_CLOSED", "end") and "restore" in part:
            # The provider's stream is over: the connection to the client breaks, and nothing more is sent.
            with pytest.raises(RuntimeError):
                client.post(path, headers=AUTH, json=_body(path, f"mail {PHONE} end"))
            continue
        response = client.post(path, headers=AUTH, json=_body(path, f"mail {PHONE} end"))
        assert response.status_code == 200 and not armed
        said = _said(response.text)
        words = re.findall(r"w(\d+)w", said)
        if mode == "FAIL_OPEN":
            assert sorted(set(map(int, words))) == list(range(60)), said
            repeated = {int(word) for word in words if words.count(word) > 1}
            if at == "middle" and channel.startswith("responses"):  # a failed event can arrive twice (LIMITATIONS.md)
                assert repeated <= set(range(30, 36))
                continue
            assert not repeated
            assert said.count("a@b.example") + said.count("[EMAIL_REDACTED]") == len(texts)
        else:
            assert "was stopped by LLM-Shield-Proxy" in response.text
            assert len(words) < 60 and len(set(words)) == len(words) and "a@b.example" not in said


def test_with_the_scan_off_no_reply_scan_is_made(monkeypatch):
    def reached(*_args, **_kwargs):
        raise AssertionError("the reply scan was made")

    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(ReplyScan, "__init__", reached)
    vault = Vault(session_id="s")
    own = vault.get_or_create_token(PHONE, "PHONE")
    for chunks in _splits(WRITTEN.format(own), 5):
        buffer = SSERehydrationBuffer(vault)
        assert "".join(map(buffer.process_delta_text, chunks)) + buffer.process_delta_text("", True) == WRITTEN.format(PHONE)
