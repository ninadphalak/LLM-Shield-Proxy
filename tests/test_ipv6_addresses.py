"""IPv6 addresses in text are replaced as IP_ADDRESS and restored in the reply.

Each test sends a request through the proxy to a stub provider and reads what the provider
received, or what the client got back. The address itself is replaced: brackets, a port, a
zone id and a prefix length stay as written, so "[addr]:443" still reads as a host and a
port after the reply is restored. Text that only looks like an address (MAC addresses,
times, scope operators, slices, fingerprints) is forwarded unchanged.
"""

from __future__ import annotations

import ipaddress
import json
import random
import re
import time

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import pii_engine as pii_engine_module
from llm_shield_proxy.engines.pii_engine import PIIEngine, pii_engine

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)

# name -> (text, the addresses in it)
FORMS = {
    "full form": ("server 2001:0db8:85a3:0000:0000:8a2e:0370:7334 down", ["2001:0db8:85a3:0000:0000:8a2e:0370:7334"]),
    "compressed": ("server 2001:db8::8a2e:370:7334 down", ["2001:db8::8a2e:370:7334"]),
    "leading ::": ("addr ::ffff:abcd:1 here", ["::ffff:abcd:1"]),
    "trailing ::": ("prefix 2001:db8:: here", ["2001:db8::"]),
    "IPv4-mapped": ("client ::ffff:192.0.2.1 connected", ["::ffff:192.0.2.1"]),
    "IPv4-embedded": ("nat64 64:ff9b::192.0.2.33 ok", ["64:ff9b::192.0.2.33"]),
    "full form with an IPv4 tail": ("peer 2001:db8:1:2:3:4:192.0.2.1 up", ["2001:db8:1:2:3:4:192.0.2.1"]),
    "zone id": ("ping fe80::1%eth0 now", ["fe80::1"]),
    "prefix length": ("route 2001:db8:abcd::/48 via", ["2001:db8:abcd::"]),
    "brackets and port": ("curl [2001:db8::1]:443 failed", ["2001:db8::1"]),
    "IPv4-mapped and port": ("from ::ffff:192.0.2.1:52814 closed", ["::ffff:192.0.2.1"]),
    "URL": ("GET http://[2001:db8::42]:8080/path HTTP/1.1", ["2001:db8::42"]),
    "upper case": ("host 2001:DB8::ABCD:1 up", ["2001:DB8::ABCD:1"]),
    "longest group of three hex digits": ("route fd0::1:2 and abc:1::2 up", ["fd0::1:2", "abc:1::2"]),
    "link-local": ("from fe80::1ff:fe23:4567:890a", ["fe80::1ff:fe23:4567:890a"]),
    "end of sentence": ("The address was 2001:db8::7.", ["2001:db8::7"]),
    "colon after": ("error at 2001:db8::7: refused", ["2001:db8::7"]),
    "after a key and colon": ("addr:2001:db8::9", ["2001:db8::9"]),
    "after a label that ends in a hex letter": ("src:2001:db8::a code:fe80::b", ["2001:db8::a", "fe80::b"]),
    # A line break, which JSON text such as tool-call arguments writes as an escape.
    "after a line break": ("line1\n2001:db8::5 down", ["2001:db8::5"]),
    # The escape written as text, as a log excerpt holds it. In tool-call arguments the
    # backslash is then itself escaped, and a value after "\\n" is not read (LIMITATIONS.md).
    "after an escape written as text": ("line1\\n2001:db8::6 down", ["2001:db8::6"]),
    # An address that starts on an escape letter ("\\f", "\\b") is replaced from the
    # backslash, as an email is, so no letter of it stays in clear.
    "after a backslash and an escape letter": (
        "path \\fe80::1 and \\bad1::1234 x",
        ["\\fe80::1", "\\bad1::1234"],
    ),
    # tcpdump and BSD netstat write the port after a dot. The dot and the port stay.
    "a dot and a port (tcpdump)": (
        "IP6 2001:db8::1.443 > fe80::1ff:fe23:4567:890a.51234: Flags [S]",
        ["2001:db8::1", "fe80::1ff:fe23:4567:890a"],
    ),
    "a dot and a port (netstat)": ("tcp6 0 0 2001:db8::7.22 2001:db8::9.51000 ESTAB", ["2001:db8::7", "2001:db8::9"]),
    # The IPv4 rule reads "192.0.2.1.443" as one value, port included, as 1.9 did.
    "IPv4-mapped, a dot and a port": ("tcp4 0 0 ::ffff:192.0.2.1.443 ESTAB", ["::ffff:192.0.2.1.443"]),
    # Two addresses joined by one colon or one dot are replaced together, as one value.
    "two addresses joined by one colon or dot": (
        "tunnel 2001:db8::a:2001:db8::b and fe80::c.fe80::d up",
        ["2001:db8::a:2001:db8::b", "fe80::c.fe80::d"],
    ),
    # More than eight groups with one "::": a full form joined to a compressed one.
    "full form joined to a compressed one": ("tunnel 2001:db8:1:2:3:4:5:6.fe80::1 up", ["2001:db8:1:2:3:4:5:6.fe80::1"]),
}
# What is left of each text once its addresses are taken out.
_PLACEHOLDER = re.compile(r"\[IP_ADDRESS_\d+\]")

NOT_ADDRESSES = [
    "mac aa:bb:cc:dd:ee:ff and eui 02:1a:2b:ff:fe:3c:4d:5e",
    "at 12:30:45 it took 1:2:3, then 10:20:30.5",
    "use std::vector, a::b::c, dead::beef and add::bad",
    "x[1:2:3] y[1::2] z[::2] w[10::] v[::-1]",
    "{a: b, c: 1} and key: value",
    "MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48",
    "1:2:3:4:5:6:7:8:9 and 1::2 and abcd:abcd:abcd:abcd:abcd:abcd:abcd:abcd:abcd",
    "a::before { } li::marker ::after ::selection",
    "listen on :: and ::1 port 8080",
    "SHA1 Fingerprint=AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01",
    "dump de:ad:be:ef:ca:fe:ba:be:00:11",
    '{"time": "12:30:45", "ratio": "16:9"} and ports: ["8080:80", "443:443"]',
    "a:hover::after and v1.2::3 and 1.2.3:4:5",
    # Below the floor: no group of three hex digits.
    "hosts 10::1 and ff:1::2",
    # Above the floor, but part of a dotted number or of a longer colon run.
    "v1.2::3:abc1 and 1.2.3:4:5::abc and ver 1.2.:abc1::5",
    # Slices with a bound of 100 or more, and passwd records with an empty field.
    "thin = df.values[::100]  # every 100th row",
    "head, tail = rows[:1000], rows[1000::]; del a[::1000]; b = data[100::2]",
    "www:x:103:104::/var/www:/bin/false and user:x:500:500::/home/user:/bin/sh",
    # A dot and a number after text that is not an address, or after the start of an IPv4 tail.
    "ver 1.2::3.4, 10::1.5 at 12:30:45.123, ratio 16:9.5, x[1000::2.5] and y[100::25.75]",
    "::ffff:1.2 and ::ffff:1.2.3 and ::ffff:192.0.2 and 1:2:3:4:5:6:7:8.443",
    # Two "::" or more than eight groups, but not two addresses.
    "std::abc::fed and abc::12:fed::ace and 10:20:30:40:50:60:70:80:90:100 and x[100::2:1000::3]",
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


def _check_replaced(name: str, sent: str) -> None:
    text, addresses = FORMS[name]
    for address in addresses:
        assert address not in sent, sent
    expected = text
    for address in addresses:
        expected = expected.replace(address, "\0")
    assert _PLACEHOLDER.sub("\0", sent) == expected, sent


@pytest.mark.parametrize("name", sorted(FORMS))
def test_an_ipv6_address_in_message_text_is_replaced(name, httpx_mock):
    sent = _sent({"messages": [{"role": "user", "content": FORMS[name][0]}]}, httpx_mock)

    _check_replaced(name, sent["messages"][0]["content"])


@pytest.mark.parametrize("name", sorted(FORMS))
def test_an_ipv6_address_in_tool_call_arguments_and_tool_results_is_replaced(name, httpx_mock):
    text = FORMS[name][0]
    arguments = json.dumps({"log": "line0\n" + text})
    call = {"id": "call_1", "type": "function", "function": {"name": "read_log", "arguments": arguments}}
    body = {
        "messages": [
            {"role": "user", "content": "check the log"},
            {"role": "assistant", "content": None, "tool_calls": [call]},
            {"role": "tool", "tool_call_id": "call_1", "content": text},
        ]
    }

    sent = _sent(body, httpx_mock)["messages"]

    sent_arguments = sent[1]["tool_calls"][0]["function"]["arguments"]
    if name == "after a backslash and an escape letter":
        # In tool-call arguments the backslash is itself escaped, so it is not read as an
        # escape: the address after it is replaced whole and the backslash stays.
        log = json.loads(sent_arguments)["log"].removeprefix("line0\n")
        assert _PLACEHOLDER.sub("\0", log) == "path \\\0 and \\\0 x", log
    elif name != "after an escape written as text":
        _check_replaced(name, json.loads(sent_arguments)["log"].removeprefix("line0\n"))
    _check_replaced(name, sent[2]["content"])



def test_the_guard_api_replaces_an_ipv6_address(monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    headers = {"X-Session-ID": "ipv6-guard", "Authorization": "Bearer dev-key"}

    response = client.post("/v1/guard/redact", headers=headers, json={"texts": [FORMS["brackets and port"][0]]})

    assert response.status_code == 200, response.text
    _check_replaced("brackets and port", response.json()["texts"][0])

@pytest.mark.parametrize("text", NOT_ADDRESSES)
def test_text_that_only_looks_like_an_address_is_forwarded_unchanged(text, httpx_mock):
    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == text


def test_disabling_ip_address_turns_off_both_families(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "IP_ADDRESS")
    text = "hosts 2001:db8::1 and 192.0.2.10"

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == text



@pytest.mark.parametrize(
    "allowed, expected",
    [
        ("192.0.2.1", "client [IP_ADDRESS_1], gateway 192.0.2.1"),
        ("::ffff:192.0.2.1", "client ::ffff:192.0.2.1, gateway [IP_ADDRESS_1]"),
    ],
)
def test_an_allowed_value_keeps_the_ipv4_mapped_form_only_when_that_form_is_listed(
    allowed, expected, httpx_mock, monkeypatch
):
    """The mapped form is one detection: an allowed IPv4 address does not keep it (docs, allow values)."""
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", allowed)
    text = "client ::ffff:192.0.2.1, gateway 192.0.2.1"

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == expected


def test_detect_ipv6_addresses_false_forwards_ipv6_and_still_replaces_ipv4(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "DETECT_IPV6_ADDRESSES", False)

    sent = _sent({"messages": [{"role": "user", "content": "hosts 2001:db8::1 and 192.0.2.10"}]}, httpx_mock)

    assert sent["messages"][0]["content"] == "hosts 2001:db8::1 and [IP_ADDRESS_1]"


def test_detect_ipv6_addresses_false_reads_a_dot_and_a_port_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "DETECT_IPV6_ADDRESSES", False)
    text = "IP6 2001:db8::1.443 > 2001:db8::2.51234: x; tcp4 ::ffff:192.0.2.1.443 y"

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == "IP6 2001:db8::1.443 > 2001:db8::2.51234: x; tcp4 ::ffff:[IP_ADDRESS_1] y"


def test_an_address_before_a_dot_and_a_number_that_is_not_a_port_is_forwarded(httpx_mock):
    """A port has 1 to 5 digits and is at most 65535 (docs): with any other number the run is not read."""
    text = "IP6 2001:db8::1.70000 > 2001:db8::2.123456: x, 2001:db8::3.000443"

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)

    assert sent["messages"][0]["content"] == text


def test_an_allowed_address_before_a_dot_and_a_port_is_kept(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "2001:db8::1")

    sent = _sent({"messages": [{"role": "user", "content": "IP6 2001:db8::1.443 > 2001:db8::2.51234: x"}]}, httpx_mock)

    assert sent["messages"][0]["content"] == "IP6 2001:db8::1.443 > [IP_ADDRESS_1].51234: x"


def test_an_address_after_a_backslash_and_an_escape_letter_keeps_the_dot_and_the_port_out(httpx_mock):
    sent = _sent({"messages": [{"role": "user", "content": "path \\fe80::1.443 x"}]}, httpx_mock)

    assert sent["messages"][0]["content"] == "path [IP_ADDRESS_1].443 x"


def test_a_custom_ip_address_match_with_a_colon_still_grows_over_a_dot_and_digits(httpx_mock, monkeypatch, tmp_path):
    """Only an IPv6 address keeps the dot and the digits after it out of its stand-in. A custom
    IP_ADDRESS pattern that ends on a digit before ".5" is grown over it, as in 1.10."""
    patterns = tmp_path / "patterns.yaml"
    pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}"
    patterns.write_text(yaml.safe_dump({"custom_patterns": [{"name": "IP_ADDRESS", "pattern": pattern}]}))
    monkeypatch.setattr(settings, "CUSTOM_REGEX_PATH", str(patterns))
    engine = PIIEngine()
    monkeypatch.setattr(pii_engine, "_global_strict_profile", engine._global_strict_profile)
    monkeypatch.setattr(pii_engine, "entity_types", engine.entity_types)

    sent = _sent({"messages": [{"role": "user", "content": "peer 10.0.0.1:8080.5 and 10.0.0.2:22.123 x"}]}, httpx_mock)

    assert re.fullmatch(r"peer \[IP_ADDRESS_\d+\] and \[IP_ADDRESS_\d+\] x", sent["messages"][0]["content"]), sent


@pytest.mark.parametrize("allowed", ["", "2001:db8::100"])
def test_a_four_digit_port_after_a_decimal_last_group_is_replaced_as_a_phone_number(allowed, httpx_mock, monkeypatch):
    """The phone rule reads "100.8080" as one number (docs): the dot and the port go into a
    PHONE stand-in, and the allow list cannot keep the address that the phone match runs past."""
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", allowed)
    text = "tcp6 0 0 2001:db8::100.8080 2001:db8::9.51000 ESTABLISHED"

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)["messages"][0]["content"]

    assert re.fullmatch(r"tcp6 0 0 \[IP_ADDRESS_\d+\]\[PHONE_\d+\] \[IP_ADDRESS_\d+\]\.51000 ESTABLISHED", sent), sent


@pytest.mark.parametrize("allowed", ["", "2001:db8::9"])
def test_a_four_digit_port_before_an_address_that_starts_with_four_digits_is_replaced_as_a_phone_number(
    allowed, httpx_mock, monkeypatch
):
    """The phone rule reads "8080 2001" as one number (docs). The rest of the second address is
    replaced with its port, as a span that ends on a digit before a dot and digits always was,
    and the allow list cannot keep the address that the phone match runs into."""
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", allowed)
    text = "tcp6 0 0 2001:db8::5.8080 2001:db8::9.443 ESTABLISHED"

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)["messages"][0]["content"]

    assert re.fullmatch(r"tcp6 0 0 \[IP_ADDRESS_\d+\]\.\[PHONE_\d+\]\[IP_ADDRESS_\d+\] ESTABLISHED", sent), sent


def test_an_ipv6_address_that_an_entropy_token_overlaps_is_replaced_past_the_token(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)
    rng = random.Random(3)
    token = "Q" + "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789") for _ in range(39))

    sent = _sent({"messages": [{"role": "user", "content": f"id {token}-2001:db8::1a7f end"}]}, httpx_mock)

    content = sent["messages"][0]["content"]
    assert "db8" not in content and "1a7f" not in content and token[:12] not in content, content


# --- Restore ------------------------------------------------------------------------------

RESTORING_MODES = {
    "tags": ("STRUCTURAL_TAG", False),
    "synthetic": ("SYNTHETIC", True),
    "stateless crypto": ("STATELESS_CRYPTO", False),
}
ONE_WAY_MODES = {"scrub": "SCRUB", "hmac": "HMAC"}
ALL_FORMS = " | ".join(text for text, _addresses in FORMS.values())
ALL_ADDRESSES = [address for _text, addresses in FORMS.values() for address in addresses]


def _echo(stream: bool):
    """A stub provider that echoes the text it received, as JSON or one character per event."""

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


def _round_trip(text: str, mode: str, session: str, stream: bool, httpx_mock) -> tuple[str, str]:
    httpx_mock.add_callback(_echo(stream), method="POST", url=OPENAI_CHAT)
    body: dict = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    if stream:
        body["stream"] = True
    response = client.post(
        "/v1/chat/completions", headers={**BYOK, "X-Session-ID": session, "X-Shield-Masking-Mode": mode}, json=body
    )
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    if not stream:
        return sent, response.json()["choices"][0]["message"]["content"]
    got = "".join(
        (choice.get("delta") or {}).get("content") or ""
        for line in response.text.splitlines()
        if line.startswith("data: {")
        for choice in json.loads(line[6:]).get("choices", [])
    )
    return sent, got


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
def test_every_form_is_restored_in_every_restoring_mode(mode, stream, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    text = ALL_FORMS
    if synthetic:
        # A bare stand-in right after an escape written as text reads as part of the word
        # "n...", and is not restored; that holds for every type (an IPv4 address, an SSN).
        text = text.replace(" | " + FORMS["after an escape written as text"][0], "")

    sent, got = _round_trip(text, header, f"ipv6-{mode}-{stream}", stream, httpx_mock)

    for address in ALL_ADDRESSES:
        assert address not in sent, (address, sent)
    assert "[2001:db8::1]:443" not in sent and "]:443 failed" in sent, sent
    assert got == text, (sent, got)


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
@pytest.mark.parametrize("mode", sorted(ONE_WAY_MODES))
def test_a_one_way_mode_replaces_every_form_and_gives_none_back(mode, stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "hmac-test-secret-not-a-real-one")

    sent, got = _round_trip(ALL_FORMS, ONE_WAY_MODES[mode], f"ipv6-{mode}-{stream}", stream, httpx_mock)

    for address in ALL_ADDRESSES:
        assert address not in sent and address not in got, (address, sent, got)



@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
def test_an_ipv6_address_in_a_reply_is_replaced_with_response_redaction_on(stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    reply = "The host is [2001:db8::77]:443 and fe80::1ff:fe23:4567:890a%eth0."

    def provider(request: httpx.Request) -> httpx.Response:
        if not stream:
            return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": reply}}]})
        events = "".join(
            "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": piece}}]}) + "\n\n" for piece in reply
        )
        return httpx.Response(
            200, content=(events + "data: [DONE]\n\n").encode(), headers={"content-type": "text/event-stream"}
        )

    httpx_mock.add_callback(provider, method="POST", url=OPENAI_CHAT)
    body: dict = {"model": "gpt-4o", "messages": [{"role": "user", "content": "which host?"}], "stream": stream}
    response = client.post("/v1/chat/completions", headers=BYOK, json=body)
    assert response.status_code == 200, response.text
    if stream:
        got = "".join(
            (choice.get("delta") or {}).get("content") or ""
            for line in response.text.splitlines()
            if line.startswith("data: {")
            for choice in json.loads(line[6:]).get("choices", [])
        )
    else:
        got = response.json()["choices"][0]["message"]["content"]

    assert "2001:db8::77" not in got and "fe80::1ff" not in got, got
    assert got == "The host is [[IP_ADDRESS_REDACTED]]:443 and [IP_ADDRESS_REDACTED]%eth0.", got


# --- Speed --------------------------------------------------------------------------------

# Runs with two "::" or more than eight groups that do not split into two addresses.
TWO_ADDRESS_LOOK_ALIKES = [
    "abc::1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1::abc ",
    "abc::1:2:3:4:5:6:abc::1:2:3:4:5:6 ",
    "fe80::1:2:3:4:5.fe80::1:2:3:4:5.fe80::1:2 ",
]


@pytest.mark.parametrize("unit", TWO_ADDRESS_LOOK_ALIKES, ids=repr)
def test_a_run_that_cannot_be_two_addresses_is_not_checked_at_every_split(unit, monkeypatch):
    """A split whose halves cannot be addresses (two "::", more than eight colons, a dot but not
    an IPv4 tail) is skipped before it is checked, so a run costs a few checks, not one per split."""
    checks = []
    check = pii_engine_module._is_ipv6_address
    monkeypatch.setattr(pii_engine_module, "_is_ipv6_address", lambda value: checks.append(value) or check(value))

    pii_engine.detect_spans(unit * 100, metered=False)

    assert len(checks) <= 6 * 100, len(checks)


@pytest.mark.parametrize(
    "unit",
    [
        "a:", "1:", "::", "a:b:", "f:1.2.", ":a:a:a:a:a:a:a:a.", "1111:", "2001:db8::1 ", "abc::1.", "::ffff:1.2.3.4.5.",
        "abc:1::2:3::4 ", *TWO_ADDRESS_LOOK_ALIKES,
    ],
    ids=repr,
)
def test_a_megabyte_of_colons_and_hex_digits_is_scanned_in_linear_time(unit):
    text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]

    started = time.perf_counter()
    pii_engine.detect_spans(text, metered=False)
    elapsed = time.perf_counter() - started

    # About 1 second here; a quadratic scan would take minutes.
    assert elapsed < 5.0, elapsed



def test_an_ipv6_address_gets_an_ipv6_stand_in(httpx_mock, monkeypatch):
    """Synthetic mode gives an IPv6 address an IPv6 stand-in, so "[addr]:443" keeps its shape."""
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    text = FORMS["brackets and port"][0]

    sent = _sent({"messages": [{"role": "user", "content": text}]}, httpx_mock)["messages"][0]["content"]

    stand_in = sent.removeprefix("curl [").removesuffix("]:443 failed")
    assert stand_in != "2001:db8::1"
    ipaddress.IPv6Address(stand_in)
