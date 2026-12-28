"""The start-up summary: where the proxy listens and forwards, and what it protects.

Up to 1.8.0 the start-up log did not say where requests go, whether a provider key is set or
whether names are detected. Each test starts the proxy as its own process with a localhost
stub provider and reads its output. No outside network.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, List

import httpx
import pytest

from llm_shield_proxy.core.startup_checks import url_for_log
from tests.fault_harness import StubConnection, StubProvider, chat_reply, free_port
from tests.test_first_hour_startup import _chat, _lines_naming, _refused, _serving, _start, _stop

CLIENT_KEYS = "summary-" + "key-one," + "summary-" + "key-two"
# Built at run time: a credential-shaped value is never one literal here.
MARKER = "VALUE" + "MUSTNOTPRINT"
# A 16-character and an 8-character token, built at run time.
TOKEN16 = "tok" + "en0123456789" + "ab"
TOKEN8 = "tk" + "123456"
HIDDEN = " (rest of the URL not shown)"
# The provider key value since 1.11.0: a Shield that serves only /v1/guard/* needs no key.
NO_KEY = "no (/v1/guard/* needs none)"


@pytest.fixture
def stub() -> Iterator[StubProvider]:
    server = StubProvider()

    async def answer(conn: StubConnection) -> None:
        await conn.json_reply(chat_reply("hi"))

    server.reset(answer)
    yield server
    server.close()


def _start_up_output(tmp_path: Path, **settings: str) -> str:
    folder = tmp_path / "app"
    folder.mkdir()
    port = free_port()
    proc = _start(folder, port, **settings)
    try:
        assert _serving(proc, port)
        if "VALID_VIRTUAL_KEYS" in settings:
            assert _chat(port, settings["VALID_VIRTUAL_KEYS"].split(",")[0]) == 200
    finally:
        output = _stop(proc)
    assert len(_lines_naming(output, "Start-up summary:")) == 1, output[-3000:]
    return output


def _value(output: str, label: str) -> List[str]:
    return [line.split(label, 1)[1].strip() for line in output.splitlines() if label in line]


def test_summary_says_where_it_listens_and_forwards_and_what_it_protects(tmp_path, stub):
    output = _start_up_output(
        tmp_path, VALID_VIRTUAL_KEYS=CLIENT_KEYS, UPSTREAM_BASE_URL=stub.url, UPSTREAM_API_KEY="up-" + MARKER
    )
    assert _value(output, "Listen address:")[0].startswith("http://127.0.0.1:")
    assert _value(output, "Forwarding to:") == [stub.url]
    assert _value(output, "Client keys accepted:") == ["2"]
    assert _value(output, "Provider key set:") == ["yes"]
    assert _value(output, "Detector tiers on:") == ["1 (patterns), 2 (entropy)"]
    assert _value(output, "Names detected:") == ["no (the name model is off)"]
    assert _value(output, "Custom patterns loaded:") == ["0"]
    assert _value(output, "Settings files read:") == ["none"]
    assert MARKER not in output
    # The existing warnings stay: the name notice is still logged.
    assert "Name redaction is off" in output


def test_summary_never_prints_a_url_credential_or_query(tmp_path, stub):
    host_port = stub.url.split("//", 1)[1]
    url = f"http://user:{MARKER}@{host_port}/v1?key={MARKER}"
    output = _start_up_output(tmp_path, UPSTREAM_BASE_URL=url)
    assert _value(output, "Forwarding to:") == [f"{stub.url} (rest of the URL not shown)"]
    assert _value(output, "Client keys accepted:") == ["0"]
    assert _value(output, "Provider key set:") == ["no (requests go to this local address without a key)"]
    assert MARKER not in output


@pytest.mark.parametrize(
    "url, shown",
    [
        ("https://api.openai.com", "https://api.openai.com"),
        ("https://api.openai.com/v1/", "https://api.openai.com/v1"),
        ("https://gw.example/" + "k" * 20 + "/v1", "https://gw.example (rest of the URL not shown)"),
        ("https://u:p@gw.example:8443/v1", "https://gw.example:8443 (rest of the URL not shown)"),
        ("http://[::1]:9000/v1?api_key=x", "http://[::1]:9000 (rest of the URL not shown)"),
        ("https://gw.example/v1#frag", "https://gw.example (rest of the URL not shown)"),
        # No scheme: urlparse reads "u" as the scheme and the password as the path.
        ("u:pw9876@h.io", "(not shown: not an http or https URL with a host)"),
        ("h.io:8443/v1", "(not shown: not an http or https URL with a host)"),
        ("ftp://h.io/v1", "(not shown: not an http or https URL with a host)"),
        ("http://:pw9876@", "(not shown: not an http or https URL with a host)"),
        ("", "(not set)"),
        ("https://gw.example/u:pw9876", "https://gw.example (rest of the URL not shown)"),
        ("https://gw.example/pw9876@x", "https://gw.example (rest of the URL not shown)"),
        # A short token in a path is hidden: the path is shown only when every segment is on
        # the allow-list.
        ("https://gw.internal/" + TOKEN16 + "/v1", "https://gw.internal" + HIDDEN),
        ("https://hooks.example.com/services/T0000/B0000/" + TOKEN16, "https://hooks.example.com" + HIDDEN),
        ("https://gw.example/v1/" + TOKEN16, "https://gw.example" + HIDDEN),
        ("https://gw.example/v1/" + TOKEN8, "https://gw.example" + HIDDEN),
        ("https://gw.example/" + TOKEN8, "https://gw.example" + HIDDEN),
        ("https://gw.example/" + TOKEN16 + "/v1", "https://gw.example" + HIDDEN),
        ("https://gw.example/v1/deployments/" + TOKEN8, "https://gw.example" + HIDDEN),
        ("https://gw.example/v1//x", "https://gw.example" + HIDDEN),
        ("https://gw.example/v1", "https://gw.example/v1"),
        ("https://gw.example/V1", "https://gw.example/V1"),
        ("https://gw.example/v1beta", "https://gw.example/v1beta"),
        ("https://gw.example/v1beta1", "https://gw.example/v1beta1"),
        ("https://gw.example/api/v1", "https://gw.example/api/v1"),
        ("https://gw.example/openai/v1", "https://gw.example/openai/v1"),
        ("http://localhost:11434/v1", "http://localhost:11434/v1"),
        ("https://u:" + TOKEN8 + "@gw.example/v1?key=" + TOKEN8, "https://gw.example" + HIDDEN),
    ],
)
def test_url_for_log_keeps_only_parts_that_cannot_hold_a_key(url, shown):
    assert url_for_log(url) == shown


def test_summary_never_prints_a_password_from_a_url_without_a_scheme(tmp_path):
    """A URL with no scheme has no user name or password to parse: the password was read as
    the path and printed. Such a URL starts only with STARTUP_URL_CHECK=warn."""
    url = "u:" + MARKER + "@h.io"
    output = _start_up_output(tmp_path, UPSTREAM_BASE_URL=url, STARTUP_URL_CHECK="warn")
    assert _value(output, "Forwarding to:") == ["(not shown: not an http or https URL with a host)"]
    assert MARKER not in output


@pytest.mark.parametrize(
    "setting, shown",
    [
        ("OVERRIDE_CLIENT_AUTH", "0 (OVERRIDE_CLIENT_AUTH is on: any caller is accepted)"),
        ("ENABLE_OPEN_BYOK_PASSTHROUGH", "0 (ENABLE_OPEN_BYOK_PASSTHROUGH is on: provider keys are accepted too)"),
    ],
)
def test_summary_says_when_a_setting_admits_clients_without_a_listed_key(tmp_path, stub, setting, shown):
    """"Client keys accepted: 0" alone read as "every request gets a 401" while these settings
    let clients in."""
    output = _start_up_output(tmp_path, UPSTREAM_BASE_URL=stub.url, **{setting: "true"})
    assert _value(output, "Client keys accepted:") == [shown]


@pytest.mark.parametrize("setting", ["UPSTREAM_BASE_URL", "EGRESS_GATEWAY_URL"])
def test_summary_never_prints_a_token_in_a_url_path(tmp_path, stub, setting):
    """A short token in the path of a provider or gateway URL used to be printed in full."""
    settings = {"UPSTREAM_BASE_URL": stub.url}
    url = f"{stub.url}/{TOKEN8}/v1"
    if setting == "EGRESS_GATEWAY_URL":
        settings.update(AIR_GAPPED_MODE="true", EGRESS_GATEWAY_URL=url)
    else:
        settings["UPSTREAM_BASE_URL"] = url
    output = _start_up_output(tmp_path, **settings)
    label = "Through the egress gateway:" if setting == "EGRESS_GATEWAY_URL" else "Forwarding to:"
    assert _value(output, label) == [stub.url + HIDDEN]
    assert TOKEN8 not in output


@pytest.mark.parametrize(
    "keys, forwarding, by_route",
    [
        (
            {"OPENAI_API_KEY": MARKER, "ANTHROPIC_API_KEY": MARKER},
            "the provider that the path of each request belongs to",
            ["OpenAI on, Anthropic on, Gemini off (GEMINI_API_KEY is not set)"],
        ),
        (
            {"OPENAI_API_KEY": MARKER, "ANTHROPIC_LOGIN_PASSTHROUGH": "true"},
            "the provider that the path of each request belongs to",
            [
                "OpenAI on, Anthropic on for a claude.ai login only (ANTHROPIC_API_KEY is not set), "
                "Gemini off (GEMINI_API_KEY is not set)"
            ],
        ),
        (
            {"UPSTREAM_BASE_URL": "https://api.openai.com", "OPENAI_API_KEY": MARKER, "ANTHROPIC_API_KEY": MARKER},
            "https://api.openai.com",
            ["off, one provider: UPSTREAM_BASE_URL is set (ANTHROPIC_API_KEY not used)"],
        ),
        (
            {"OPENAI_API_KEY": MARKER, "GEMINI_API_KEY": MARKER, "ENABLE_OPEN_BYOK_PASSTHROUGH": "true"},
            "the provider that the path of each request belongs to",
            ["OpenAI on, Anthropic on for callers' own provider keys only (ANTHROPIC_API_KEY is not set), Gemini on"],
        ),
        (
            {
                "UPSTREAM_BASE_URL": "https://api.openai.com", "OPENAI_API_KEY": MARKER, "ANTHROPIC_API_KEY": MARKER,
                "ALLOW_CLIENT_UPSTREAM_OVERRIDE": "true",
            },
            "https://api.openai.com",
            ["off, one provider: UPSTREAM_BASE_URL is set"],
        ),
        ({"OPENAI_API_KEY": MARKER}, "https://api.openai.com", []),
        ({"UPSTREAM_BASE_URL": "https://api.anthropic.com", "ANTHROPIC_API_KEY": MARKER}, "https://api.anthropic.com", []),
    ],
    ids=[
        "two keys", "a login and a key", "two keys and an address", "callers' own keys", "a client may name the address",
        "only an OpenAI key", "one key and its address",
    ],
)
def test_the_summary_says_which_providers_are_on_by_route(tmp_path, keys, forwarding, by_route):
    output = _start_up_output(tmp_path, **keys)
    assert _value(output, "Forwarding to:") == [forwarding]
    assert _value(output, "Providers by route:") == by_route
    assert _value(output, "Provider key set:") == ["yes"]
    assert MARKER not in output


def test_a_guard_only_shield_says_a_provider_key_is_not_needed_for_the_guard(tmp_path):
    """The LiteLLM guardrail set-up: client keys only, no provider key, no provider URL. Up to
    1.10 the line read only "Provider key set: no", which looked like a misconfiguration.
    It still says "no" first, so a proxy-mode operator sees that forwarding needs a key."""
    folder = tmp_path / "app"
    folder.mkdir()
    port = free_port()
    key = CLIENT_KEYS.split(",")[0]
    proc = _start(folder, port, VALID_VIRTUAL_KEYS=key)
    try:
        assert _serving(proc, port)
        reply = httpx.post(
            f"http://127.0.0.1:{port}/v1/guard/redact",
            headers={"Authorization": f"Bearer {key}", "X-Session-ID": "summary"},
            json={"texts": ["mail jane@example.com"]},
            timeout=30,
        )
        assert reply.status_code == 200 and "jane@example.com" not in reply.text
    finally:
        output = _stop(proc)
    assert _value(output, "Provider key set:") == [NO_KEY]
    assert _value(output, "Forwarding to:") == ["https://api.openai.com"]
    assert key not in output


def test_a_named_provider_whose_key_is_not_set_stops_the_start(tmp_path):
    code, output = _refused(tmp_path, EXTRA_PROVIDERS="lite=http://litellm:4000 LITE_KEY")
    assert code == 2 and "entry 'lite' of EXTRA_PROVIDERS" in output and "Traceback" not in output


def test_a_named_key_over_plain_http_is_warned_about_at_start(tmp_path):
    output = _start_up_output(tmp_path, EXTRA_PROVIDERS="lite=http://litellm:4000 LITE_KEY", LITE_KEY=MARKER)
    assert len(_lines_naming(output, "the key of lite goes over plain http to another computer")) == 1
    assert _value(output, "Named provider lite:") == ["http://litellm:4000, key from LITE_KEY"] and MARKER not in output
