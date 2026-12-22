"""The URL check on /v1/mcp also checks hosts that only some HTTP clients read in a text.

A host that starts with `_` or `-`, characters a client drops or maps before it reads the host
(UTS 46), and the `{a,b}` and `[1-9]` patterns that curl expands. Such a reading only adds a host
to check. HTTP in; the MCP server is pytest-httpx. No network is used.
"""

from __future__ import annotations

import json
import socket
import time
import tracemalloc

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security import egress_guard
from llm_shield_proxy.security.egress_guard import EgressPolicyViolationError, scan_arguments
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

client = TestClient(app, raise_server_exceptions=False)
KEY = "vk-other-clients-dummy"
UPSTREAM = "http://93.184.216.34/mcp"
PUBLIC = "93.184.216.34"
META = "169.254.169.254"
ALLOWLIST = {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": [PUBLIC, "allowed.example", "*.allowed.example", "m\u00fcnchen.example"]}


async def _resolve(host):
    """`*.internal` is private, `*.example` is public, nothing else exists."""
    if host == "localhost" or host.endswith(".internal"):
        return ["10.0.0.7"]
    if host.endswith(".example"):
        return [PUBLIC]
    raise socket.gaierror(socket.EAI_NONAME, "no such name")


async def _resolve_public(host):
    return [PUBLIC]


@pytest.fixture
def role():
    return {"allowed_tools": ["fetch"]}


@pytest.fixture(autouse=True)
def _gateway(monkeypatch, role):
    class Role(BasePolicyResolver):
        async def resolve_policy(self, virtual_key):
            return role

    monkeypatch.setattr(egress_guard, "_default_resolve", _resolve)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    app.dependency_overrides[get_mcp_policy_resolver] = Role
    yield
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _send(params, method="tools/call"):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return client.post("/v1/mcp", headers={"X-Shield-Virtual-Key": KEY, "X-Shield-Upstream-URL": UPSTREAM}, json=body)


def _refused(response, httpx_mock):
    assert response.json()["error"]["code"] == -32003, response.text
    assert httpx_mock.get_requests() == [], "the refused call was forwarded"


def _forwarded(httpx_mock, arguments):
    httpx_mock.add_response(url=UPSTREAM, json={"jsonrpc": "2.0", "id": 1, "result": {}})
    response = _send({"name": "fetch", "arguments": arguments})
    assert "result" in response.json(), response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["params"]["arguments"]


# The 16 characters outside general use that a WHATWG client drops from a host, and three common ones.
DROPPED = [0x17B4, 0x17B5, 0x180E, 0x180F, *range(0x1BCA0, 0x1BCA4), *range(0x1D173, 0x1D17B), 0xAD, 0x200B, 0xFE0F]
FORBIDDEN = [
    "http://_x.internal/latest", "HTTPS://-x.internal", "http:/_x.internal/", "http:_x.internal/", "http:\\\\_x.internal",
    "http://_x.internal:8080/a", "http://_x%2einternal/", "http://__x.internal./",
    "https://,http://_x.internal/", "https://_a,http://_x.internal/",
    "http:\u24dbocalhost:8099/x", "http://\u24dbocalhost/", "http://\U0001d5f9ocalhost/", "http:\u00ad127.1/",
    "http://\u200b_x\uff0einternal/",
    f"http://{{{META}}}/latest", f"http:/{{{META}}}", f"http://{{x.example,{META}}}/", "http://{127.0.0.1:8099}/x",
    "http://{127.0.0.1:8099/x,y}", "http://{127}.0.0.{1}/", "http://{127}.0.0.[1-1]/", "http://{l}[o-o]calhost/",
    "http://{127.0.0\\.1}/", "http://{%3127.0.0.1}/", "http://{[::1]}:80/", "http://{[fe80::1%25eth0]}/",
    "http://{2130706433}/", "http://{localhost}/", "http://{0.0.0.0}/", "http://{ y,127.0.0.1}/",
    "http://{metadata.google.internal}/", "http://{metadata.goog}/", "http://{x,127.0.0\\.1}/", "http://_.localhost/", "http://{a,b}[0-9][0-9]/",
]


@pytest.mark.parametrize("url", FORBIDDEN)
def test_a_forbidden_host_is_refused_as_a_value_a_key_and_in_text(httpx_mock, url):
    for arguments in ({"url": url}, {url: 1}, {"q": f"see {url} now"}, {"q": f'<a href="{url}">'}):
        _refused(_send({"name": "fetch", "arguments": arguments}), httpx_mock)


@pytest.mark.parametrize("end", [", please", ")", "].", "`", "**", "; x", "!", "_", "\uff0c\u8c22"])
def test_punctuation_after_the_host_does_not_hide_it(httpx_mock, end):
    _refused(_send({"name": "fetch", "arguments": {"q": f"see http://_x.internal{end}"}}), httpx_mock)


@pytest.mark.parametrize("char", DROPPED, ids=hex)
@pytest.mark.parametrize("slashes", ["", "//"])
def test_a_character_that_clients_drop_does_not_hide_the_host(httpx_mock, char, slashes):
    for host in ("127.0.0.1", "localhost"):
        _refused(_send({"name": "fetch", "arguments": {"url": f"http:{slashes}{chr(char)}{host}/"}}), httpx_mock)


def test_a_character_the_table_refuses_is_dropped(monkeypatch):
    """An older table refuses some of the characters that today's clients drop."""

    def refuse(char, **_):
        raise egress_guard.idna.IDNAError("not allowed")

    monkeypatch.setattr(egress_guard.idna, "uts46_remap", refuse)
    egress_guard._map_character.cache_clear()
    try:
        assert egress_guard._client_name("\u180e127.0.0.1") == ("127.0.0.1", "127.0.0.1")
    finally:
        egress_guard._map_character.cache_clear()


def test_the_siblings_and_the_other_methods_are_covered(httpx_mock, role):
    role["allowed_tools"] = ["*"]
    bad = "http://_x.internal/"
    _refused(_send({"name": "fetch", "arguments": {}, "_meta": {"a": [{"b": bad}]}}), httpx_mock)
    _refused(_send({"uri": bad}, "resources/read"), httpx_mock)
    _refused(_send({"cursor": bad}, "tools/list"), httpx_mock)


def test_a_line_break_in_the_scheme_of_a_whole_value(httpx_mock):
    _refused(_send({"name": "fetch", "arguments": {"url": "http:\n//_x.internal/"}}), httpx_mock)


@pytest.mark.asyncio
@pytest.mark.parametrize("text", ["https://stra\u00dfe.test/x", "see https://stra\u00dfe.test/x now", "http://a.test \"@stra\u00dfe.test/x"])
async def test_the_name_a_client_looks_up_is_checked_next_to_the_one_python_looks_up(text):
    """Python looks up `strasse.test` for this host, a WHATWG client `xn--strae-oqa.test`."""
    seen = []

    async def resolve(host):
        seen.append(host)
        return ["10.0.0.7"] if host.startswith("xn--") else [PUBLIC]

    with pytest.raises(EgressPolicyViolationError, match="ip_in_denied_cidr"):
        await scan_arguments({"q": text}, None, resolver=resolve)
    assert seen[-2:] == ["stra\u00dfe.test", "xn--strae-oqa.test"]


@pytest.mark.asyncio
async def test_a_name_that_every_client_reads_alike_is_looked_up_once():
    seen = []

    async def resolve(host):
        seen.append(host)
        return [PUBLIC]

    await scan_arguments({"q": "https://m\u00fcnchen.example/x"}, None, resolver=resolve)
    assert seen == ["m\u00fcnchen.example"]


@pytest.mark.asyncio
async def test_an_allowlist_may_hold_the_name_as_it_is_written():
    policy = {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": ["stra\u00dfe.example"]}
    await scan_arguments({"q": "https://stra\u00dfe.example/x"}, policy, resolver=_resolve)


@pytest.mark.parametrize("url", ["http://_x.evil.example/", "http:\u24d4vil.example/", "http://_x[1-2].evil.example/", "http://{evil.example,allowed.example}/", "http://{1.1.1.1}/", "http:\u180e1.1.1.1/", "http://-x.nowhere/"])
def test_the_allowlist_applies(httpx_mock, role, url):
    role.update(ALLOWLIST)
    _refused(_send({"name": "fetch", "arguments": {"url": url}}), httpx_mock)


ORDINARY = [
    "https://{host}/x", "https://{0}:{1}/x", "https://{0}.{1}.{2}.{3}/", "https://{self.host}/x", "https://{{ host }}/x", "https://{}/x",
    "https://${HOST}/db", "https://$HOST/path", "https://__HOST__/x", "https://_/", "curl http://-flag", "https://*.nowhere/",
    "http:{port:80,host:a.internal}", "\u652f\u6301http:\u3001https:\uff09", "https:\u201cquoted\u201d", "https:) fine", "re.match(r'https://([^/]+)/', u)",
    "https://m\u00fcnchen.example/x", "https://_x.allowed.example/", "https://{www,api}.allowed.example/",
]


@pytest.mark.parametrize("allowlist", [False, True])
@pytest.mark.parametrize("text", ORDINARY)
def test_a_template_and_ordinary_text_are_forwarded(httpx_mock, role, text, allowlist):
    if allowlist:
        role.update(ALLOWLIST)
    assert _forwarded(httpx_mock, {"q": f"{text} and more"})["q"].startswith(text[:9])


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [TimeoutError(), OSError("server failure"), socket.gaierror(socket.EAI_AGAIN, "again"), []])
async def test_only_a_name_that_does_not_exist_passes(answer):
    async def resolve(host):
        if isinstance(answer, Exception):
            raise answer
        return answer

    with pytest.raises(EgressPolicyViolationError, match="dns_resolution"):
        await scan_arguments({"q": "https://_x.nowhere/"}, None, resolver=resolve)


@pytest.mark.asyncio
async def test_each_added_host_is_looked_up_once():
    seen = []

    async def resolve(host):
        seen.append(host)
        return [PUBLIC]

    params = {"a": ["http://_x.example/1 http://_x.example/2", "http://_x.example:80/", "http://_y.example"]}
    checked = await scan_arguments(params, None, resolver=resolve)
    await scan_arguments(params, None, resolver=resolve, checked=checked)
    assert seen == ["_x.example", "_y.example"]


@pytest.mark.asyncio
async def test_what_the_first_check_let_pass_does_not_cover_another_reading_in_the_second():
    """The copy that is forwarded is checked against what was checked for the original."""
    checked = await scan_arguments({"q": "https://_x.example/ https://_a.nowhere/"}, None, resolver=_resolve)
    with pytest.raises(EgressPolicyViolationError, match="ip_in_denied_cidr"):
        await scan_arguments({"q": "https://_x.internal/"}, None, resolver=_resolve, checked=checked)
    with pytest.raises(EgressPolicyViolationError, match="dns_resolution_failed"):
        await scan_arguments({"q": 'https://x "@_a.nowhere/'}, None, resolver=_resolve, checked=checked)


@pytest.mark.asyncio
@pytest.mark.parametrize("text", ["https://__USER__:pw@allowed.example/x", "git clone https://_tok.en@allowed.example/x now"])
async def test_a_user_name_is_not_taken_for_a_host(text):
    await scan_arguments({"q": text}, ALLOWLIST, resolver=_resolve)


@pytest.mark.asyncio
async def test_the_number_of_added_lookups_in_one_call_is_bounded():
    def call(first, last, checked=()):
        urls = [f"https://_x{i}.nowhere/ https://_x{i}.nowhere/again" for i in range(first, last)]
        return scan_arguments(urls, None, resolver=_resolve, checked=checked)

    checked = await call(0, 32)
    await call(0, 32, checked)
    for start, end, before in ((0, 33, ()), (32, 33, checked)):
        with pytest.raises(EgressPolicyViolationError, match="too_many_hosts"):
            await call(start, end, before)
    with pytest.raises(EgressPolicyViolationError, match="too_many_hosts"):
        egress_guard.find_urls([f"https://_x{i}.nowhere/" for i in range(33)])


@pytest.mark.asyncio
async def test_the_name_a_client_maps_counts_towards_the_same_bound():
    urls = [f"https://stra\u00dfe{i}.example/" for i in range(33)]
    await scan_arguments(urls[:32], None, resolver=_resolve_public)
    with pytest.raises(EgressPolicyViolationError, match="too_many_hosts"):
        await scan_arguments(urls, None, resolver=_resolve_public)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("fits", "too_many"),
    [
        ("http://{%s}/" % ",".join("a" * 100), "http://{%s}/" % ",".join("a" * 101)),
        ("http://_[1-100]/", "http://_[1-101]/"),
        ("http://{a,b}[1-50]/", "http://{a,b}[1-51]/"),
        ("http://{a,%s}/" % ("b" * 249), "http://{a,%s}/" % ("b" * 250)),
        (" ".join(f"http://_{i}[1-100]!" for i in range(10)), " ".join(f"http://_{i}[1-100]!" for i in range(10)) + " http://{a,b}"),
        (" ".join(f"http://{{a{i}}}" for i in range(1000)), " ".join(f"http://{{a{i}}}" for i in range(1001))),
        (["http://{a,b}/x"] * 2000, "http://_[1-9][9-1][0-999999999]"),
    ],
)
async def test_the_number_of_hosts_from_curl_patterns_is_bounded(fits, too_many):
    """Counted before anything is built: a pattern, all patterns of a call, and a pattern longer than a host."""
    await scan_arguments(fits, None, resolver=_resolve)
    with pytest.raises(EgressPolicyViolationError, match="too_many_hosts"):
        await scan_arguments(too_many, None, resolver=_resolve)


@pytest.mark.parametrize("text", ["http://_[0-999999999]/", "http://_[0-99999999][9-1]/", "http://{%s}%s/" % (",".join("a" * 100), "b" * 2_000_000)], ids=["range", "reversed", "long"])
def test_a_large_pattern_is_not_built(text):
    tracemalloc.start()
    try:
        with pytest.raises(EgressPolicyViolationError, match="too_many_hosts"):
            egress_guard.find_urls(text)
        assert tracemalloc.get_traced_memory()[1] < 8_000_000 + 4 * len(text)
    finally:
        tracemalloc.stop()


def test_a_range_keeps_its_leading_zeros():
    assert list(egress_guard._AddedHosts()._expand("{x,y}[08-10][a-b]")[1])[:5] == ["x08a", "x08b", "x09a", "x09b", "x10a"]


@pytest.mark.asyncio
async def test_one_host_in_braces_is_read_at_any_length():
    with pytest.raises(EgressPolicyViolationError, match="ip_in_denied_cidr"):
        await scan_arguments("http://{" + "\u00ad" * 5000 + "127.0.0.1}/", None, resolver=_resolve)


@pytest.mark.asyncio
async def test_prose_between_two_braces_is_no_list_of_hosts():
    await scan_arguments("https://{ and then, some more words, 127.0.0.1 or so }", ALLOWLIST, resolver=_resolve)


def test_a_mapped_name_is_composed():
    assert egress_guard._client_name("mu\u0308nchen\u3002example") == ("xn--mnchen-3ya.example", "m\u00fcnchen.example")


TEMPLATES = [
    "https://__HOST__/x", "https://_/", "http://-flag", "https://{host}/x", "https://{0}:{1}/x", 'f"https://{env.host}/api"', "https://{request.host}/x",
    "https://{self.host}/x", "https://{bucket}.s3.amazonaws.com/key", "https://{sub}.{domain.name}/", "http:{www.internal,x:1}", "https:\u201cquoted\u201d", "http:\u24dbost/",
    "https://{a.example,b.example}/", "https://_db[1-3].example/", "https://{www,api}:{80,81}/",
]


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [["10.0.0.7"], [PUBLIC], TimeoutError(), OSError("server failure")])
@pytest.mark.parametrize("text", TEMPLATES)
async def test_a_template_is_forwarded_without_a_lookup_whatever_the_resolver_says(text, answer):
    seen = []

    async def resolve(host):
        seen.append(host)
        if isinstance(answer, Exception):
            raise answer
        return answer

    await scan_arguments({"q": text}, None, resolver=resolve)
    if "example" not in text:  # a list or a range of names is held against the allowlist
        await scan_arguments({"q": text}, ALLOWLIST, resolver=resolve)
    assert seen == []


@pytest.mark.asyncio
async def test_the_error_does_not_quote_a_name():
    with pytest.raises(EgressPolicyViolationError) as caught:
        await scan_arguments({"q": "http://_jane.internal/"}, None, resolver=_resolve)
    assert (caught.value.url, caught.value.host) == ("", "")


@pytest.mark.asyncio
@pytest.mark.parametrize("part", ["http:_", "http:/_a", "http://{", "http://{a", "http:/{http:/_}", "http:/_[", "{a}", "a,", "\u24db", "http:/_a@", "http:\u24db", "http://_\u24db ", "http://{a,b} ", "http://_\u24db! "])
async def test_the_cost_grows_with_the_length_only(part):
    def seconds(size):
        text = "http://{" + part * (size // len(part)) + "}"
        start = time.perf_counter()
        try:
            egress_guard.find_urls(text)
        except EgressPolicyViolationError:
            pass
        return time.perf_counter() - start

    small, large = (min(seconds(size) for _ in range(3)) for size in (50_000, 400_000))
    assert large < max(0.05, small * 24)
