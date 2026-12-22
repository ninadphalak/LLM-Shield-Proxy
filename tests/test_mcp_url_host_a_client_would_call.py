"""The URL check on /v1/mcp reads the host an HTTP client would call.

Clients take white space, quotes, `<` and `>` as part of the user name in a URL and call the
host after the last `@`. HTTP in; the MCP server is pytest-httpx. No network is used.
"""

from __future__ import annotations

import json
import socket
import time

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security import egress_guard
from llm_shield_proxy.security.egress_guard import EgressPolicyViolationError, scan_arguments
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

client = TestClient(app, raise_server_exceptions=False)
KEY = "vk-url-host-dummy"
UPSTREAM = "http://93.184.216.34/mcp"
PUBLIC = "93.184.216.34"
META = "169.254.169.254"
NO_SUCH_NAME = socket.gaierror(socket.EAI_NONAME, "no such name")
SPACES = "\t\n\r\x0b\x0c\x1c\x1d\x1e\x1f \x85\xa0\u1680\u2003\u2028\u2029\u202f\u205f\u3000"


@pytest.fixture
def role():
    """The role of the calling key; a test may add to it."""
    return {"allowed_tools": ["fetch"]}


@pytest.fixture
def lookups(monkeypatch):
    """Every name looked up. `*.internal` is private, `*.invalid` does not exist."""
    seen: list = []

    async def resolve(host):
        seen.append(host)
        host = host if host.isascii() else host.encode("idna").decode()  # as getaddrinfo does
        if host == META:
            return [META]
        if host.endswith(".invalid"):
            raise NO_SUCH_NAME
        if host == "localhost" or host.rstrip(".").endswith(".internal"):
            return ["10.0.0.7"]
        return [PUBLIC]

    monkeypatch.setattr(egress_guard, "_default_resolve", resolve)
    return seen


@pytest.fixture(autouse=True)
def _gateway(monkeypatch, role, lookups):
    class Role(BasePolicyResolver):
        async def resolve_policy(self, virtual_key):
            return role

    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    monkeypatch.delenv("UPSTREAM_MCP_BASE_URL", raising=False)
    app.dependency_overrides[get_mcp_policy_resolver] = Role
    yield
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _send(params, method="tools/call", upstream=UPSTREAM):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return client.post("/v1/mcp", headers={"X-Shield-Virtual-Key": KEY, "X-Shield-Upstream-URL": upstream}, json=body)


def _call(arguments, **params):
    return _send({"name": "fetch", "arguments": arguments, **params})


def _refused(response, httpx_mock):
    assert response.json()["error"]["code"] == -32003, response.text
    assert response.json()["error"]["message"].startswith("SSRF Policy Violation")
    assert httpx_mock.get_requests() == [], "the refused call was forwarded"


def _forwarded(httpx_mock, arguments):
    httpx_mock.add_response(url=UPSTREAM, json={"jsonrpc": "2.0", "id": 1, "result": {}})
    assert "result" in _call(arguments).json()
    return json.loads(httpx_mock.get_requests()[-1].content)["params"]["arguments"]


# --- a forbidden host behind the `@` ----------------------------------------------------


@pytest.mark.parametrize("sign", [*SPACES, *"\"'<>`{|^", "\0", "\u200b", "%40", "@x", "<@x", "<%40", "<\\", '" <'])
def test_the_host_after_the_at_sign_is_checked(httpx_mock, sign):
    _refused(_call({"url": f"http://{PUBLIC}{sign}@{META}/latest"}), httpx_mock)
    _refused(_call({"url": f"see http://{PUBLIC}{sign}@{META}/latest"}), httpx_mock)


@pytest.mark.parametrize("user", ["_", "-", ")", "$", "*", "<", '"', " ", "", ":)"])
def test_a_user_name_that_starts_with_a_sign_is_read(httpx_mock, user):
    _refused(_call({"url": f"http://{user}@{META}/latest"}), httpx_mock)


@pytest.mark.parametrize(
    "target",
    [
        "[::1]", "[::1]:8080", "[fec0::1]", "[::ffff:169.254.169.254]", "127.0.0.1:8080", "127.1", "0x7f.1",
        "0177.0.0.1", "2130706433", "0", "0.0.0.0", "0x000000000000000000007f000001",
        "localhost:6379", "metadata.google.internal", "metadata.google.internal.", "METADATA.Google.Internal",
        "169\uff0e254\uff0e169\uff0e254", "169\u3002254\u3002169\u3002254", "169\uff61254\uff61169\uff61254",
        "\uff11\uff16\uff19.254.169.254", "169%2e254%2e169%2e254", "169%EF%BC%8E254.169.254",
        "169.254.169.2\u00ad54", "169.254.169.2\u200b54", "169.254.169.2\ufe0f54", "unknown.invalid",
        "name\".evil.internal", "[x.evil.internal", f"x@{META}", f" {META}", f"{META} ", f"{META} trailing words",
    ],
)
def test_every_spelling_of_a_forbidden_target_is_refused(httpx_mock, target):
    _refused(_call({"url": f"see http://{PUBLIC}<@{target}/admin"}), httpx_mock)
    _refused(_call({"url": f"http://{PUBLIC} x@{target}/admin"}), httpx_mock)


@pytest.mark.parametrize("scheme", ["hTTp://", "HTTPS://", "https:443 ", "http:443<", "https:)", "http:/", "http:"])
def test_every_spelling_of_the_scheme_is_read(httpx_mock, scheme):
    _refused(_call({"url": f"{scheme}x<@{META}/"}), httpx_mock)


BAD = f"http://{PUBLIC}<@{META}/latest"


@pytest.mark.parametrize(
    "params",
    [
        {"arguments": {BAD: 1}},
        {"arguments": {"a": [{"b": {f"see {BAD} here": {}}}]}},
        {"arguments": {"a": [[f'http://{PUBLIC}"@127.0.0.1:8080/admin']]}},
        {"_meta": {"callback": BAD}},
        {"_meta": {BAD: None}},
    ],
)
def test_keys_values_and_siblings_are_read_alike(httpx_mock, params):
    _refused(_send({"name": "fetch", "arguments": {}, **params}), httpx_mock)


def test_the_other_methods_are_covered(httpx_mock, role):
    role["allowed_resources"] = ["*"]
    _refused(_send({"uri": BAD}, method="resources/read"), httpx_mock)
    _refused(_send({"cursor": BAD}, method="tools/list"), httpx_mock)


@pytest.mark.parametrize(
    "text",
    [
        f"url: http://{PUBLIC} x@{META}\nnote: mail bob@example.com",
        f'{{"url":"http://{PUBLIC}<@{META}","to":"bob@example.com"}}',
        f"fetch http://{PUBLIC}'@{META} and mail bob@example.com",
        f"(http://{PUBLIC} x@{META})",
        f"\u201chttp://{PUBLIC} x@{META}\u201d",
        f"http://{PUBLIC}<@{META}\\@{PUBLIC}/",
        f"http://{PUBLIC}<\\@{META}/",
        f"[a](<http://{PUBLIC} x@{META}/>)",
        f"http://{PUBLIC} x@{META}...",
        f"https:443 https:443 x@{META}/",
        f"see http://{PUBLIC}\nx\\@{META}",
        "\ufeff " + BAD,
        "see http://ok.example then root@localhost",
        "see http://ok.example x@metadata.google.internal",
        "see http://ok.example x@[::1]:80 now",
        "see http://ok.example x@0x7f.0.0.01",
        "see http://ok.example x@127%2e0.0.1",
        "see http://ok.example x@%31%32%37.0.0.1",
        "see http://ok.example x@1\u00ad27.0.0.1",
        f'"http://ok.example"\nx\\@{META}',
    ],
)
def test_a_url_inside_longer_text_is_read_to_every_place_a_reader_may_stop(httpx_mock, text):
    _refused(_call({"q": text}), httpx_mock)


def test_padding_does_not_move_the_host_out_of_view(httpx_mock):
    _refused(_call({"url": f"http://{PUBLIC}<{'a ' * 100_000}@{META}/"}), httpx_mock)


@pytest.mark.asyncio
@pytest.mark.parametrize("text", ["http:\u200bx.example/", "see http://ok.example x@1\u00ad27.0.0.1", "see http://ok.example<@1\u00ad27.1/"])
async def test_the_check_itself_drops_invisible_characters(text):
    async def resolve(host):
        return [PUBLIC]

    with pytest.raises(EgressPolicyViolationError):
        await scan_arguments(text, resolver=resolve)


def test_blanks_and_invisible_characters_before_the_host_or_the_url_are_dropped(httpx_mock):
    _refused(_call({"url": f"http://\u00ad{META}/"}), httpx_mock)
    _refused(_call({"url": f"http://\u200b\ufeff{META}/"}), httpx_mock)
    _refused(_call({"url": f"\u00a0http://{PUBLIC}<\n@{META}/"}), httpx_mock)
    _refused(_call({"url": f"\u00a0ht\ntp://{META}/"}), httpx_mock)


def test_the_role_rules_apply_to_the_host_after_the_at_sign(httpx_mock, role):
    role["additional_denied_cidrs"] = ["93.184.0.0/16"]
    _refused(_send({"name": "fetch", "arguments": {"u": "http://8.8.8.8<@93.184.216.34/"}}, upstream="http://8.8.4.4/mcp"), httpx_mock)
    _refused(_send({"name": "fetch", "arguments": {"u": "see http://8.8.8.8 x@93.184.216.34"}}, upstream="http://8.8.4.4/mcp"), httpx_mock)
    del role["additional_denied_cidrs"]
    role.update(egress_mode="ALLOWLIST_ONLY", allowed_domains=["ok.example", PUBLIC])
    _refused(_call({"u": "http://ok.example<@other.example/"}), httpx_mock)
    _refused(_call({"u": "http://ok.example x@other.example/"}), httpx_mock)
    _refused(_call({"u": 'http://ok.example<@".other.example/'}), httpx_mock)
    _refused(_call({"u": "http://ok.example<@other.example:443/"}), httpx_mock)
    _refused(_call({"u": "\u00a0http://ok.example x@other.example/"}), httpx_mock)


@pytest.mark.parametrize(
    "text",
    [
        ">http://ok.example<@other.example/", "<b>http://ok.example<b@other.example/", '"http://ok.example"@other.example/x',
        "curl 'http://ok.example'@other.example/x", "see http://ok.example<@other.example/ now",
        "see http://ok.example<@other.example:443/ now", "see http://ok.example<@other.example\\@ok.example/ now",
        '{"url":"http://ok.example<@other.example","n":1}', "[a](http://ok.example<@other.example/)",
    ],
)
def test_inside_longer_text_every_rule_applies_when_no_blank_stands_before_the_at_sign(httpx_mock, role, text):
    role.update(egress_mode="ALLOWLIST_ONLY", allowed_domains=["ok.example", PUBLIC])
    _refused(_call({"q": text}), httpx_mock)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["slow.example", '".slow.example'])
@pytest.mark.parametrize("answer", [TimeoutError(), OSError("server failure"), socket.gaierror(socket.EAI_AGAIN, "x"), None])
@pytest.mark.parametrize("text", ["http://ok.example x@{}/", ">http://ok.example<@{}/", "see http://ok.example<@{}/ now"])
async def test_a_lookup_without_an_answer_refuses_the_call(name, answer, text):
    async def resolve(host):
        if host == "ok.example":
            return [PUBLIC]
        if answer is None:
            return []
        raise answer

    with pytest.raises(EgressPolicyViolationError) as refused:
        await scan_arguments({"q": text.format(name)}, resolver=resolve)
    assert refused.value.reason.startswith("dns_resolution_")


@pytest.mark.asyncio
async def test_a_name_after_a_blank_in_longer_text_is_never_looked_up():
    seen: list = []

    async def resolve(host):
        seen.append(host)
        return ["10.0.0.7"] if host != "ok.example" else [PUBLIC]

    text = "".join(f"see http://ok.example x@b{n}.internal " for n in range(500))
    await scan_arguments({"q": text, "r": "a\n\"http://ok.example\", \"hr@corp.internal\""}, resolver=resolve)
    assert set(seen) == {"ok.example"}


@pytest.mark.asyncio
async def test_a_host_the_copy_holds_in_a_stricter_place_is_checked_again():
    async def resolve(host):
        return [PUBLIC]

    policy = {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": ["ok.example"]}
    checked = await scan_arguments("see http://ok.example y@8.8.8.8", policy, resolver=resolve)
    with pytest.raises(EgressPolicyViolationError):
        await scan_arguments("see http://ok.example<@8.8.8.8/", policy, resolver=resolve, checked=checked)


def test_a_host_that_only_the_forwarded_copy_holds_is_checked(httpx_mock, monkeypatch):
    """The scan replaces an e-mail address, so the host after the `@` can be a new one."""
    sent: list = []

    async def resolve(host):
        sent.append(host)
        return [PUBLIC] if host in ("ok.example", "corp-mail.com") else ["10.0.0.7"]

    monkeypatch.setattr(egress_guard, "_default_resolve", resolve)
    _refused(_call({"u": "http://ok.example <bob@corp-mail.com"}), httpx_mock)
    assert sent[:2] == ["ok.example", "corp-mail.com"] and len(sent) == 3


def test_the_record_does_not_quote_a_name_from_the_text(httpx_mock, monkeypatch):
    records: list = []
    monkeypatch.setattr(
        "llm_shield_proxy.observability.audit.AuditLogger._enqueue_log", lambda _severity, entry: records.append(entry)
    )
    _refused(_call({"q": "http://ok.example ask @jane.planted.internal"}), httpx_mock)
    (details,) = [r["details"] for r in records if r.get("event_type") == "mcp_egress_policy_violation" or "resolved_ip" in r.get("details", {})]
    assert details["resolved_ip"] == "10.0.0.7" and details["matched_rule"] == "10.0.0.0/8"
    assert "planted" not in json.dumps(records, default=str)


# --- the server addresses a client sends --------------------------------------------------


@pytest.mark.parametrize("sign", ["<", '"', " ", "_"])
def test_the_mcp_server_address_is_read_the_same_way(httpx_mock, sign):
    response = _send({"name": "fetch", "arguments": {}}, upstream=f"http://{PUBLIC}{sign}@{META}/mcp")
    assert response.json()["error"]["code"] == -32003
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("header", ["X-Upstream-Base-Url", "X-Shield-Fallback-Url"])
@pytest.mark.parametrize("sign", ["<", '"', " ", "_", "<\\"])
def test_a_client_base_url_is_refused(httpx_mock, monkeypatch, header, sign):
    for name in ("ENABLE_OPEN_BYOK_PASSTHROUGH", "ALLOW_CLIENT_UPSTREAM_OVERRIDE", "ENABLE_RETRY_FAILOVER"):
        monkeypatch.setattr(settings, name, True)
    response = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-proj-mock-key", header: f"http://{PUBLIC}{sign}@{META}/v1"},
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert response.status_code in (400, 403)
    assert httpx_mock.get_requests() == []
    assert main._parse_client_base_url(f"http://{PUBLIC}{sign}@{META}/v1").hostname == META


# --- ordinary text -----------------------------------------------------------------------


ORDINARY = [
    "see http://example.com and mail bob at the desk",
    "see http://example.com cc @oncall please",
    "docs at https://example.com then npm i left-pad@0.5.1 react@18.2.0 on node@20",
    "npm config set registry https://example.com && npm i -g npm@10.8.2 or npm@10.8",
    '{"homepage":"https://example.com","packageManager":"pnpm@10.4.1"}',
    "see https://example.com cc @[bob]",
    "http://example.com:80 needs node@20",
    "listen on https:443 cc @oncall",
    'const u = "https://" + host; send(u, "@all")',
    "`https://${user}:${pass}@${host}:${port}/db`",
    "https://${USER}:${PASS}@${HOST}.example.org/db",
    "https://*.example.com/ and https://${HOST}.example.com/",
    "http://<host>:<port>/",
    "the scheme is https:) @all",
    '"http://example.com".length',
    "see http://example.com's home page",
    "http://example.com's page",
    'http://example.com" target="x"',
    "http://example.com> quoted / text",
    "curl http://-flag https://$HOST/path https://$(hostname)/x https://{host}:{port}/",
    "re.match(r'https://([^/]+)/', u) or r'https://(www\\.)?example\\.com'",
    json.dumps("curl https://$HOST/x\nnext https://$HOST\n"),
    "it starts with https://... or (https://) or https://\u2026",
    "http://<host>.example.com/",
    "http://example.com/it's",
    '{"url":"http://example.com","tag":"@team"}',
    "<a href='http://example.com'>@team</a>",
]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_is_forwarded_unchanged(httpx_mock, monkeypatch, text):
    async def resolve(host):
        if host != "example.com":
            raise NO_SUCH_NAME
        return [PUBLIC]

    monkeypatch.setattr(egress_guard, "_default_resolve", resolve)
    assert _forwarded(httpx_mock, {"q": text}) == {"q": text}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "text",
    [
        "see http://example.com and mail bob@corp-mail.com",
        "see http://example.com and mail bob@corp-mail.com please.",
        '{"url":"http://example.com","email":"bob@corp-mail.com"}',
        "<http://example.com> <bob@corp-mail.com>",
        "https://$TOKEN@example.com/x.git",
    ],
)
@pytest.mark.parametrize("mode", ["DEFAULT_BLOCK", "ALLOWLIST_ONLY"])
@pytest.mark.parametrize("mail_domain_resolves", [True, False])
async def test_prose_with_a_url_and_a_mail_address_passes(text, mode, mail_domain_resolves):
    async def resolve(host):
        if host != "example.com" and not mail_domain_resolves:
            raise TimeoutError
        return [PUBLIC]

    await scan_arguments({"q": text}, {"egress_mode": mode, "allowed_domains": ["example.com"]}, resolver=resolve)


@pytest.mark.asyncio
async def test_a_url_with_a_user_is_looked_up_once():
    seen: list = []

    async def resolve(host):
        seen.append(host)
        return [PUBLIC]

    await scan_arguments({"u": "https://user@docs.example.com/x"}, resolver=resolve)
    await scan_arguments({"u": "https://user@docs.example.com is up"}, resolver=resolve)
    assert seen == ["docs.example.com"] * 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "part",
    ["http://a.example<x ", "https:443 ", "http:a ", "https:)", "http://_ ", "https:443<", "https:443>", "http:\\\\a ",
     "https:443\n", "x@", '"https:443', "@https:443 ", "http://a.example<@8.8.8.8 ", "http://a.example x@8.8.8.8 "],
)
@pytest.mark.parametrize("tail", ["", " x@8.8.8.8", "x@8.8.8.8/"])
async def test_the_cost_grows_with_the_length_only(part, tail):
    def cost(count):
        text = "see " + part * count + tail
        best = 9.0
        for _ in range(3):
            start = time.perf_counter()
            egress_guard._find_destinations(text)
            best = min(best, time.perf_counter() - start)
        return best

    small, large = cost(2_000), cost(16_000)
    assert large < 0.05 or large < small * 24, (small, large)  # 8 times the text; 64 would be quadratic


def test_the_loose_ipv4_reader():
    for text, expected in {
        "127.1": "127.0.0.1", "0x7f.1": "127.0.0.1", "017700000001": "127.0.0.1", "0x7f000001.": "127.0.0.1",
        "10.2.3": "10.2.0.3", "0": "0.0.0.0", "0x": "0.0.0.0", "4294967295": "255.255.255.255",
        "4294967296": None, "256.1": None, "1.2.3.4.5": None, "08": None, "a.b": None, "": None, "1..2": None,
        "9" * 6000: None,
    }.items():
        found = egress_guard._loose_ipv4(text)
        assert (str(found) if found else None) == expected, text[:20]


@pytest.mark.asyncio
async def test_an_unusable_policy_is_refused_for_such_a_host():
    with pytest.raises(EgressPolicyViolationError):
        await scan_arguments({"u": "http://_@8.8.8.8/"}, {"additional_denied_cidrs": "nonsense"})


# --- a host that starts with a sign ------------------------------------------------------


@pytest.mark.parametrize("sign", [*"_-~!$&()*+,;=.`{|}^", "\u00ad", "\u200b", "\u2026", "\u20ac", "\u00e9"])
def test_a_host_that_starts_with_a_sign_is_checked(httpx_mock, monkeypatch, role, sign):
    url = f"http://{sign}x.evil.internal/"
    _refused(_call({"q": f"see {url} now"}), httpx_mock)
    _refused(_call({url: 1}), httpx_mock)
    role.update(egress_mode="ALLOWLIST_ONLY", allowed_domains=["ok.example", PUBLIC])
    _refused(_call({"q": f"see http://{sign}x.other.example/ now"}), httpx_mock)

    async def slow(host):
        raise TimeoutError

    del role["egress_mode"]
    monkeypatch.setattr(egress_guard, "_default_resolve", slow)
    _refused(_call({"q": f"see {url} now"}), httpx_mock)


def test_a_host_that_starts_with_a_sign_follows_the_allowlist(httpx_mock, role):
    role.update(egress_mode="ALLOWLIST_ONLY", allowed_domains=["*.ok.example", PUBLIC])
    text = "see http://_x.ok.example/a and http://*.ok.example, psql https://${USER}:${PASS}@${HOST}/db or https://$HOST:80/"
    assert _forwarded(httpx_mock, {"q": text}) == {"q": text}


@pytest.mark.parametrize("host", [f"{META}:80.", "[::1]:80.", "[::1].", "localhost:80,", "$x.evil.internal:80)", META])
def test_a_user_name_that_starts_with_a_sign_does_not_hide_the_host(httpx_mock, host):
    _refused(_call({"q": f"see http://$USER:$PASS@{host}"}), httpx_mock)


@pytest.mark.parametrize("url", ["http://$[x.ok.example/", "http://_x\\y/", "http://$x\\.y.ok.example/", "http:/_x.ok.example/"])
def test_a_host_that_starts_with_a_sign_and_cannot_be_read_is_refused(httpx_mock, url):
    _refused(_call({"q": f"see {url}"}), httpx_mock)


@pytest.mark.parametrize("sign", ['"', "'", "<", ">"])
@pytest.mark.parametrize("url", ["http://ok.example{}.evil.internal/", "\u00a0HTTPS://ok.example:80{}x/", "http:_x{}y.ok.example", "http://ok.example{}x.evil.internal\n", "http://ok.example{}x\\ y", "http://ok.example{}"])
def test_a_whole_value_with_a_quote_or_a_tag_after_the_host_is_refused(httpx_mock, sign, url):
    _refused(_call({"url": url.format(sign)}), httpx_mock)
    _refused(_call({url.format(sign): 1}), httpx_mock)


@pytest.mark.parametrize("sign", ['"', "'", "<", ">"])
def test_the_same_sign_is_ordinary_in_longer_text_and_in_a_path(httpx_mock, sign):
    arguments = {"q": f"see http://ok.example{sign} and", "url": f"http://ok.example/a{sign}b"}
    assert _forwarded(httpx_mock, arguments) == arguments


# --- Markdown links ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "names"),
    [
        ("[https://a.example](https://b.example)", ["a.example", "b.example"]),
        ("[https://a.example/x](https://b.example/x).", ["a.example", "b.example"]),
        ("**[docs](https://a.example)**, [HTTPS://b.example:8443](HTTPS://b.example:8443)", ["a.example", "b.example"]),
        ("see [https://a.example] or (https://b.example).", ["a.example", "b.example"]),
    ],
)
def test_an_ordinary_markdown_link_is_forwarded(httpx_mock, lookups, text, names):
    assert _forwarded(httpx_mock, {"q": text}) == {"q": text}
    assert sorted(set(lookups)) == names


@pytest.mark.parametrize(
    "text",
    [
        f"[https://ok.example](http://{META}/x)", f"[http://{META}](https://ok.example)", f"[x](http://{META})",
        f"[https://ok.example/a](http://{META}/b)", f"[http://{PUBLIC}](http://{PUBLIC}<@{META}/)",
        f"[http://{PUBLIC}](http:@{META}/)", f"http://{PUBLIC}](http://x@{META}/", "(http://[::1])",
        f"(http://{PUBLIC}).evil.internal/", f"(http://{PUBLIC})@{META}/",
    ],
)
def test_both_urls_of_a_markdown_link_are_checked(httpx_mock, text):
    async def resolve(host):
        return ["10.0.0.7"] if host.endswith("internal") else [PUBLIC]

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(egress_guard, "_default_resolve", resolve)
        _refused(_call({"q": text}), httpx_mock)


@pytest.mark.parametrize("url", ["http://[x", "http://[x]/", "http://a]b/", "http://a\uff0fb.example/"])
def test_a_url_that_cannot_be_read_is_an_ordinary_refusal(httpx_mock, url):
    response = _call({"q": url})
    assert response.status_code == 200
    _refused(response, httpx_mock)
    if url.isascii():  # a header value
        response = _send({"name": "fetch", "arguments": {}}, upstream=url)
        assert response.json()["error"]["code"] == -32003
