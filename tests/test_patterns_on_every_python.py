"""The proxy decides the same on every Python version it supports.

The job `lowest-python` in CI runs this file on the lowest one. A possessive repeat of a group,
`(?:...)*+`, does not match the same on every version; `[a-z]++` and `(?>...)` do. The URL check
decides itself which URL is malformed. Only the package's own patterns are read here, not those of
its dependencies.
"""

from __future__ import annotations

import ast
import json
import os
import re
import socket
import subprocess
import sys
import tracemalloc
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security import egress_guard
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "llm_shield_proxy"
client = TestClient(app, raise_server_exceptions=False)
KEY = "vk-patterns-dummy"
UPSTREAM = "http://93.184.216.34/mcp"

# --- No pattern of the package holds a possessive repeat of a group ---

# Prints the patterns that the package's own files compile when each of them is imported, in a fresh
# process, so the result does not depend on the other tests. A pattern of a dependency is not listed.
_COLLECT = """
import importlib, json, pathlib, re, sys
from re import _compiler
root = pathlib.Path(sys.argv[1]).resolve()
found, compile_pattern = set(), _compiler.compile
def ours(name):
    return pathlib.Path(name).resolve().is_relative_to(root)
def record(pattern, flags=0):
    frame = sys._getframe(1)
    while frame.f_globals.get("__name__") in ("re", "functools"):
        frame = frame.f_back
    if ours(frame.f_code.co_filename):
        found.add((pattern if isinstance(pattern, str) else pattern.decode("latin-1"), int(flags) & ~re.UNICODE))
    return compile_pattern(pattern, flags)
_compiler.compile = record
for path in sorted(root.rglob("*.py")):
    if path.stem != "__main__":
        importlib.import_module(".".join(path.relative_to(root.parent).with_suffix("").parts).removesuffix(".__init__"))
from starlette.convertors import CONVERTOR_TYPES  # compiled by starlette, written by us
found.update((c.regex, 0) for c in CONVERTOR_TYPES.values() if type(c).__module__.startswith("llm_shield_proxy."))
print("\\n" + json.dumps(sorted(found)))
"""


def _possessive_groups(pattern: str, flags: int = 0) -> list:
    """The possessive repeats in `pattern` whose body is more than one character class."""
    from re import _compiler, _constants, _parser

    found = []

    def walk(node) -> None:
        if isinstance(node, _parser.SubPattern):
            node = node.data
        if isinstance(node, (list, tuple)):
            if len(node) == 2 and node[0] is _constants.POSSESSIVE_REPEAT and not _compiler._simple(node[1][2]):
                found.append(node[1])
            for item in node:
                walk(item)

    walk(_parser.parse(pattern, flags))
    return found


def _text(node: ast.AST) -> str:
    """The pattern an expression writes, with a group in place of each part that is no text."""
    if isinstance(node, ast.JoinedStr):
        return "".join(map(_text, node.values))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _text(node.left) + _text(node.right)
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value if isinstance(node.value, str) else node.value.decode("latin-1")
    return "(?:xx)"


def _written_in_calls(source: str) -> set:
    """The first argument of each call of `re`, whatever name it has there: a pattern in a function is not
    compiled on import. Each is read with and without re.VERBOSE."""
    tree = ast.parse(source)
    modules, functions = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {name.asname or name.name for name in node.names if name.name == "re"}
        elif isinstance(node, ast.ImportFrom) and node.module == "re":
            functions |= {name.asname or name.name for name in node.names}
    found = set()
    for call in ast.walk(tree):
        if isinstance(call, ast.Call) and (
            isinstance(call.func, ast.Attribute) and ast.unparse(call.func.value) in modules or isinstance(call.func, ast.Name) and call.func.id in functions
        ):
            for node in [*call.args[:1], *(word.value for word in call.keywords if word.arg == "pattern")]:
                found |= {(_text(node), 0), (_text(node), int(re.VERBOSE))}
    return found


def _offenders(patterns: set) -> list:
    found = []
    for pattern, flags in sorted(patterns):
        try:
            if _possessive_groups(pattern, flags):
                found.append(pattern)
        except re.error:  # a part that is no text left something `re` cannot read
            pass
    return found


@pytest.mark.parametrize("pattern, count", [
    (r"(?:ab?c)*+", 1), (r"(?:a|[^b])++", 1), (r"(?=(?:ab){1,3}+)x", 1), (r"(?:(?:ab)?+c|d)*", 1),
    (r"[a-c]++", 0), (r"(?:[a-c])*+", 0), (r"(?>(?:ab?c)*)", 0), (r"\)*+", 0), (r"[()*+]", 0),
])  # fmt: skip
def test_the_check_sees_a_possessive_group(pattern, count):
    assert len(_possessive_groups(pattern)) == count


def test_no_pattern_holds_a_possessive_repeat_of_a_group():
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT), str(ROOT / "pii-leak-benchmark")]), "PYTHONIOENCODING": "utf-8"}
    done = subprocess.run([sys.executable, "-c", _COLLECT, str(PACKAGE)], capture_output=True, encoding="utf-8", env=environment, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    patterns = {tuple(item) for item in json.loads(done.stdout.splitlines()[-1])}
    assert (egress_guard._UNFOUND_HOST.pattern, int(re.VERBOSE)) in patterns, "the patterns were not collected"
    assert any("v1/++guard" in pattern for pattern, _ in patterns), "the path pattern was not collected"
    assert len(patterns) > 200
    for path in PACKAGE.rglob("*.py"):
        patterns |= _written_in_calls(path.read_text(encoding="utf-8"))
    assert _offenders(patterns) == [], "write (?>(?:...)*) instead: a possessive group differs between the supported Python versions"


@pytest.mark.parametrize("source", [
    'def f(t):\n    return re.sub(r"(?:ab?c)*+", "", t)', 'def f(t):\n    return re.match(r"(?:ab" + r"?c)*+", t)',
    'def f(t, x):\n    return re.match(rf"(?:{x}b?c)*+", t)', 'def f(t, x):\n    return re.match(x + "*+", t)',
    'def f(t):\n    return re.match(r"(?:ab?c) *+", t, re.X)', 'def f(t):\n    return re.match(pattern=r"(?:ab?c)*+", string=t)',
    'def f(t):\n    return re.match(rb"(?:ab?c)*+", t)', 'import re as r\ndef f(t):\n    return r.match(r"(?:ab?c)*+", t)',
    'from re import match as m\ndef f(t):\n    return m(r"(?:ab?c)*+", t)',
])  # fmt: skip
def test_the_check_reads_the_ways_to_write_a_call(source):
    assert _offenders(_written_in_calls("import re\n" + source))


# --- The two patterns that find a host for the URL check ---

# What follows `http:`: the slashes and the host as it is written, up to the first sign that is no part of it.
AUTHORITIES = [
    ("http://_a.internal/x", "_a.internal"), ("http://-a.internal", "-a.internal"), ("http://_a.internal:80/", "_a.internal"),
    ("http://_a.internal{", "_a.internal"), ("http://_a.internal{x", "_a.internal"), ("http://_a.internal{/id}", "_a.internal{/id}"),
    ("http://_a.internal{x/y", "_a.internal"), ("http://_a.internal[", "_a.internal"), ("http://_a.internal[1]", "_a.internal"),
    ("http://_a.internal[12-", "_a.internal"), ("http://_a.internal[a-", "_a.internal"), ("http://_a.internal[a-1]", "_a.internal"),
    ("http://_a.internal[note](x)", "_a.internal"), ("http://_a.internal[1-9][2", "_a.internal[1-9]"), ("http://_a.internal[1-9:2]", "_a.internal[1-9:2]"),
    ("http://{127.0.0.1}[", "{127.0.0.1}"), ("http://{a,b}.internal{c", "{a,b}.internal"), ("http://{a}{b}{", "{a}{b}"),
    ("http:{", ""), ("http://\u24d0.internal[1]", "\u24d0.internal"), ("http://_" + "{}" * 1200 + "{", "_" + "{}" * 1200),
]  # fmt: skip


@pytest.mark.parametrize("text, authority", AUTHORITIES)
def test_the_host_ends_at_the_same_place(text, authority):
    found = egress_guard._UNFOUND_HOST.search(text)
    assert found is not None
    assert found.group(2) == authority
    assert found.span(2)[1] == text.index(":") + 1 + len(found.group(1)) + len(authority)


@pytest.mark.parametrize("part", ["{}", "x{}", "[1-9]"])
def test_a_long_host_takes_little_memory(part):
    """A plain repeated group keeps about 200 bytes for each part: 26 MB for this text."""
    text = "http://_" + part * (200_000 // len(part))
    tracemalloc.start()
    try:
        found = egress_guard._UNFOUND_HOST.search(text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert found is not None and found.end(2) == len(text)
    assert peak < 2_000_000


@pytest.mark.parametrize("text, name", [
    ("_a.internal", "_a.internal"), ("a-b.c_d:80/x", "a-b.c_d"), ("m\u00fcnchen.example)", "m\u00fcnchen.example"), ("a.b\u3002c,", "a.b\u3002c"),
    ("[::1]:80/", "[::1]"), ("[fe80::1%eth0]", "[fe80::1%eth0]"), ("a.b", "a.b"), ("a.b[1", None), ("a.b c", None), ("a.b:80x", None), ("A.b", None), ("$a.b", None),
])  # fmt: skip
def test_the_name_ends_at_the_same_place(text, name):
    found = egress_guard._NAME.match(text)
    assert (found and found.group(1)) == name


def test_a_name_takes_the_same_characters():
    written = re.compile(r"[0-9a-z._\-]|[^\x00-\x7f\s]")
    for char in map(chr, [*range(0x3100), 0xFEFF, 0xFF0E, 0x1F600, 0x10FFFF]):
        found = egress_guard._NAME.match(char)
        assert (found is not None and found.group(1) == char) == (written.fullmatch(char) is not None), ascii(char)


# --- The same through the MCP route ---


async def _resolve(host):
    if host == "localhost" or host.endswith(".internal"):
        return ["10.0.0.7"]
    if host.endswith(".example"):
        return ["93.184.216.34"]
    raise socket.gaierror(socket.EAI_NONAME, "no such name")


@pytest.fixture
def role(monkeypatch):
    policy = {"allowed_tools": ["fetch"]}

    class Role(BasePolicyResolver):
        async def resolve_policy(self, virtual_key):
            return policy

    monkeypatch.setattr(egress_guard, "_default_resolve", _resolve)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    app.dependency_overrides[get_mcp_policy_resolver] = Role
    yield policy
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _call(url, text="see %s now"):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fetch", "arguments": {"q": text.replace("%s", url)}}}
    return client.post("/v1/mcp", headers={"X-Shield-Virtual-Key": KEY, "X-Shield-Upstream-URL": UPSTREAM}, json=body)


ENDS = ["/x", ":80/", "{", "{x", "[", "[1]", "[12-", "[note](x)"]


@pytest.mark.parametrize("end", ENDS)
@pytest.mark.parametrize("host", ["_a.internal", "\u24d0.internal", "{127.0.0.1}", "{localhost}"])
def test_a_denied_host_is_refused_whatever_follows_it(httpx_mock, role, host, end):
    if host.startswith("{") and end.startswith("{"):
        end = "/" + end
    response = _call(f"http://{host}{end}")
    assert response.json()["error"]["code"] == -32003, response.text
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("end", ENDS)
def test_an_allowlist_reads_the_same_host(httpx_mock, role, end):
    role.update(egress_mode="ALLOWLIST_ONLY", allowed_domains=["_a.allowed.example", "93.184.216.34"])
    assert _call(f"http://_a.other.example{end}").json()["error"]["code"] == -32003
    if not end.startswith("["):  # such a URL is refused as malformed
        httpx_mock.add_response(url=UPSTREAM, json={"jsonrpc": "2.0", "id": 1, "result": {}})
        assert "result" in _call(f"http://_a.allowed.example{end}").json()


# --- The URL check decides itself which URL is malformed ---

ADDRESS = "2606:4700::1111"  # public
MALFORMED = [
    "http://[x]/", "http://[public.example]/", "http://[93.184.216.34]/", "http://[]/", "http://[V1.x]/", "http://[v1]/",
    f"http://a.example[{ADDRESS}]/", f"http://[{ADDRESS}]a.example/", f"http://x[{ADDRESS}].a.example/", f"http://x[{ADDRESS}].a.example:80/",
    "http://x[public.example].a.example/", f"http://[{ADDRESS}]@a.example/", f"http://[x]@[{ADDRESS}]/", f"http://a[b]@[{ADDRESS}]/", f"http://[{ADDRESS}][{ADDRESS}]/",
    "http://a.example:x.b.example:80/", f"http://[{ADDRESS}]:x.b.example:80/", "http://u@a.example:80.b.example:80/", "http://a.example:80:x.b.example:80/",
    "http://a.example:x%2eb%2eexample:80/", "http://a.example:80,b.example:80/", "http://a.example:x.b.example:",
]  # fmt: skip


@pytest.mark.parametrize("url", MALFORMED)
def test_brackets_hold_an_ipv6_address_and_are_the_whole_host(url):
    with pytest.raises(egress_guard.EgressPolicyViolationError) as refused:
        egress_guard.extract_host(url)
    assert refused.value.reason == "malformed_url"
    with pytest.raises(ValueError):
        egress_guard.check_authority(url[7:].split("/")[0])


@pytest.mark.parametrize("url, host", [
    (f"http://[{ADDRESS}]/", ADDRESS), (f"http://[{ADDRESS}]:8080/x", ADDRESS), (f"http://u:p@[{ADDRESS}]:80", ADDRESS), (f"http://[{ADDRESS}]:", ADDRESS),
    ("http://[::FFFF:10.0.0.1]/", "::ffff:10.0.0.1"), ("http://[fe80::1%25eth0]/", "fe80::1%25eth0"), ("http://[v1.x]/", "v1.x"), ("http://a.example/[x]", "a.example"),
    ("http://a.example:PORT/", "a.example"), ("http://a.example:8080:10:5", "a.example"), ("http://a.example:8080:", "a.example"), ("http://a.example:80: no. 5: b", "a.example"),
    ("http://a.example:80,http://b.example:80", "a.example"), ("http://a.example:PORT:", "a.example"), ("http://a.example:x.b.example", "a.example"), ("http://u:p:q@a.example:80/", "a.example"),
    (" http://a.example/", "a.example"), ("\x00\x1f\n http://a.example/", "a.example"),
])  # fmt: skip
def test_the_same_host_is_read(url, host):
    assert egress_guard.extract_host(url) == host


@pytest.mark.parametrize("url", MALFORMED[:3] + MALFORMED[6:9] + MALFORMED[10:12] + MALFORMED[15:17])
def test_a_malformed_host_is_refused_by_the_mcp_route(httpx_mock, role, url):
    assert _call(url).json()["error"]["code"] == -32003
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("user", ["_", "{x}", "-", "(x)", "u:p"])
@pytest.mark.parametrize("port", [":80", ": 80", ":80 ", ":\u00a080", ": +80", ": 8_0", ":\t80", ": \u0668\u0660"])
def test_a_port_with_a_blank_does_not_hide_a_denied_host(httpx_mock, role, user, port):
    assert _call(f"http://{user}@10.0.0.7{port}/", "%s").json()["error"]["code"] == -32003
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("address", ["0x0a000007", "10.0.0.7", "10.0.0.7x", "10.0.0.7#", "localhost", "a.internal", "a.example"])
@pytest.mark.parametrize("text", ["%s", "see %s now"])
def test_a_host_does_not_start_with_a_full_width_bracket(httpx_mock, role, address, text):
    assert _call(f"http://\uff3b{address}\uff3d/", text).json()["error"]["code"] == -32003
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("text", [
    "\u8bbf\u95eehttp://a.example:8080\uff0c\u7136\u540e\u6253\u5f00https://b.example", "\u8bbf\u95eehttp://a.example:8080\u3002https://b.example:80/x",
    "http://a.example:8080\u3001https://b.example\u3092\u958b\u304f",
])  # fmt: skip
def test_two_urls_in_text_without_blanks_are_ordinary(httpx_mock, role, text):
    httpx_mock.add_response(url=UPSTREAM, json={"jsonrpc": "2.0", "id": 1, "result": {}})
    assert "result" in _call(text, "%s").json()


@pytest.mark.parametrize("text", ["https://a.example mail bob@b.internal: thanks", "https://a.example ask bob@b.internal: at 10 80", "http: see bob@b.internal now"])
def test_a_sentence_after_a_url_is_no_host(httpx_mock, role, text):
    httpx_mock.add_response(url=UPSTREAM, json={"jsonrpc": "2.0", "id": 1, "result": {}})
    assert "result" in _call(text, "%s").json()


@pytest.mark.parametrize("url, port", [("http://a.example/", ""), ("http://a.example:8080/", ":8080"), ("http://a.example:/", ""), (" http://a.example:80/", ":80")])
def test_a_pinned_url_keeps_its_port(url, port):
    assert egress_guard.pin_url_to_ip(url, "93.184.216.34").url == f"http://93.184.216.34{port}/"


@pytest.mark.parametrize("port", ["+80", "8_0", "-1", "\u0668\u0660", "x", "99999"])
def test_a_port_is_ascii_digits(port):
    with pytest.raises(egress_guard.EgressPolicyViolationError) as refused:
        egress_guard.pin_url_to_ip(f"http://a.example:{port}/", "93.184.216.34")
    assert refused.value.reason == "invalid_port"
    assert main._parse_client_base_url(f"http://a.example:{port}/v1") is None


def test_a_base_url_a_client_sends_follows_the_same_rules():
    for url in MALFORMED + ["http://[v1.x]/"]:
        assert main._parse_client_base_url(url) is None, url
    for url in (f"http://[{ADDRESS}]:8080/v1", "https://a.example/v1", "https://a.example:443"):
        assert main._parse_client_base_url(url) is not None, url


# The check has its own list of ranges.
@pytest.mark.parametrize("address, public", [
    ("93.184.216.34", True), (ADDRESS, True), ("10.0.0.1", False), ("192.0.0.8", False), ("192.0.0.200", False), ("100.64.0.1", False), ("169.254.169.254", False),
    ("::ffff:10.0.0.1", False), ("64:ff9b:1::1", False), ("::1", False), ("fe80::1%eth0", False), ("010.0.0.1", False), ("1.2.3", False), ("", False),
])  # fmt: skip
def test_an_address_is_judged_the_same(address, public):
    assert egress_guard.is_public_ip(address) is public
