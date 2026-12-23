"""The package's patterns match the same on every Python version it supports.

`requires-python` is >=3.11, so CI also runs this file on 3.11.0 (job `lowest-python`). A possessive
repeat of a group, `(?:...)*+`, compiles on every version, but the first releases of 3.11 end it at
another place than later ones. A possessive repeat of one character class (`[a-z]++`) and an atomic
group (`(?>...)`) are the same everywhere.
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

# Prints every pattern that `re` compiles while all modules of the package are imported.
_COLLECT = """
import importlib, json, pathlib, re, sys
from re import _compiler
found, compile_pattern = set(), _compiler.compile
def record(pattern, flags=0):
    if isinstance(pattern, str):
        found.add((pattern, int(flags)))
    return compile_pattern(pattern, flags)
_compiler.compile = record
root = pathlib.Path(sys.argv[1])
for path in sorted(root.rglob("*.py")):
    if path.stem != "__main__":
        importlib.import_module(".".join(path.relative_to(root.parent).with_suffix("").parts).removesuffix(".__init__"))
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


def _text(node: ast.expr) -> str:
    """A string constant or an f-string, with `x` for each value in it. Anything else is empty."""
    if isinstance(node, ast.JoinedStr):
        return "".join(_text(part) or "x" for part in node.values)
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _written_in_calls() -> set:
    """The patterns written in a call such as `re.sub(...)`: those in a function are not compiled on import."""
    trees = [ast.parse(path.read_text(encoding="utf-8")) for path in PACKAGE.rglob("*.py")]
    calls = [node for tree in trees for node in ast.walk(tree) if isinstance(node, ast.Call) and node.args]
    return {(_text(call.args[0]), 0) for call in calls if isinstance(call.func, ast.Attribute) and ast.unparse(call.func.value) == "re"}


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
    patterns = {tuple(item) for item in json.loads(done.stdout.splitlines()[-1])} | _written_in_calls()
    assert (egress_guard._UNFOUND_HOST.pattern, int(re.VERBOSE)) in patterns, "the patterns were not collected"
    assert len(patterns) > 250
    offenders = [pattern for pattern, flags in patterns if _possessive_groups(pattern, flags)]
    assert offenders == [], "write (?>(?:...)*) instead: a possessive group differs between the supported Python versions"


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


def _call(url):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fetch", "arguments": {"q": f"see {url} now"}}}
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
