"""PAYLOAD_MAX_SCAN_CHARS holds on every path by which request text reaches the detectors.

The budget used to be opened only by the request walk (`redact_payload`) and by the
non-POST JSON handler. Every other caller of `redact_text` scanned without one: a PUT
with a plain-text body, the FAIL_OPEN fallback, the stateless JSON-RPC branch,
`/v1/guard/redact` and `/v1/mcp`. An operator who lowered the budget to 1 MB still had a
9 MB PUT scanned in full and forwarded.

Now the HTTP middleware opens one budget per request, every scan of request text is
charged to it, and a scan with no budget open is bounded by one of its own. Past it the
request gets 413 `scan_budget_exceeded` and nothing reaches the upstream. Reply-side
scans are not request text and are exempt; each exemption is listed below with its bound.
"""

from __future__ import annotations

import ast
import asyncio
import json
import pathlib

import betterproto
import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

import llm_shield_proxy
from llm_shield_proxy.api import guard_router as guard_module
from llm_shield_proxy.api.ext_proc_pb import HttpBody, ProcessingRequest
from llm_shield_proxy.api.grpc_service import ExtProcService
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.engines.pii_engine import PIIEngine, ScanBudgetExceeded, request_scan_budget
from llm_shield_proxy.engines.request_walk import RequestWalk
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver
from llm_shield_proxy.streaming.streaming import redact_model_originated_text

LIMIT = 20_000
MARGIN = 1_000
UNDER = LIMIT - MARGIN
OVER = LIMIT + MARGIN
EMAIL = "marta.kowalczyk@example.org"
OPENAI = "https://api.openai.com"
MCP_UPSTREAM = "http://93.184.216.34/mcp"

client = TestClient(app)


def _text(size: int) -> str:
    """ASCII prose of exactly `size` characters with EMAIL in the middle."""
    filler = "the build log continues with ordinary output "
    half = (filler * (size // len(filler) + 1))[: (size - len(EMAIL) - 2) // 2]
    text = f"{half} {EMAIL} {half}"
    return text + "x" * (size - len(text))


@pytest.fixture(autouse=True)
def budget(monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", LIMIT)
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", True)


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-budget-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", False)
    return {"Authorization": f"Bearer {key}"}


def _assert_refused(response) -> None:
    assert response.status_code == 413, response.text
    assert response.json()["error"]["type"] == "scan_budget_exceeded"
    assert f"PAYLOAD_MAX_SCAN_CHARS={LIMIT}" in response.json()["error"]["message"]
    assert EMAIL not in response.text


def _chat(text: str, **extra) -> dict:
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": text}], **extra}


# Provider routes.


@pytest.mark.parametrize("size", [UNDER, OVER])
def test_post_json_body(httpx_mock, vk, size):
    if size == UNDER:
        httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post("/v1/chat/completions", headers=vk, json=_chat(_text(size)))

    if size == OVER:
        _assert_refused(response)
        assert httpx_mock.get_requests() == []
    else:
        assert response.status_code == 200
        assert EMAIL not in httpx_mock.get_requests()[0].content.decode()


@pytest.mark.parametrize("size", [UNDER, OVER])
def test_put_json_body(httpx_mock, vk, size):
    if size == UNDER:
        httpx_mock.add_response(method="PUT", url=f"{OPENAI}/v1/some/resource", json={"ok": True})
    body = json.dumps({"metadata": {"note": _text(size)}})

    response = client.put("/v1/some/resource", headers={**vk, "Content-Type": "application/json"}, content=body)

    if size == OVER:
        _assert_refused(response)
        assert httpx_mock.get_requests() == []
    else:
        assert response.status_code == 200
        assert EMAIL not in httpx_mock.get_requests()[0].content.decode()


@pytest.mark.parametrize("size", [UNDER, OVER])
def test_put_plain_text_body_under_fail_open(httpx_mock, vk, monkeypatch, size):
    """The reported case: a non-JSON body went to redact_text with no budget at all."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    if size == UNDER:
        httpx_mock.add_response(method="PUT", url=f"{OPENAI}/v1/some/resource", text="ok")

    response = client.put("/v1/some/resource", headers={**vk, "Content-Type": "text/plain"}, content=_text(size))

    if size == OVER:
        _assert_refused(response)
        assert httpx_mock.get_requests() == []
    else:
        assert response.status_code == 200
        assert EMAIL not in httpx_mock.get_requests()[0].content.decode()


@pytest.fixture
def failing_walk(monkeypatch):
    """A detector error inside the request walk, so FAIL_OPEN takes its text fallback."""

    def broken(*_args, **_kwargs):
        raise RuntimeError("detector failure")

    monkeypatch.setattr(RequestWalk, "_request", broken)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")


@pytest.mark.parametrize("size", [UNDER - MARGIN, OVER])
def test_fail_open_fallback_on_post(httpx_mock, vk, failing_walk, size):
    """The fallback scans the serialized body, so it is charged for the JSON around the text too."""
    if size < LIMIT:
        httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post("/v1/chat/completions", headers=vk, json=_chat(_text(size)))

    if size > LIMIT:
        _assert_refused(response)
        assert httpx_mock.get_requests() == []
    else:
        assert response.status_code == 200
        assert EMAIL not in httpx_mock.get_requests()[0].content.decode()


@pytest.mark.parametrize("size", [UNDER - MARGIN, OVER])
def test_fail_open_fallback_on_put(httpx_mock, vk, failing_walk, size):
    if size < LIMIT:
        httpx_mock.add_response(method="PUT", url=f"{OPENAI}/v1/some/resource", json={"ok": True})
    body = json.dumps({"metadata": {"note": _text(size)}})

    response = client.put("/v1/some/resource", headers={**vk, "Content-Type": "application/json"}, content=body)

    if size > LIMIT:
        _assert_refused(response)
        assert httpx_mock.get_requests() == []
    else:
        assert response.status_code == 200
        assert EMAIL not in httpx_mock.get_requests()[0].content.decode()


@pytest.fixture
def stateless_key(monkeypatch):
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)


@pytest.mark.parametrize("size", [UNDER, OVER])
def test_stateless_json_rpc_branch(httpx_mock, vk, stateless_key, size):
    if size == UNDER:
        httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post("/v1/chat/completions", headers=vk, json=_chat(_text(size), jsonrpc="2.0"))

    if size == OVER:
        _assert_refused(response)
        assert httpx_mock.get_requests() == []
    else:
        assert response.status_code == 200
        assert EMAIL not in httpx_mock.get_requests()[0].content.decode()


@pytest.fixture
def policies(tmp_path, monkeypatch):
    saved = (settings._flattened_policies, getattr(settings, "_policies_loaded", False), settings._policies_mtime)
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(tmp_path / "policies.yaml"))

    def load(doc: dict) -> None:
        (tmp_path / "policies.yaml").write_text(yaml.safe_dump(doc))
        settings.reload_policies(force=True)

    yield load
    settings._flattened_policies, settings._policies_loaded, settings._policies_mtime = saved
    request_policy_ctx.set({})


def test_a_per_key_budget_applies_though_the_budget_opens_before_the_key_is_known(
    httpx_mock, vk, policies, monkeypatch
):
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 10 * LIMIT)
    key = vk["Authorization"].removeprefix("Bearer ")
    policies({"roles": {"small": {"PAYLOAD_MAX_SCAN_CHARS": LIMIT}}, "virtual_keys": {key: "small"}})

    response = client.post("/v1/chat/completions", headers=vk, json=_chat(_text(OVER)))

    _assert_refused(response)
    assert httpx_mock.get_requests() == []


# Guard API.


@pytest.fixture
def guard(monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(guard_module, "MAX_TOTAL_TEXT_CHARS", 10 * LIMIT)
    return {"X-Session-ID": "budget-session", "Authorization": "Bearer dev-key"}


@pytest.mark.parametrize("texts", [[_text(UNDER)], [_text(OVER)], [_text(LIMIT * 6 // 10)] * 2])
def test_guard_redact(guard, texts):
    """Charged for the batch as a whole: two texts each under the budget can be over it together."""
    response = client.post("/v1/guard/redact", headers=guard, json={"texts": texts})

    if sum(map(len, texts)) > LIMIT:
        _assert_refused(response)
    else:
        assert response.status_code == 200
        assert EMAIL not in response.text


def test_the_guard_limit_is_checked_before_the_scan_budget(guard, monkeypatch):
    monkeypatch.setattr(guard_module, "MAX_TOTAL_TEXT_CHARS", LIMIT // 2)

    response = client.post("/v1/guard/redact", headers=guard, json={"texts": [_text(UNDER)]})

    assert response.status_code == 413
    assert response.json()["error"]["type"] == "invalid_request_error"


# MCP gateway.


class _Policy(BasePolicyResolver):
    async def resolve_policy(self, virtual_key: str) -> dict:
        return {"allowed_tools": ["write_note"], "blocked_tools": []}


@pytest.fixture
def mcp(monkeypatch):
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"test-key"}))
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: _Policy()
    yield {"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": MCP_UPSTREAM}
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _call(call_id: int, text: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": call_id,
        "method": "tools/call",
        "params": {"name": "write_note", "arguments": {"note": text}},
    }


def _mcp_reply(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": json.loads(request.content)["id"], "result": {}})


@pytest.mark.parametrize("size", [UNDER, OVER])
def test_mcp_call(httpx_mock, mcp, size):
    if size == UNDER:
        httpx_mock.add_callback(_mcp_reply, url=MCP_UPSTREAM)

    response = client.post("/v1/mcp", headers=mcp, json=_call(1, _text(size)))

    if size == OVER:
        assert response.status_code == 413
        assert response.json()["error"]["data"]["type"] == "scan_budget_exceeded"
        assert httpx_mock.get_requests() == []
    else:
        assert response.status_code == 200
        assert EMAIL not in httpx_mock.get_requests()[0].content.decode()


def test_an_mcp_batch_past_the_budget_forwards_none_of_its_calls(httpx_mock, mcp):
    """Calls go upstream one at a time, so the batch is checked before the first leaves."""
    batch = [_call(1, _text(LIMIT * 6 // 10)), _call(2, _text(LIMIT * 6 // 10))]

    response = client.post("/v1/mcp", headers=mcp, json=batch)

    assert response.status_code == 413
    assert response.json()["error"]["data"]["type"] == "scan_budget_exceeded"
    assert httpx_mock.get_requests() == []


def test_an_mcp_batch_under_the_budget_is_forwarded(httpx_mock, mcp):
    httpx_mock.add_callback(_mcp_reply, url=MCP_UPSTREAM, is_reusable=True)
    batch = [_call(1, _text(LIMIT * 4 // 10)), _call(2, _text(LIMIT * 4 // 10))]

    response = client.post("/v1/mcp", headers=mcp, json=batch)

    assert response.status_code == 200
    assert len(httpx_mock.get_requests()) == 2


# Envoy ext_proc.


class _Stream:
    def __init__(self, requests):
        self.requests = requests
        self.responses = []

    async def recv_message(self):
        return self.requests.pop(0) if self.requests else None

    async def send_message(self, response):
        self.responses.append(response)


def _ext_proc(body: dict) -> list:
    request = ProcessingRequest(request_body=HttpBody(body=json.dumps(body).encode(), end_of_stream=True))
    stream = _Stream([request])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]
    return stream.responses


def test_ext_proc_under_the_budget_replaces_the_body():
    [response] = _ext_proc(_chat(_text(UNDER)))

    assert betterproto.which_one_of(response, "response")[0] == "request_body"
    assert EMAIL not in response.request_body.response.body_mutation.body.decode()


def test_ext_proc_past_the_budget_answers_413_and_forwards_nothing():
    [response] = _ext_proc(_chat(_text(OVER)))

    assert betterproto.which_one_of(response, "response")[0] == "immediate_response"
    assert response.immediate_response.status.code == 413
    assert json.loads(response.immediate_response.body)["error"]["type"] == "scan_budget_exceeded"


# By construction.


def test_a_scan_with_no_budget_open_is_bounded_on_its_own():
    """A future caller that forgets to open a budget still cannot scan past it."""
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)

    assert EMAIL not in engine.redact_text(_text(UNDER), Vault(synthetic=False))
    with pytest.raises(ScanBudgetExceeded):
        engine.redact_text(_text(OVER), Vault(synthetic=False))


def test_reply_text_is_not_charged_to_the_request_budget():
    with request_scan_budget():
        assert EMAIL not in redact_model_originated_text(_text(OVER), Vault(synthetic=False))


# Every reference to a detector entry point outside the engine, and how it is bounded.
# A new one fails `test_every_detector_entry_point_is_classified` until it is added here.
CALLERS = {
    # The request scan entry (engines/request_scan.py): every request-side scan of the
    # provider routes, ext_proc, MCP and the guard route.
    ("engines/request_scan.py", "_scan_post_object", "redact_payload"): "charged: POST object walk",
    ("engines/request_scan.py", "_scan_text_body", "redact_text"): "charged: plain-text body under FAIL_OPEN",
    ("engines/request_scan.py", "_redact_any_json", "redact_payload"): "charged: JSON object body (ext_proc, non-POST)",
    ("engines/request_scan.py", "_redact_any_json", "redact_json_value"): "charged: JSON body of another type",
    ("engines/request_scan.py", "_fail_open_text", "redact_text"): "charged: FAIL_OPEN fallback, own budget",
    ("engines/request_scan.py", "_mcp_walk", "redact_text"): "charged: MCP params",
    ("engines/request_scan.py", "_scan_texts", "redact_text"): "charged: /v1/guard/redact texts[]",
    ("api/main.py", "_scrub_provider_text", "redact_text"): "exempt: provider error text, 2048 chars",
    ("api/mcp_router.py", "_sanitize_json", "redact_text"): "exempt: upstream MCP result (metered=False)",
    ("engines/header_scan.py", "_scan_piece", "detect_spans"): (
        "charged: request header values and names; ext_proc headers phase, own budget"
    ),
    ("engines/header_scan.py", "_Rescan.beaten", "detect_spans"): (
        "charged: the part of a header value or URL piece a dropped match covered, at most 64 per value"
    ),
    ("engines/query_scan.py", "_value_problem", "detect_spans"): (
        "charged: query values, own budget; at most 32 values of 256 characters"
    ),
    ("engines/stateless_mutation_engine/ast_mutator.py", "StatelessASTVisitor._scan_leaf", "redact_text_counted"): (
        "charged: stateless JSON-RPC branch"
    ),
    ("engines/stateless_mutation_engine/ast_mutator.py", "StatelessASTVisitor._mutate_counted_sync", "redact_key_text"): (
        "charged: stateless JSON-RPC branch, keys"
    ),
    ("engines/stateless_mutation_engine/ast_mutator.py", "StatelessASTVisitor._number_text", "detect_number"): (
        "exempt: a checksum on a 13 to 19 digit number, no text scan"
    ),
    ("streaming/reply_scan.py", "ReplyScan.feed", "detect_spans"): "exempt: reply text",
    ("streaming/reply_scan.py", "_found_when_normalized", "detect_spans"): "exempt: reply text",
    ("streaming/reply_scan.py", "model_values", "detect_spans"): "exempt: reply text, across two events",
    ("streaming/streaming.py", "SSERehydrationBuffer._response_retention_length", "detect_spans"): (
        "exempt: reply text, the retention buffer"
    ),
    ("assessment.py", "run_assessment", "redact_payload"): "charged: offline assess, per record",
    ("conformance/local.py", "_egress_conformance", "redact_payload"): "charged: offline conformance vectors",
    ("demo.py", "demo_main", "detect_spans"): "charged: demo command text, own budget, 20,000 chars at most",
    ("demo.py", "redact_main", "redact_text"): "charged: redact command text, own budget, 20,000 chars at most",
    ("core/startup_checks.py", "redaction_choices_check", "detect_spans"): (
        "charged: one REDACTION_ALLOW_VALUES entry per call, own budget, 256 chars at most"
    ),
}

# Every scan that passes metered=False, which only reply-side text may do.
UNMETERED = {
    ("api/main.py", "_scrub_provider_text"),
    ("api/mcp_router.py", "_process_single_call"),
    ("streaming/reply_scan.py", "ReplyScan.feed"),
    ("streaming/reply_scan.py", "_found_when_normalized"),
    ("streaming/reply_scan.py", "model_values"),
    ("streaming/streaming.py", "SSERehydrationBuffer._response_retention_length"),
}

_ENTRY_POINTS = {
    "detect_spans",
    "detect_key_spans",
    "detect_number",
    "redact_text",
    "redact_text_counted",
    "redact_key_text",
    "redact_payload",
    "redact_json_value",
}


# The engine itself: the detectors and the request walk that calls them, inside the budget
# redact_payload opens.
_ENGINE_MODULES = {"engines/pii_engine.py", "engines/request_walk.py"}


def _detector_sites() -> tuple[set, set]:
    package = pathlib.Path(llm_shield_proxy.__file__).parent
    references: set = set()
    unmetered: set = set()

    class Visitor(ast.NodeVisitor):
        def __init__(self, module: str) -> None:
            self.module = module
            self.scope: list = []

        def _scoped(self, node) -> None:
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()

        visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = _scoped

        def visit_Attribute(self, node: ast.Attribute) -> None:
            if node.attr in _ENTRY_POINTS and self.module not in _ENGINE_MODULES:
                references.add((self.module, ".".join(self.scope), node.attr))
            self.generic_visit(node)

        def visit_Call(self, node: ast.Call) -> None:
            for keyword in node.keywords:
                if keyword.arg == "metered" and not (
                    isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                ) and not isinstance(keyword.value, ast.Name):
                    unmetered.add((self.module, ".".join(self.scope)))
            self.generic_visit(node)

    for path in sorted(package.rglob("*.py")):
        module = path.relative_to(package).as_posix()
        Visitor(module).visit(ast.parse(path.read_text(encoding="utf-8")))
    return references, unmetered


def test_every_detector_entry_point_is_classified():
    references, _ = _detector_sites()

    assert references == set(CALLERS), (
        "A detector entry point is referenced where this test does not expect it. Say how "
        "its text is bounded: request text is charged to the request's scan budget "
        "(open one with request_scan_budget() where the request enters, and carry the "
        "context into worker threads); reply text passes metered=False and is listed in "
        f"UNMETERED. Unclassified: {sorted(references - set(CALLERS))}; "
        f"gone: {sorted(set(CALLERS) - references)}"
    )


def test_only_reply_side_scans_skip_the_budget():
    _, unmetered = _detector_sites()

    assert unmetered == UNMETERED
