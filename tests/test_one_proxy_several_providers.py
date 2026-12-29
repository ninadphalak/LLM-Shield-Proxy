"""One proxy with several provider keys and no UPSTREAM_BASE_URL: the path names the provider.

Each request goes in over HTTP and a stub transport records what goes out: the exact address, and
every header that can hold a key. A request that no provider's rule claims is refused, and a key
never goes to another provider's address.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import provider_routes
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.upstream_credential import KEY_HEADERS
from llm_shield_proxy.core.config import Settings, request_policy_ctx, settings
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.vault_client import vault_provider
from tests.test_settings_files_are_read_again import _look, _replace, _settings, app_dir  # noqa: F401 (fixture)

CLIENT, ROLE_CLIENT = "sk-route-client-one", "sk-route-client-role"
KEYS = {
    "OPENAI_API_KEY": "held-openai-0001",
    "ANTHROPIC_API_KEY": "held-anthropic-0001",
    "GEMINI_API_KEY": "held-gemini-0001",
    "UPSTREAM_API_KEY": "held-upstream-0001",
}
EMAIL = "maria.lopez@example.org"
CHAT = {"model": "m", "messages": [{"role": "user", "content": f"mail {EMAIL}"}], "max_tokens": 5}
GEMINI = {"contents": [{"parts": [{"text": f"mail {EMAIL}"}]}]}
VERSION = {"anthropic-version": "2023-06-01"}
GOOG = {"x-goog-api-key": "sk-route-client-one"}
LOGIN = "sk-ant-" + "oat01-" + "Zx9k" * 20 + "-invented"
OPENAI_SENT = ("api.openai.com", {"authorization": "Bearer held-openai-0001"})
ANTHROPIC_SENT = ("api.anthropic.com", {"x-api-key": "held-anthropic-0001"})
GEMINI_SENT = ("generativelanguage.googleapis.com", {"x-goog-api-key": "held-gemini-0001"})

client = TestClient(app)


@pytest.fixture(autouse=True)
def three_keys(monkeypatch):
    """A proxy with a key for each provider, and one that is for OpenAI only (UPSTREAM_API_KEY)."""
    values = {
        **KEYS,
        "_valid_virtual_keys_set": frozenset({CLIENT, ROLE_CLIENT}),
        "ANTHROPIC_LOGIN_PASSTHROUGH": False,
        "OVERRIDE_CLIENT_AUTH": False,
        "ENABLE_OPEN_BYOK_PASSTHROUGH": False,
        "_flattened_policies": {},
        "_policies_loaded": False,
    }
    for name, value in values.items():
        monkeypatch.setattr(settings, name, value)
    settings.model_fields_set.discard("UPSTREAM_BASE_URL")  # tests/conftest.py sets it
    yield
    request_policy_ctx.set({})


@pytest.fixture
def provider(httpx_mock):
    httpx_mock.add_response(json={"id": "x", "choices": [], "content": []}, is_reusable=True, is_optional=True)
    return httpx_mock


def _send(method, path, body=None, key=CLIENT, **headers):
    headers = {"Authorization": f"Bearer {key}", **{name.replace("_", "-"): value for name, value in headers.items()}}
    return client.request(method, path, json=body, headers=headers)


def _sent(provider):
    """(host, every credential header) of each request that went out."""
    out = []
    for request in provider.get_requests():
        assert request.url.scheme == "https" and request.url.port is None
        assert CLIENT not in f"{request.url}{request.headers.raw}" and EMAIL.encode() not in request.content
        out.append((request.url.host, {name: request.headers[name] for name in KEY_HEADERS if name in request.headers}))
    return out


ROUTES = {
    "chat": ("POST", "/v1/chat/completions", CHAT, {}, OPENAI_SENT),
    "chat with the header": ("POST", "/v1/chat/completions", CHAT, VERSION, OPENAI_SENT),
    "chat stream": ("POST", "/v1/chat/completions", {**CHAT, "stream": True}, {}, OPENAI_SENT),
    "responses": ("POST", "/v1/responses", {"model": "claude-x", "input": "hi"}, {}, OPENAI_SENT),
    "a stored reply": ("GET", "/v1/responses/resp_1", None, {}, OPENAI_SENT),
    "a fine-tuned model": ("GET", "/v1/models/ft:gpt-4o-mini:acme::abc123", None, {}, OPENAI_SENT),
    "models": ("GET", "/v1/models", None, {}, OPENAI_SENT),
    "messages": ("POST", "/v1/messages?beta=true", CHAT, {}, ANTHROPIC_SENT),
    "messages stream": ("POST", "/v1/messages", {**CHAT, "stream": True}, VERSION, ANTHROPIC_SENT),
    "messages for claude": ("POST", "/v1/messages", {**CHAT, "model": "claude-x"}, {}, ANTHROPIC_SENT),
    "count tokens": ("POST", "/v1/messages/count_tokens", CHAT, {}, ANTHROPIC_SENT),
    "a batch": ("GET", "/v1/messages/batches/b_1/results", None, {}, ANTHROPIC_SENT),
    "stop a batch": ("DELETE", "/v1/messages/batches/b_1", None, {}, ANTHROPIC_SENT),
    "claude code's check": ("HEAD", "/api/hello", None, {}, ANTHROPIC_SENT),
    "anthropic models": ("GET", "/v1/models", None, VERSION, ANTHROPIC_SENT),
    "anthropic files": ("DELETE", "/v1/files/f_1", None, VERSION, ANTHROPIC_SENT),
    "gemini": ("POST", "/v1beta/models/m:generateContent", GEMINI, {}, GEMINI_SENT),
    "gemini stream": ("POST", "/v1beta/models/m:streamGenerateContent?alt=sse", GEMINI, {}, GEMINI_SENT),
    "gemini v1": ("POST", "/v1/models/m:generateContent", GEMINI, {}, GEMINI_SENT),
    "gemini models": ("GET", "/v1beta/models", None, {}, GEMINI_SENT),
    # google-genai calls /v1/ by default, where the other two have these words as well.
    "gemini v1 models": ("GET", "/v1/models", None, GOOG, GEMINI_SENT),
    "gemini v1 files": ("GET", "/v1/files", None, GOOG, GEMINI_SENT),
    "gemini v1 batches": ("GET", "/v1/batches/b_1", None, GOOG, GEMINI_SENT),
    "gemini v1 caches": ("GET", "/v1/cachedContents", None, {}, GEMINI_SENT),
    "openai batches": ("GET", "/v1/batches/b_1", None, VERSION, OPENAI_SENT),
    "gemini in the openai format": (
        "POST", "/v1beta/openai/chat/completions", CHAT, {}, (GEMINI_SENT[0], {"authorization": "Bearer held-gemini-0001"}),
    ),
}  # fmt: skip


@pytest.mark.parametrize("override", [False, True], ids=["proxy key", "OVERRIDE_CLIENT_AUTH"])
@pytest.mark.parametrize("name", ROUTES)
def test_the_path_names_the_provider_and_its_key(name, override, provider, monkeypatch):
    method, path, body, headers, expected = ROUTES[name]
    if override:
        monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
        monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None if expected == OPENAI_SENT else KEYS["UPSTREAM_API_KEY"])
    assert _send(method, path, body, key="any-caller" if override else CLIENT, **headers).status_code == 200
    assert _sent(provider) == [expected]
    (request,) = provider.get_requests()
    assert request.url.path == path.partition("?")[0]
    if expected == ANTHROPIC_SENT:
        assert request.headers["anthropic-version"]


REFUSED = {
    "a doubled prefix": "/v1/v1/messages",
    "a doubled gemini prefix": "/v1/v1beta/models/m:generateContent",
    "a prefix": "/openai/v1/chat/completions",
    "a misspelt path": "/v1/mesages",
    "an openai path without v1": "/chat/completions",
    "an ollama path": "/api/chat",
    "a vertex path": "/v1beta1/projects/p/locations/l/publishers/google/models/m:generateContent",
    "the root": "/",
}


@pytest.mark.parametrize("headers", [{}, VERSION], ids=["", "with anthropic-version"])
@pytest.mark.parametrize("method", ["POST", "GET", "DELETE"])
@pytest.mark.parametrize("name", REFUSED)
def test_a_path_that_no_rule_claims_is_refused(name, method, headers, provider, monkeypatch):
    monkeypatch.setattr(settings, "GEMINI_API_KEY", None)

    async def unread(*args, **kwargs):
        raise AssertionError("the body was read")

    monkeypatch.setattr("llm_shield_proxy.api.main.read_body_with_limit", unread)
    response = _send(method, REFUSED[name], CHAT, **headers)
    assert response.status_code == 400 and _sent(provider) == []
    error = response.json()["error"]
    assert error["code"] == "no_provider_for_path"
    for part in (REFUSED[name], "Providers on: OpenAI, Anthropic; off: Gemini (GEMINI_API_KEY is not set)", "UPSTREAM_BASE_URL"):
        assert part in error["message"]


@pytest.mark.parametrize("override", [False, True])
@pytest.mark.parametrize(
    "setting, path, headers",
    [
        ("OPENAI_API_KEY", "/v1/chat/completions", {}),
        ("OPENAI_API_KEY", "/v1/models", {}),
        ("ANTHROPIC_API_KEY", "/v1/messages", {}),
        ("ANTHROPIC_API_KEY", "/v1/models", VERSION),
        ("GEMINI_API_KEY", "/v1beta/models/m:generateContent", {}),
    ],
)
def test_a_provider_without_a_key_is_refused_and_no_other_is_asked(setting, path, headers, override, provider, monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", override)
    monkeypatch.setattr(settings, setting, None)
    if setting == "OPENAI_API_KEY":
        monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    response = _send("POST", path, CHAT, key="any-caller" if override else CLIENT, **headers)
    assert response.status_code == 400 and _sent(provider) == []
    error = response.json()["error"]
    assert error["code"] == "provider_key_missing"
    assert path in error["message"] and f"Set {setting} on the proxy" in error["message"]
    assert not any(value in response.text for value in KEYS.values())


def test_a_shared_path_with_the_headers_of_two_providers_is_refused(provider):
    for path, headers in (("/v1/models", {**VERSION, **GOOG}), ("/v1/environments", {})):
        assert _send("GET", path, **headers).json()["error"]["code"] == "no_provider_for_path"
    assert _sent(provider) == []


def test_a_stranger_is_not_told_which_providers_are_on(provider):
    for path in ("/v1/v1/messages", "/v1/messages"):
        response = _send("POST", path, CHAT, key="sk-unknown")
        assert response.status_code == 401 and "Anthropic" not in response.text


def test_only_openai_gets_the_shared_key(provider, monkeypatch):
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    assert _send("POST", "/v1/chat/completions", CHAT).status_code == 200
    assert _sent(provider) == [("api.openai.com", {"authorization": "Bearer held-upstream-0001"})]


def test_keys_held_in_vault_turn_the_rule_on_and_are_used(provider, monkeypatch):
    for name in KEYS:
        monkeypatch.setattr(settings, name, None)
    monkeypatch.setattr(settings, "ENABLE_VAULT_SECRETS", True)
    monkeypatch.setattr(vault_provider, "_cached_secrets", {name: KEYS[name] for name in KEYS if name != "UPSTREAM_API_KEY"})
    for path in ("/v1/chat/completions", "/v1/messages", "/v1beta/models/m:generateContent"):
        assert _send("POST", path, {**CHAT, **GEMINI}).status_code == 200
    assert _sent(provider) == [OPENAI_SENT, ANTHROPIC_SENT, GEMINI_SENT]


@pytest.mark.parametrize("override", [False, True])
def test_a_role_with_its_own_key_gets_openai_only(override, provider, monkeypatch):
    role = {"role_name": "team", "upstream_api_key": "held-role-0001"}
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", override)
    monkeypatch.setattr(settings, "_policies_loaded", True)
    monkeypatch.setattr(settings, "_flattened_policies", {"default_role": role})
    caller = "any-caller" if override else ROLE_CLIENT
    for method, path in (("POST", "/v1/messages"), ("GET", "/v1beta/models")):
        response = _send(method, path, CHAT, key=caller)
        assert response.status_code == 403
        assert "upstream_api_key" in response.json()["error"]["message"] and "held-role" not in response.text
    assert _sent(provider) == []
    assert _send("POST", "/v1/chat/completions", CHAT, key=caller).status_code == 200
    assert _sent(provider) == [("api.openai.com", {"authorization": "Bearer held-role-0001"})]


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("override", [False, True])
def test_a_failover_never_crosses_providers(override, stream, httpx_mock, monkeypatch):
    for name, value in {
        "ENABLE_RETRY_FAILOVER": True, "MAX_RETRIES": 0, "ALLOW_CLIENT_UPSTREAM_OVERRIDE": True,
        "FALLBACK_BASE_URL": "https://fallback.example.com", "FALLBACK_API_KEY": None,
        "OVERRIDE_CLIENT_AUTH": override, "UPSTREAM_API_KEY": None,
    }.items():  # fmt: skip
        monkeypatch.setattr(settings, name, value)
    httpx_mock.add_response(status_code=503, is_reusable=True)
    caller = "any-caller" if override else CLIENT
    for path in ("/v1/messages", "/v1beta/models/m:generateContent"):
        _send("POST", path, {**CHAT, **GEMINI, "stream": stream}, key=caller, X_Shield_Fallback_Url="https://api.openai.com")
    assert _sent(httpx_mock) == [ANTHROPIC_SENT, GEMINI_SENT]
    _send("POST", "/v1/chat/completions", {**CHAT, "stream": stream}, key=caller)
    # OpenAI keeps the configured fallback, and OpenAI's key does not go there.
    assert _sent(httpx_mock)[2:] == [OPENAI_SENT, ("fallback.example.com", {})]


@pytest.mark.parametrize("path", ["/v1alpha/models/m:generateContent", "/upload/v1/files", "/upload/v1beta/files", "/ws/google.ai.generativelanguage.v1beta.X"])
def test_the_other_roots_of_gemini(path):
    route = provider_routes.choose_route(path, {})
    assert (route.rule, route.provider) == (provider_routes.GEMINI_PATH, provider_routes.GEMINI)


def test_under_override_client_auth_a_callers_own_key_is_kept_when_the_proxy_has_none(provider, monkeypatch):
    for name, value in {"OVERRIDE_CLIENT_AUTH": True, "ENABLE_OPEN_BYOK_PASSTHROUGH": True, "ANTHROPIC_API_KEY": None}.items():
        monkeypatch.setattr(settings, name, value)
    assert _send("POST", "/v1/messages", CHAT, key="sk-ant-callers-own").status_code == 200
    assert _sent(provider) == [("api.anthropic.com", {"x-api-key": "sk-ant-callers-own"})]


@pytest.mark.parametrize("held", [True, False])
def test_a_callers_own_provider_key_goes_where_the_path_points(held, provider, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    if not held:
        monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
        monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    assert _send("POST", "/v1/chat/completions", CHAT, key="sk-proj-callers-own").status_code == 200
    assert _send("GET", "/v1/messages/batches", key="sk-ant-callers-own").status_code == 200
    assert _sent(provider) == [
        ("api.openai.com", {"authorization": "Bearer sk-proj-callers-own"}),
        ("api.anthropic.com", {"x-api-key": "sk-ant-callers-own"}),
    ]


def test_a_claude_login_and_an_openai_key_on_one_proxy(provider, monkeypatch):
    for name, value in {"ANTHROPIC_LOGIN_PASSTHROUGH": True, "ANTHROPIC_API_KEY": None, "GEMINI_API_KEY": None}.items():
        monkeypatch.setattr(settings, name, value)
    signed_in = {**VERSION, "X-Shield-Virtual-Key": CLIENT, "anthropic-beta": "claude-code-20250219,oauth-2025-04-20"}
    assert _send("POST", "/v1/messages", CHAT, key=LOGIN, **signed_in).status_code == 200
    assert _send("POST", "/v1/chat/completions", CHAT).status_code == 200
    assert _sent(provider) == [("api.anthropic.com", {"authorization": f"Bearer {LOGIN}"}), OPENAI_SENT]
    # The login goes to no other path, and a request without one is told what is missing.
    assert _send("POST", "/v1/chat/completions", CHAT, key=LOGIN, **signed_in).status_code == 200
    assert _sent(provider)[2] == OPENAI_SENT
    refused = [_send("POST", "/v1/messages/batches", CHAT, key=LOGIN, **signed_in), _send("POST", "/v1/messages", CHAT)]
    assert [response.status_code for response in refused] == [400, 400] and len(_sent(provider)) == 3
    assert all("ANTHROPIC_API_KEY" in response.text and LOGIN not in response.text for response in refused)
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    missing = _send("POST", "/v1/chat/completions", CHAT, key=LOGIN, **signed_in)
    assert missing.status_code == 400 and "Set OPENAI_API_KEY" in missing.text


def test_the_audit_record_and_the_debug_log_name_the_rule(provider, monkeypatch, caplog):
    records = []
    monkeypatch.setattr(AuditLogger, "_enqueue_log", lambda level, entry: records.append(entry))
    with caplog.at_level("DEBUG", logger="llm_shield_proxy.api.main"):
        _send("POST", "/v1/messages", CHAT)
        _send("GET", "/v1/models", **VERSION)
        _send("POST", "/v1/mesages", CHAT)
        monkeypatch.setattr(settings, "GEMINI_API_KEY", None)
        _send("GET", "/v1beta/models")
    seen = [(record["event"], record["status_code"], record["route_rule"]) for record in records]
    assert seen == [
        ("PII_REDACTION_EVENT", 200, "Anthropic's own path"),
        ("PROXY_TRAFFIC_EVENT", 200, "shared path with an anthropic-version header"),
        ("PROXY_TRAFFIC_EVENT", 400, "no rule claims this path"),
        ("PROXY_TRAFFIC_EVENT", 400, "Gemini's own path"),
    ]
    assert "mesages" not in str(records)  # a path that was not scanned is not written
    assert [m for m in caplog.messages if m.startswith("Route rule")] == [f"Route rule: {rule}" for _, _, rule in seen]
    # Rule off: the records have the fields they always had.
    records.clear()
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    _send("POST", "/v1/chat/completions", CHAT)
    _send("GET", "/v1/models")
    assert len(records) == 2 and not any("route_rule" in record for record in records)


@pytest.mark.parametrize("byok", [False, True])
def test_an_api_key_where_only_a_claude_login_is_served(byok, provider, monkeypatch):
    for name, value in {
        "ANTHROPIC_LOGIN_PASSTHROUGH": True, "ANTHROPIC_API_KEY": None, "GEMINI_API_KEY": None, "ENABLE_OPEN_BYOK_PASSTHROUGH": byok,
    }.items():  # fmt: skip
        monkeypatch.setattr(settings, name, value)
    own = {**VERSION, "x-api-key": "sk-ant-api03-callers-own"}
    # Next to the proxy key: refused at once, with what to do.
    response = client.post("/v1/messages", json=CHAT, headers={**own, "X-Shield-Virtual-Key": CLIENT})
    assert response.status_code == 400 and _sent(provider) == []
    message = response.json()["error"]["message"]
    if byok:
        assert "Leave X-Shield-Virtual-Key out to use your own provider key" in message
    else:
        assert response.json()["type"] == "error"
        assert "an API key" in message and "request to /v1/messages" in message and "set ANTHROPIC_API_KEY" in message
    assert "sk-ant-api03" not in response.text
    # Without the proxy key: an unknown caller, unless callers may use their own keys.
    response = client.post("/v1/messages", json=CHAT, headers=own)
    assert response.status_code == (200 if byok else 401)
    assert _sent(provider) == ([("api.anthropic.com", {"x-api-key": "sk-ant-api03-callers-own"})] if byok else [])


# ---- The rule is off ----------------------------------------------------------------------

DEFAULT = "https://api.openai.com"
OFF = {
    "address set": ({"UPSTREAM_BASE_URL": "https://gateway.example"}, "gateway.example", provider_routes.OPERATOR_ADDRESS),
    "address set to the default": ({"UPSTREAM_BASE_URL": DEFAULT}, "api.openai.com", provider_routes.OPERATOR_ADDRESS),
    "only an OpenAI key": (
        {"ANTHROPIC_API_KEY": None, "GEMINI_API_KEY": None}, "api.openai.com", provider_routes.DEFAULT_ADDRESS,
    ),
    "air-gapped": (
        {"AIR_GAPPED_MODE": True, "EGRESS_GATEWAY_URL": "https://127.0.0.1"}, "127.0.0.1", provider_routes.EGRESS_GATEWAY,
    ),
}  # fmt: skip


@pytest.mark.parametrize("path", ["/v1/messages", "/v1/v1/messages", "/v1beta/models/m:generateContent", "/v1/models"])
@pytest.mark.parametrize("name", OFF)
def test_everything_goes_to_one_address_when_the_rule_is_off(name, path, provider, monkeypatch):
    changed, host, rule = OFF[name]
    for setting, value in changed.items():
        monkeypatch.setattr(settings, setting, value)
    route = provider_routes.choose_route(path, {})
    assert (route.rule, route.recorded, route.failover) == (rule, False, True)
    if name == "only an OpenAI key" and path in ("/v1/messages", "/v1beta/models/m:generateContent"):
        return  # refused: the next test
    assert _send("POST", path, CHAT).status_code == 200
    ((sent_to, credentials),) = _sent(provider)
    assert sent_to == host
    assert not {KEYS["ANTHROPIC_API_KEY"], KEYS["GEMINI_API_KEY"]} & {v.removeprefix("Bearer ") for v in credentials.values()}


ONLY_OTHERS = {
    "/v1/messages": "ANTHROPIC_API_KEY", "/v1/messages/count_tokens": "ANTHROPIC_API_KEY",
    "/v1beta/models/m:generateContent": "GEMINI_API_KEY", "/v1/models/m:streamGenerateContent": "GEMINI_API_KEY",
}  # fmt: skip


@pytest.mark.parametrize("path", ONLY_OTHERS)
@pytest.mark.parametrize("held", ["OPENAI_API_KEY", "UPSTREAM_API_KEY", None])
def test_with_an_openai_key_or_none_another_providers_path_is_refused(path, held, provider, monkeypatch):
    for name in KEYS.keys() - {held}:
        monkeypatch.setattr(settings, name, None)
    records = []
    monkeypatch.setattr(AuditLogger, "_enqueue_log", lambda level, entry: records.append(entry))
    error = _send("POST", path, CHAT, **VERSION).json()["error"]
    rule = provider_routes.ANTHROPIC_PATH if "ANTHROPIC" in ONLY_OTHERS[path] else provider_routes.GEMINI_PATH
    assert [record["route_rule"] for record in records] == [rule]
    assert (error["code"], error["type"]) == ("provider_key_missing", "invalid_request_error")
    assert "so nothing was sent" in error["message"] and f"Set {ONLY_OTHERS[path]} on the proxy" in error["message"]
    assert _send("POST", path, CHAT, key="wrong").status_code == 401
    assert _sent(provider) == []
    if held is None:
        response = _send("POST", "/v1/chat/completions", CHAT)
        assert response.status_code == 400 and "Set OPENAI_API_KEY or UPSTREAM_API_KEY" in response.json()["error"]["message"]
        return
    for shared in ("/v1/models", "/v1/files"):  # as before, also with Anthropic's header
        assert _send("GET", shared, **VERSION).status_code == 200
    assert {host for host, _ in _sent(provider)} == {"api.openai.com"}


@pytest.mark.parametrize("path", ["/v1/messages", "/v1beta/models/m:generateContent"])
def test_a_callers_own_key_for_another_provider_is_not_sent_to_openai(path, provider, monkeypatch):
    changed = {**dict.fromkeys(KEYS), "ENABLE_OPEN_BYOK_PASSTHROUGH": True}
    for name, value in changed.items():
        monkeypatch.setattr(settings, name, value)
    for headers in ({"Authorization": "Bearer sk-ant-callers-own"}, {"x-api-key": "sk-ant-callers-own"}):
        response = client.post(path, json=CHAT, headers=headers)
        assert (response.status_code, response.json()["error"]["code"]) == (400, "provider_key_missing")
        assert "Providers on: OpenAI for callers' own provider keys only (OPENAI_API_KEY is not set); off: " in response.text
        assert "callers-own" not in response.text
    assert _sent(provider) == []
    assert _send("POST", "/v1/chat/completions", CHAT, key="sk-proj-callers-own").status_code == 200
    assert _sent(provider) == [("api.openai.com", {"authorization": "Bearer sk-proj-callers-own"})]


def test_an_address_the_client_may_choose_wins(provider, monkeypatch):
    monkeypatch.setattr(settings, "ALLOW_CLIENT_UPSTREAM_OVERRIDE", True)

    async def resolved(hostname):
        return True, "93.184.216.34"

    monkeypatch.setattr("llm_shield_proxy.api.main._resolve_and_validate_hostname", resolved)
    records = []
    monkeypatch.setattr(AuditLogger, "_enqueue_log", lambda level, entry: records.append(entry))
    response = _send("POST", "/v1/messages", CHAT, X_Upstream_Base_Url="https://api.openai.com")
    assert response.status_code == 200, response.text
    assert [record["route_rule"] for record in records] == [provider_routes.CLIENT_ADDRESS]
    (request,) = provider.get_requests()
    assert request.url.host == "93.184.216.34" and request.headers["host"] == "api.openai.com"
    assert request.headers["authorization"] == "Bearer held-openai-0001" and "x-api-key" not in request.headers


def test_a_reload_that_adds_or_removes_the_address_changes_the_routing(app_dir, monkeypatch):  # noqa: F811
    monkeypatch.delenv("UPSTREAM_BASE_URL", raising=False)
    both = "OPENAI_API_KEY=a\nANTHROPIC_API_KEY=b\n"
    _replace(app_dir / ".env", both)
    live = _settings(app_dir, monkeypatch)
    monkeypatch.setattr(provider_routes, "settings", live)

    def address():
        return provider_routes.choose_route("/v1/messages", {}).address

    assert address() == "https://api.anthropic.com"
    _replace(app_dir / ".env", f"{both}UPSTREAM_BASE_URL={DEFAULT}\n")
    _look(live)
    assert address() == DEFAULT
    _replace(app_dir / ".env", both)
    _look(live)
    assert address() == "https://api.anthropic.com"
    # `demo` replaces the settings in one swap, and gives its own address.
    live.use_settings_of(Settings(_env_file=None, ANTHROPIC_API_KEY="b", UPSTREAM_BASE_URL=DEFAULT))  # type: ignore[call-arg]
    assert address() == DEFAULT
