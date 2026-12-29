"""EXTRA_PROVIDERS: a local model server, a gateway or another provider next to the cloud ones.

`/ollama/v1/...` goes to the address of the entry `ollama`, with that entry's key or with none. Each
request goes in over HTTP and a stub transport records what goes out: the address and every header
that can hold a key.
"""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from llm_shield_proxy.api import main, provider_routes
from llm_shield_proxy.api.upstream_credential import KEY_HEADERS
from llm_shield_proxy.coding_agent import _kept_from_agent
from llm_shield_proxy.core import extra_providers
from llm_shield_proxy.core.config import Settings, request_policy_ctx, settings
from llm_shield_proxy.core.policy_file import PolicyFileError, read_policies
from llm_shield_proxy.core.startup_checks import (
    StartupRefusal,
    _named_provider_lines,
    extra_providers_refusal,
    keys_over_plain_http,
    refusal_before_workers,
    startup_summary,
    validation_error_lines,
)
from llm_shield_proxy.engines import url_scan
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.vault_client import vault_provider

CLIENT = "sk-named-client-one"
CLOUD_KEYS = {
    "OPENAI_API_KEY": "held-openai-0001",
    "ANTHROPIC_API_KEY": "held-anthropic-0001",
    "GEMINI_API_KEY": "held-gemini-0001",
    "UPSTREAM_API_KEY": "held-upstream-0001",
    "FALLBACK_API_KEY": "held-fallback-0001",
}
ENTRIES = {
    "ollama": "http://host.docker.internal:11434",
    "openrouter": "https://openrouter.ai/api/v1 ROUTER_KEY",
    "azure": "https://acme.openai.azure.com AZURE_KEY",
    "team-claude": "https://api.anthropic.com TEAM_KEY",
    "bedrock": "https://bedrock-runtime.us-east-1.amazonaws.com BEDROCK_KEY",
}
EXTRA_KEYS = {name: f"held-{name.lower().replace('_', '-')}-0001" for name in ("ROUTER_KEY", "AZURE_KEY", "TEAM_KEY", "BEDROCK_KEY")}
EMAIL = "maria.lopez@example.org"
CHAT = {"model": "claude-x", "messages": [{"role": "user", "content": f"mail {EMAIL}"}], "max_tokens": 5}

client = TestClient(main.app)


@pytest.fixture(autouse=True)
def one_proxy(monkeypatch):
    values = {
        **CLOUD_KEYS,
        "EXTRA_PROVIDERS": ", ".join(f"{name}={rest}" for name, rest in ENTRIES.items()),
        "_valid_virtual_keys_set": frozenset({CLIENT}),
        "OVERRIDE_CLIENT_AUTH": False,
        "ENABLE_OPEN_BYOK_PASSTHROUGH": False,
        "ANTHROPIC_LOGIN_PASSTHROUGH": False,
        "_flattened_policies": {},
        "_policies_loaded": False,
    }
    for name, value in values.items():
        monkeypatch.setattr(settings, name, value)
    for name, value in EXTRA_KEYS.items():
        monkeypatch.setenv(name, value)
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
    """(address, every credential header) of each request that went out."""
    out = []
    for request in provider.get_requests():
        assert CLIENT not in f"{request.url}{request.headers.raw}" and EMAIL.encode() not in request.content
        out.append((str(request.url), {name: request.headers[name] for name in KEY_HEADERS if name in request.headers}))
    return out


OLLAMA, ROUTER = "http://host.docker.internal:11434", "https://openrouter.ai/api/v1"
AZURE = "https://acme.openai.azure.com"
DEPLOYMENT = "/openai/deployments/my-gpt/chat/completions?api-version=2024-10-21"
ARN = "arn:aws:bedrock:us-east-1:123456789012:inference-profile%2Fus.anthropic.claude-x"
ROUTES = {
    "chat": ("POST", "/ollama/v1/chat/completions", f"{OLLAMA}/v1/chat/completions", {}),
    "responses": ("POST", "/ollama/v1/responses", f"{OLLAMA}/v1/responses", {}),
    "messages": ("POST", "/ollama/v1/messages", f"{OLLAMA}/v1/messages", {}),
    "ollama's own chat": ("POST", "/ollama/api/chat", f"{OLLAMA}/api/chat", {}),
    "models": ("GET", "/ollama/v1/models", f"{OLLAMA}/v1/models", {}),
    "the server's own health page": ("GET", "/ollama/health", f"{OLLAMA}/health", {}),
    "the root": ("GET", "/ollama", f"{OLLAMA}/", {}),
    "a base with v1": ("POST", "/openrouter/v1/chat/completions", f"{ROUTER}/chat/completions",
                       {"authorization": f"Bearer {EXTRA_KEYS['ROUTER_KEY']}"}),
    "azure": ("POST", f"/azure{DEPLOYMENT}", f"{AZURE}{DEPLOYMENT}", {"api-key": EXTRA_KEYS["AZURE_KEY"]}),
    "an anthropic account": ("GET", "/team-claude/v1/models", "https://api.anthropic.com/v1/models",
                             {"x-api-key": EXTRA_KEYS["TEAM_KEY"]}),
    "an encoded slash": ("POST", f"/bedrock/model/{ARN}/converse",
                         f"https://bedrock-runtime.us-east-1.amazonaws.com/model/{ARN}/converse",
                         {"authorization": f"Bearer {EXTRA_KEYS['BEDROCK_KEY']}"}),
}  # fmt: skip


@pytest.mark.parametrize("address", [None, "https://gateway.example"], ids=["no address", "UPSTREAM_BASE_URL set"])
@pytest.mark.parametrize("caller", ["proxy key", "OVERRIDE_CLIENT_AUTH", "shield header", "own key and override"])
@pytest.mark.parametrize("name", ROUTES)
def test_a_named_provider_gets_its_own_key_or_none(name, caller, address, provider, monkeypatch):
    method, path, expected, credentials = ROUTES[name]
    if address:
        monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", address)
    monkeypatch.setattr(settings, "BEDROCK_AUTH", "sigv4")  # a named provider is never signed for
    monkeypatch.setattr(settings, "DEFAULT_UPSTREAM_PROVIDER", "anthropic")  # that is about UPSTREAM_BASE_URL
    headers = {"x-api-key": "callers-1", "x-goog-api-key": "callers-2", "api-key": "callers-3"}
    headers.update({"Cookie": "a=callers-4", "X-Auth-Token": "callers-5", "X-Team-Secret": "callers-6", "X-Team": "blue"})
    key = CLIENT
    if caller == "shield header":
        monkeypatch.setattr(settings, "ANTHROPIC_LOGIN_PASSTHROUGH", True)
        key, headers = "sk-ant-oat01-login", {**headers, "X-Shield-Virtual-Key": CLIENT, "anthropic-beta": "oauth-2025-04-20"}
    elif caller != "proxy key":
        key = "sk-callers-own"
        monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
        monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", caller == "own key and override")
    response = _send(method, path, CHAT if method == "POST" else None, key=key, **headers)
    assert response.status_code == 200, response.text
    assert _sent(provider) == [(expected, credentials)]
    (request,) = provider.get_requests()
    assert "callers-" not in str(request.headers.raw) and request.headers["x-team"] == "blue"


OWN_VERSION = "2024-01-01"
TOOL_CHAT = {**CHAT, "tools": [{"type": "function", "function": {"name": "f", "parameters": {"type": "object"}}}]}


@pytest.mark.parametrize("sent_version", [None, OWN_VERSION], ids=["", "the caller's own version"])
@pytest.mark.parametrize("entry", ["team-claude", "keyless-claude"])
@pytest.mark.parametrize(
    "method, path, body",
    [
        ("GET", "/v1/models", None),
        ("DELETE", "/v1/messages/batches/b_1", None),
        ("POST", "/v1/messages", CHAT),
        ("POST", "/v1/messages", {**CHAT, "stream": True}),
        ("POST", "/v1/messages", {**CHAT, "model": "a-name-without-the-word"}),
        ("POST", "/v1/messages/count_tokens", CHAT),
    ],
)
def test_an_entry_at_anthropic_gets_what_anthropic_requires(method, path, body, entry, sent_version, provider, monkeypatch):
    monkeypatch.setattr(settings, "EXTRA_PROVIDERS", settings.EXTRA_PROVIDERS + ",keyless-claude=https://api.anthropic.com")
    headers = {"anthropic-version": sent_version} if sent_version else {}
    assert _send(method, f"/{entry}{path}", body, **headers).status_code == 200
    key = {"x-api-key": EXTRA_KEYS["TEAM_KEY"]} if entry == "team-claude" else {}
    assert _sent(provider) == [(f"https://api.anthropic.com{path}", key)]
    assert provider.get_requests()[0].headers["anthropic-version"] == (sent_version or settings.ANTHROPIC_API_VERSION)


GEMINI = {"contents": [{"parts": [{"text": f"mail {EMAIL}"}]}]}
SAME_AS_THE_ADDRESS = {
    "messages": ("https://api.anthropic.com", "/v1/messages", CHAT),
    "messages stream": ("https://api.anthropic.com", "/v1/messages", {**CHAT, "stream": True}),
    "openai chat with a claude model": ("https://api.anthropic.com", "/v1/chat/completions", TOOL_CHAT),
    "gemini": ("https://generativelanguage.googleapis.com", "/v1beta/models/m:generateContent", GEMINI),
    "gemini v1": ("https://generativelanguage.googleapis.com", "/v1/models/m:generateContent", GEMINI),
    "gemini stream": ("https://generativelanguage.googleapis.com", "/v1beta/models/m:streamGenerateContent?alt=sse", GEMINI),
    "gemini models": ("https://generativelanguage.googleapis.com", "/v1beta/models", None),
    "gemini in the openai format": ("https://generativelanguage.googleapis.com/v1beta/openai", "/v1/chat/completions", CHAT),
}


@pytest.mark.parametrize("name", SAME_AS_THE_ADDRESS)
def test_an_entry_gets_what_the_same_address_gets_as_upstream_base_url(name, provider, monkeypatch):
    address, path, body = SAME_AS_THE_ADDRESS[name]
    for setting in ("ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.setattr(settings, setting, None)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", EXTRA_KEYS["TEAM_KEY"])
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", address)
    monkeypatch.setattr(settings, "EXTRA_PROVIDERS", f"own={address} TEAM_KEY")
    replies = [_send("POST" if body else "GET", prefix + path, body, X_Session_ID="one") for prefix in ("", "/own")]
    assert [reply.status_code for reply in replies] == [200, 200] and replies[0].text == replies[1].text
    plain, named = provider.get_requests()
    assert _sent(provider)[0] == _sent(provider)[1] and len(_sent(provider)[0][1]) == 1
    assert plain.content == named.content and plain.headers.get("anthropic-version") == named.headers.get("anthropic-version")
    if name == "openai chat with a claude model":
        assert named.url.path == "/v1/messages" and b"input_schema" in named.content
    if "gemini" in name:
        expected = "authorization" if name.endswith("format") else "x-goog-api-key"
        assert expected in named.headers and "anthropic-version" not in named.headers


def test_a_named_provider_on_the_operators_own_bedrock_host_is_not_signed_for(provider, monkeypatch):
    async def sign(request):
        raise AssertionError("signed")

    monkeypatch.setattr(main.bedrock_sigv4, "sign", sign)
    monkeypatch.setattr(settings, "BEDROCK_AUTH", "sigv4")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://bedrock-runtime.us-east-1.amazonaws.com")
    assert _send("POST", "/bedrock/model/m/converse", CHAT).status_code == 200
    assert _sent(provider)[0][1] == {"authorization": f"Bearer {EXTRA_KEYS['BEDROCK_KEY']}"}


def test_a_named_key_is_removed_from_what_a_provider_answers():
    assert set(EXTRA_KEYS.values()) <= set(main._sent_credentials(None))


def test_the_cloud_providers_keep_their_keys(provider):
    for path in ("/v1/chat/completions", "/ollama/v1/chat/completions", "/v1/messages"):
        assert _send("POST", path, CHAT).status_code == 200
    assert _sent(provider) == [
        ("https://api.openai.com/v1/chat/completions", {"authorization": "Bearer held-openai-0001"}),
        (f"{OLLAMA}/v1/chat/completions", {}),
        ("https://api.anthropic.com/v1/messages", {"x-api-key": "held-anthropic-0001"}),
    ]


@pytest.mark.parametrize("cloud", [True, False], ids=["cloud keys", "no cloud key"])
@pytest.mark.parametrize("path", ["/olama/v1/chat/completions", "/Ollama/v1/chat/completions", "/olama%2Fv1/chat/completions", "/api/chat"])
def test_a_misspelt_name_is_refused_with_the_names_there_are(path, cloud, provider, monkeypatch):
    if not cloud:
        for name in CLOUD_KEYS:
            monkeypatch.setattr(settings, name, None)
    response = _send("POST", path, CHAT)
    assert response.status_code == 400 and _sent(provider) == []
    error = response.json()["error"]
    assert error["code"] == "no_provider_for_path" and "/ollama/, /openrouter/, /azure/" in error["message"]
    assert ("Providers on: OpenAI, Anthropic, Gemini." if cloud else "Providers on: none; off: OpenAI") in error["message"]


def test_a_cloud_path_without_its_key_is_not_sent_to_a_named_provider(provider, monkeypatch):
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", None)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", None)
    error = _send("POST", "/v1/messages", CHAT).json()["error"]
    assert error["code"] == "provider_key_missing" and "/ollama/" in error["message"]
    assert _sent(provider) == []


def test_with_an_address_an_unknown_first_word_belongs_to_that_address(provider, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://gateway.example")
    assert _send("POST", "/olama/v1/chat/completions", CHAT).status_code == 200
    assert _sent(provider)[0][0] == "https://gateway.example/olama/v1/chat/completions"


@pytest.mark.parametrize("path", ["/ollama/v1/mcp", "/ollama/v1/guard/x", "/ollama//V1/k8s", "/ollama%2Fv1%2Fmcp"])
def test_the_proxys_own_paths_are_refused_behind_a_name(path, provider):
    assert _send("POST", path, CHAT).status_code == 404
    assert _sent(provider) == []


def test_a_role_with_its_own_key_is_refused(provider, monkeypatch):
    monkeypatch.setattr(settings, "_policies_loaded", True)
    role = {"role_name": "team", "upstream_api_key": "held-role-0001"}
    monkeypatch.setattr(settings, "_flattened_policies", {"default_role": role})
    for name in ("ollama", "openrouter"):
        response = _send("POST", f"/{name}/v1/chat/completions", CHAT)
        assert response.status_code == 403 and "held-role" not in response.text
        assert f"not sent to the provider '{name}'" in response.json()["error"]["message"]
    assert _sent(provider) == []


def test_a_caller_without_a_proxy_key_cannot_use_a_named_provider(provider, monkeypatch):
    assert _send("POST", "/ollama/v1/chat/completions", CHAT, key="sk-proj-own").status_code == 401
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    for name in ("ollama", "openrouter"):
        response = _send("POST", f"/{name}/v1/chat/completions", CHAT, key="sk-proj-own")
        assert (response.status_code, response.json()["error"]["code"]) == (403, "proxy_key_required")
    assert _sent(provider) == []


@pytest.mark.parametrize("stream", [False, True])
def test_a_named_provider_never_fails_over(stream, httpx_mock, monkeypatch):
    for name, value in {"ENABLE_RETRY_FAILOVER": True, "MAX_RETRIES": 0, "FALLBACK_BASE_URL": "https://fallback.example"}.items():
        monkeypatch.setattr(settings, name, value)
    httpx_mock.add_response(status_code=503, is_reusable=True)
    _send("POST", "/ollama/v1/chat/completions", {**CHAT, "stream": stream}, X_Shield_Fallback_Url="https://api.openai.com")
    assert _sent(httpx_mock) == [(f"{OLLAMA}/v1/chat/completions", {})]


@pytest.mark.parametrize("header", ["X-Upstream-Base-Url", "X-Shield-Fallback-Url"])
def test_a_header_cannot_give_a_named_provider_another_address(header, provider, monkeypatch):
    # The header does nothing on any path while ALLOW_CLIENT_UPSTREAM_OVERRIDE is off.
    assert _send("POST", "/ollama/v1/chat/completions", CHAT, **{header: "https://api.openai.com"}).status_code == 200
    assert _sent(provider) == [(f"{OLLAMA}/v1/chat/completions", {})]
    monkeypatch.setattr(settings, "ALLOW_CLIENT_UPSTREAM_OVERRIDE", True)
    error = _send("POST", "/ollama/v1/chat/completions", CHAT, **{header: "https://api.openai.com"}).json()["error"]
    assert error["code"] == "address_is_fixed" and f"Leave out {header}" in error["message"]
    assert len(_sent(provider)) == 1


def test_a_reload_into_air_gapped_mode_refuses_the_named_providers(provider, monkeypatch):
    monkeypatch.setattr(settings, "AIR_GAPPED_MODE", True)
    response = _send("POST", "/ollama/v1/chat/completions", CHAT)
    assert (response.status_code, response.json()["error"]["code"]) == (403, "air_gapped")
    assert _sent(provider) == []


def test_a_key_that_is_gone_is_refused_and_no_other_is_used(provider, monkeypatch):
    monkeypatch.setenv("ROUTER_KEY", " ")
    error = _send("POST", "/openrouter/v1/chat/completions", CHAT).json()["error"]
    assert error["code"] == "provider_key_missing" and "entry 'openrouter'" in error["message"]
    assert _sent(provider) == []


def test_a_key_held_in_vault_is_used(provider, monkeypatch):
    monkeypatch.delenv("ROUTER_KEY")
    monkeypatch.setattr(settings, "ENABLE_VAULT_SECRETS", True)
    monkeypatch.setattr(vault_provider, "_cached_secrets", {"ROUTER_KEY": "held-in-vault"})
    assert extra_providers_refusal(settings, vault_was_read=True) == ""
    assert _send("POST", "/openrouter/v1/chat/completions", CHAT).status_code == 200
    assert _sent(provider)[0][1] == {"authorization": "Bearer held-in-vault"}
    monkeypatch.setattr(vault_provider, "_cached_secrets", {})
    assert extra_providers_refusal(settings) == ""  # Vault was not read yet
    assert "entry 'openrouter'" in extra_providers_refusal(settings, vault_was_read=True)


# ---- The setting --------------------------------------------------------------------------

PASTED = "gsk_PastedKey0001"
BAD = {
    "no name": ("http://localhost:11434", "entry number 1"),
    "a capital letter": ("ok=http://h,Ollama=http://h", "entry number 2"),
    "an underscore": ("my_llm=http://h", "entry number 1"),
    "a reserved name": ("v1=http://h", "'v1' is reserved"),
    "a page of the proxy": ("metrics=http://h", "'metrics' is reserved"),
    "a cloud provider": ("openai=http://h", "'openai' is reserved"),
    "twice": ("a=http://h,a=http://i", "'a' is there twice"),
    "no address": ("a=", "entry 'a' is not an address"),
    "too many words": (f"a=https://h ONE {PASTED}", "entry 'a' is not an address"),
    "no scheme": ("a=localhost:11434", "address of entry 'a'"),
    "another scheme": ("a=ftp://h", "address of entry 'a'"),
    "a password": (f"a=https://u:{PASTED}@h", "address of entry 'a'"),
    "a query": (f"a=https://h/?key={PASTED}", "address of entry 'a'"),
    "a bad port": ("a=http://h:port", "address of entry 'a'"),
    "a key in the place of a name": (f"a=https://h sk-{PASTED}", "write the variable's name there, not the key"),
    "a cloud key": ("a=https://h OPENAI_API_KEY", "OPENAI_API_KEY, which is a setting of the proxy"),
    "a cloud key in lower case": ("a=https://h upstream_api_key", "UPSTREAM_API_KEY, which is a setting of the proxy"),
    "the encryption key": ("a=https://h SHIELD_ENCRYPTION_KEY", "is a setting of the proxy"),
}


@pytest.mark.parametrize("name", BAD)
def test_a_value_that_cannot_be_used_is_refused_and_names_the_entry(name):
    value, expected = BAD[name]
    with pytest.raises(ValidationError) as error:
        Settings(_env_file=None, EXTRA_PROVIDERS=value)  # type: ignore[call-arg]
    (line,) = validation_error_lines(error.value)
    assert line.startswith("Setting EXTRA_PROVIDERS is not valid") and expected in line
    assert PASTED not in line


def test_the_start_is_refused_for_an_empty_key_and_for_air_gapped_mode(monkeypatch):
    assert extra_providers_refusal(settings) == ""
    monkeypatch.setenv("AZURE_KEY", "")
    line = extra_providers_refusal(settings)
    assert "entry 'azure'" in line and "not read from a .env file" in line
    monkeypatch.setattr(settings, "EXTRA_PROVIDERS", f"groq=https://h {PASTED}")
    assert "entry 'groq'" in extra_providers_refusal(settings) and PASTED not in extra_providers_refusal(settings)
    monkeypatch.setattr(settings, "EXTRA_PROVIDERS", "ollama=http://h")
    monkeypatch.setattr(settings, "AIR_GAPPED_MODE", True)
    assert "cannot be used with AIR_GAPPED_MODE" in extra_providers_refusal(settings)


def test_a_start_with_several_workers_or_with_vault_checks_the_keys_too(monkeypatch):
    monkeypatch.setenv("AZURE_KEY", "")
    assert "entry 'azure'" in refusal_before_workers(settings)

    async def nothing_there():
        return None

    monkeypatch.setattr(settings, "ENABLE_VAULT_SECRETS", True)
    monkeypatch.setattr(vault_provider, "fetch_secrets", nothing_there)
    monkeypatch.setattr(vault_provider, "start_background_refresh", lambda: None)
    with pytest.raises(StartupRefusal, match="entry 'azure'"), TestClient(main.app):
        pass


def test_a_role_cannot_hold_the_setting(tmp_path):
    path = tmp_path / "policies.yaml"
    path.write_text("roles:\n  team:\n    EXTRA_PROVIDERS: a=http://h\n", encoding="utf-8")
    with pytest.raises(PolicyFileError, match="not a setting or a key that a role can hold"):
        read_policies(str(path), fail_closed=True)


def test_a_raw_path_with_another_prefix_is_not_used():
    assert provider_routes.without_prefix("ollama/a/b", b"/ollama%2Fa/b", "ollama") == ("a/b", None)
    assert provider_routes.without_prefix("ollama/a/b", b"/ollama/a%2Fb", "ollama") == ("a/b", b"/a%2Fb")


def test_every_page_of_the_proxy_and_first_word_of_a_cloud_path_is_reserved():
    pages = {path.strip("/").split("/")[0] for path in main._route_paths(main.app.routes)}
    words = {word for word in pages | main._OWN_ROOTS if extra_providers._NAME.fullmatch(word)}
    assert words | {"v1", "v1alpha", "v1beta", "upload", "ws"} | set(provider_routes.LABELS) <= extra_providers.RESERVED_NAMES


def test_nothing_changes_without_the_setting(provider, monkeypatch):
    monkeypatch.setattr(settings, "EXTRA_PROVIDERS", " , ")
    message = _send("POST", "/ollama/v1/chat/completions", CHAT).json()["error"]["message"]
    assert "Providers with a name" not in message
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", None)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", None)
    assert not provider_routes.path_decides()
    assert _send("POST", "/ollama/v1/chat/completions", CHAT).status_code == 200
    assert _sent(provider)[0][0] == "https://api.openai.com/ollama/v1/chat/completions"


# ---- What a person can see ----------------------------------------------------------------


def test_the_audit_record_and_the_access_line_name_the_provider(provider, monkeypatch):
    records = []
    monkeypatch.setattr(AuditLogger, "_enqueue_log", lambda level, entry: records.append(entry))
    lines = []

    class Lines(logging.Handler):
        def emit(self, record):
            lines.append(record.getMessage())

    access = logging.getLogger("uvicorn.access")
    handler = Lines()
    access.addHandler(handler)
    monkeypatch.setattr(access, "level", logging.INFO)

    async def with_access_line(scope, receive, send):
        async def noted(message):
            if message["type"] == "http.response.start":
                access.info('%s - "%s %s HTTP/%s" %d', "c", scope["method"], scope["path"], "1.1", message["status"])
            await send(message)

        await app_stack(scope, receive, noted)

    # The server writes its line inside the outermost layer's task, as uvicorn does.
    state_layer = url_scan.LogStateMiddleware(with_access_line)
    app_stack = main.app
    outer = TestClient(state_layer)
    try:
        for method, path in (("POST", "/ollama/v1/chat/completions"), ("GET", "/ollama/v1/models"), ("GET", "/v1/models")):
            outer.request(method, path, json=CHAT if method == "POST" else None, headers={"Authorization": f"Bearer {CLIENT}"})
    finally:
        access.removeHandler(handler)
    seen = [(r["event"], r["path"], r["route_rule"], r.get("upstream_provider")) for r in records]
    assert [entry[2:] for entry in seen] == [
        ("named provider ollama", "ollama"), ("named provider ollama", "ollama"), ("shared path without another provider's header", None),
    ]  # fmt: skip
    assert "upstream_provider" not in records[2]
    assert [line.split()[3] for line in lines] == ["/ollama/v1/chat/completions", "/ollama/v1/models", "/v1/models"]


def test_the_start_up_lines_name_each_provider_and_no_key():
    lines = _named_provider_lines(settings)
    assert lines[:3] == [
        "  Named provider ollama: http://host.docker.internal:11434, no key",
        "  Named provider openrouter: https://openrouter.ai/api/v1, key from ROUTER_KEY",
        "  Named provider azure: https://acme.openai.azure.com, key from AZURE_KEY",
    ]
    assert set(lines) <= set(startup_summary(settings, pii_engine).splitlines())
    assert not any(value in "".join(lines) for value in EXTRA_KEYS.values())


@pytest.mark.parametrize(
    "entry, warned",
    [
        ("a=http://litellm:4000 A_KEY", True), ("a=http://10.0.0.5 A_KEY", True), ("a=http://localhost.example A_KEY", True),
        ("a=https://litellm A_KEY", False), ("a=http://litellm:4000", False), ("a=http://localhost:1 A_KEY", False),
        ("a=http://127.0.0.1:1 A_KEY", False), ("a=http://[::1]:1 A_KEY", False), ("a=http://host.docker.internal:1 A_KEY", False),
    ],
)  # fmt: skip
def test_a_key_over_plain_http_to_another_computer_gets_one_warning(entry, warned, monkeypatch):
    monkeypatch.setattr(settings, "EXTRA_PROVIDERS", entry)
    assert ("the key of a goes over plain http" in keys_over_plain_http(settings)) is warned


def test_the_command_that_starts_a_coding_agent_keeps_the_named_keys_from_it():
    environ = {"extra_providers": "a=http://h ROUTER_KEY, b=http://i azure_key,c=http://j", "Router_Key": "1", "AZURE_KEY": "2", "MINE": "3"}
    assert _kept_from_agent(environ) == ["AZURE_KEY", "Router_Key", "extra_providers"]


# ---- UPSTREAM_BASE_URL without a key --------------------------------------------------------

LOCAL = ["localhost:11434", "127.0.0.1:1", "[::1]:1", "10.1.2.3", "192.168.1.5:8080", "172.17.0.1", "host.docker.internal:11434",
         "ollama:11434", "my_llm-2", "LocalHost.", "app.localhost", "[fd00::1]"]  # fmt: skip
NOT_LOCAL = ["api.openai.com", "gateway.example", "8.8.8.8", "134744072", "0x8080808", "169.254.169.254", "[2606:4700::1]",
             "[::ffff:8.8.8.8]", "localhost.example", "ollama.internal", "172.32.0.1"]  # fmt: skip


@pytest.mark.parametrize("host", LOCAL + NOT_LOCAL)
def test_without_a_key_only_a_local_address_is_called_and_gets_no_key(host, provider, monkeypatch):
    for name in CLOUD_KEYS:
        monkeypatch.setattr(settings, name, None)
    monkeypatch.setattr(settings, "EXTRA_PROVIDERS", "")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", f"http://{host}/v1")
    response = _send("POST", "/v1/chat/completions", CHAT, Cookie="a=callers-1", X_Auth_Token="callers-2")
    if host in LOCAL:
        assert response.status_code == 200, response.text
        ((_, credentials),) = _sent(provider)
        assert credentials == {} and b"callers-" not in b"".join(b"".join(pair) for pair in provider.get_requests()[0].headers.raw)
    else:
        assert response.status_code == 400 and _sent(provider) == []
        error = response.json()["error"]
        assert error["code"] == "provider_key_missing"
        assert "Set UPSTREAM_API_KEY" in error["message"] or "Set OPENAI_API_KEY or UPSTREAM_API_KEY" in error["message"]
        assert "EXTRA_PROVIDERS" in error["message"]


@pytest.mark.parametrize("host, status", [("localhost:11434", 200), ("gateway.example", 400)])
@pytest.mark.parametrize("signed_in", [False, True])
def test_a_local_address_is_called_without_a_key_also_when_a_login_is_allowed(signed_in, host, status, provider, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    monkeypatch.setattr(settings, "ANTHROPIC_LOGIN_PASSTHROUGH", True)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", f"http://{host}")
    headers = {"X-Shield-Virtual-Key": CLIENT, "anthropic-beta": "oauth-2025-04-20"} if signed_in else {}
    response = _send("POST", "/v1/messages", CHAT, key="sk-ant-oat01-login" if signed_in else CLIENT, **headers)
    assert response.status_code == status, response.text
    assert _sent(provider) == ([(f"http://{host}/v1/messages", {})] if status == 200 else [])
    assert status == 200 or "claude.ai login" in response.json()["error"]["message"]


def test_with_a_key_a_local_address_gets_it_as_before(provider, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "http://localhost:11434")
    assert _send("POST", "/v1/chat/completions", CHAT, X_Auth_Token="kept").status_code == 200
    assert _sent(provider)[0][1] == {"authorization": "Bearer held-upstream-0001"}
    assert provider.get_requests()[0].headers["x-auth-token"] == "kept"


def test_a_stranger_does_not_reach_a_local_address(provider, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "http://localhost:11434")
    assert _send("POST", "/v1/chat/completions", CHAT, key="sk-unknown").status_code == 401
    assert _sent(provider) == []
