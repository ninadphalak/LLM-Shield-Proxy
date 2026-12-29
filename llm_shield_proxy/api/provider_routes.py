"""Which provider a request goes to. The one place that decides it.

One proxy serves OpenAI, Anthropic and Gemini when it holds a key for Anthropic or Gemini (or
passes a claude.ai login on) and UPSTREAM_BASE_URL is not set: the path the client called names the
provider. In every other set-up all requests go to one address, as before.

`choose_route` answers with a Route or a RouteRefused and nothing else. Each answer has the name of
the rule behind it. A path that no rule claims, or that two claim, is refused: it is never sent to a
provider on a guess. The model name and the value of a key are never read for this.
"""

from __future__ import annotations

from typing import Container, Dict, FrozenSet, List, Mapping, NamedTuple, Optional, Tuple, Union

from llm_shield_proxy.api.upstream_credential import BEARER, provider_key_header
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security import vault_client

OPENAI, ANTHROPIC, GEMINI = "openai", "anthropic", "gemini"
ADDRESSES: Dict[str, str] = {
    OPENAI: "https://api.openai.com",
    ANTHROPIC: "https://api.anthropic.com",
    GEMINI: "https://generativelanguage.googleapis.com",
}
LABELS = {OPENAI: "OpenAI", ANTHROPIC: "Anthropic", GEMINI: "Gemini"}
KEY_SETTINGS = {OPENAI: "OPENAI_API_KEY", ANTHROPIC: "ANTHROPIC_API_KEY", GEMINI: "GEMINI_API_KEY"}

# The names of the rules. They go into the debug log and the audit record.
OPENAI_PATH = "OpenAI's own path"
ANTHROPIC_PATH = "Anthropic's own path"
GEMINI_PATH = "Gemini's own path"
SHARED_ANTHROPIC = "shared path with an anthropic-version header"
SHARED_GEMINI = "shared path with an x-goog-api-key header"
SHARED_OPENAI = "shared path without another provider's header"
NO_RULE = "no rule claims this path"
CLIENT_ADDRESS = "address in X-Upstream-Base-Url"
EGRESS_GATEWAY = "air-gapped mode"
OPERATOR_ADDRESS = "address set by the operator"
DEFAULT_ADDRESS = "default address, no key for a second provider"
_RULE_PROVIDER = {
    OPENAI_PATH: OPENAI,
    SHARED_OPENAI: OPENAI,
    ANTHROPIC_PATH: ANTHROPIC,
    SHARED_ANTHROPIC: ANTHROPIC,
    GEMINI_PATH: GEMINI,
    SHARED_GEMINI: GEMINI,
}
_OWN_PATH = {OPENAI: OPENAI_PATH, ANTHROPIC: ANTHROPIC_PATH, GEMINI: GEMINI_PATH}

# The first word after /v1/ of every path of each API. A word in two lists is a shared path: there a
# header names the provider, by being present. Its value is never read. Anthropic's API requires
# anthropic-version, and a Gemini client sends its key in x-goog-api-key.
_WORDS: Dict[str, FrozenSet[str]] = {
    OPENAI: frozenset(
        "agents assistants audio batches chat chatkit completions containers content_provenance_checks "
        "conversations decisions embeddings evals files fine_tuning images live models moderations organization "
        "projects realtime responses safety skills threads uploads vaults vector_stores videos webhook_endpoints "
        "webhook_event_types".split()
    ),
    ANTHROPIC: frozenset(
        "agents complete compliance deployment_runs deployments dreams environments files memory_stores messages "
        "models organizations sessions skills tunnels user_profiles vaults".split()
    ),
    GEMINI: frozenset(
        "agents auth_tokens batches cachedContents credentials decisions environments fileSearchStores files "
        "interactions models operations triggers tunedModels voices webhooks".split()
    ),
}
# Gemini API methods. After a model's name they make a path Gemini's without the header. A colon alone
# does not: the name of a fine-tuned OpenAI model holds some.
GEMINI_NATIVE_METHODS: FrozenSet[str] = frozenset(
    {"generateContent", "streamGenerateContent", "countTokens", "embedContent", "batchEmbedContents"}
)


class Route(NamedTuple):
    """Where one request goes. `provider` is "" when the path did not decide: the key and its header
    then follow from the address, as before."""

    rule: str
    address: str
    provider: str = ""
    key_header: str = ""
    failover: bool = True
    recorded: bool = False  # the rule's name goes into the audit record

    def key(self) -> Optional[str]:
        """The key of the provider the path named. Read after the role of the caller is known."""
        return provider_key(self.provider) if self.provider else None

    @property
    def own_key_only(self) -> bool:
        """UPSTREAM_API_KEY, also a role's, is OpenAI's here and goes to no other provider."""
        return self.provider not in ("", OPENAI)


class RouteRefused(NamedTuple):
    rule: str
    message: str
    address: str = ""
    provider: str = ""
    recorded: bool = True


def provider_key(provider: str, shared: bool = True) -> Optional[str]:
    """The key for `provider`. Only OpenAI falls back to UPSTREAM_API_KEY, and not without `shared`."""
    names = [KEY_SETTINGS[provider]] + (["UPSTREAM_API_KEY"] if provider == OPENAI and shared else [])
    for name in names:
        key = (settings.ENABLE_VAULT_SECRETS and vault_client.vault_provider.get_secret(name)) or getattr(settings, name, None)
        if key:
            return key
    return None


def provider_is_on(provider: str) -> bool:
    return bool(provider_key(provider)) or (provider == ANTHROPIC and settings.ANTHROPIC_LOGIN_PASSTHROUGH)


def address_is_set() -> bool:
    """The operator set UPSTREAM_BASE_URL, to any value: also to the default one."""
    return "UPSTREAM_BASE_URL" in settings.model_fields_set


def path_decides() -> bool:
    """The path of a request names its provider in this set-up."""
    return not address_is_set() and not settings.AIR_GAPPED_MODE and (provider_is_on(ANTHROPIC) or provider_is_on(GEMINI))


def claims(path: str, headers: Container[str]) -> List[str]:
    """Every rule that claims `path`. Of `headers` only the names are read.

    The path is matched from its start, so a doubled prefix (/v1/v1/messages) is claimed by none.
    """
    parts = path.strip("/").split("/")
    root, word = parts[0], parts[1].partition(":")[0] if len(parts) > 1 else ""
    if root == "v1":
        name, _, method = parts[-1].rpartition(":")
        if word == "models" and len(parts) == 3 and name and method in GEMINI_NATIVE_METHODS:
            return [GEMINI_PATH]
        owners = [provider for provider, words in _WORDS.items() if word in words]
        if len(owners) < 2:
            return [_OWN_PATH[provider] for provider in owners]
        named = [SHARED_ANTHROPIC] if ANTHROPIC in owners and "anthropic-version" in headers else []
        named += [SHARED_GEMINI] if GEMINI in owners and "x-goog-api-key" in headers else []
        return named or ([SHARED_OPENAI] if OPENAI in owners else [])
    if parts == ["api", "hello"]:  # Claude Code's check
        return [ANTHROPIC_PATH]
    if (
        (root in ("v1beta", "v1alpha") and word)
        or (root == "upload" and word in ("v1", "v1beta", "v1alpha"))
        or (root == "ws" and word.startswith("google.ai.generativelanguage."))
    ):
        return [GEMINI_PATH]
    return []


def choose_route(path: str, headers: Mapping[str, str]) -> Union[Route, RouteRefused]:
    """The route of one request. `path` is the decoded path the client called."""
    by_path = path_decides()
    chosen = headers.get("x-upstream-base-url") or ""
    if settings.ALLOW_CLIENT_UPSTREAM_OVERRIDE and chosen.startswith(("http://", "https://")):
        return Route(CLIENT_ADDRESS, settings.UPSTREAM_BASE_URL, recorded=by_path)
    if settings.AIR_GAPPED_MODE:
        return Route(EGRESS_GATEWAY, settings.UPSTREAM_BASE_URL)
    if not by_path:
        return Route(OPERATOR_ADDRESS if address_is_set() else DEFAULT_ADDRESS, settings.UPSTREAM_BASE_URL)

    found = claims(path, headers)
    if len(found) != 1:
        return RouteRefused(
            NO_RULE,
            f"No rule says whether {_shown(path)} is a path of OpenAI, Anthropic or Gemini, so nothing was sent. "
            f"{providers_state()}. Check the path and the client's base URL (it ends in /v1 for OpenAI, and has no "
            "path for Anthropic and Gemini), or set UPSTREAM_BASE_URL on the proxy to send every request to one address.",
        )
    provider = _RULE_PROVIDER[found[0]]
    header = {OPENAI: BEARER, ANTHROPIC: "x-api-key"}.get(provider) or provider_key_header(
        "generativelanguage.googleapis.com", "/" + path.lstrip("/")  # its OpenAI-style paths read Bearer
    )
    return Route(found[0], ADDRESSES[provider], provider, header, failover=provider == OPENAI, recorded=True)


def missing_key_message(route: Route, path: str) -> str:
    """Why a request is refused whose provider the proxy has no key for, and what to do."""
    label, setting = LABELS[route.provider], KEY_SETTINGS[route.provider]
    return (
        f"{_shown(path)} is a path of {label}, and the proxy has no {label} key, so nothing was sent. "
        f"{providers_state()}. Set {setting} on the proxy, or set UPSTREAM_BASE_URL to send every request to one address."
    )


def role_key_message(route: Route, path: str) -> str:
    """Why a caller whose role has its own upstream_api_key gets only OpenAI."""
    label = LABELS[route.provider]
    return (
        f"{_shown(path)} is a path of {label}, and the role of this proxy key has its own upstream_api_key, which is "
        f"sent to OpenAI only. Use a proxy key whose role has no upstream_api_key, or a proxy with UPSTREAM_BASE_URL "
        f"set to the address of {label}."
    )


def providers_state() -> str:
    on, off = providers_on_and_off()
    text = f"Providers on: {', '.join(on)}"
    return f"{text}; off: {', '.join(off)}" if off else text


def providers_on_and_off() -> Tuple[List[str], List[str]]:
    """For a person: the providers this proxy sends to by path, and why it does not send to the others."""
    on, off = [], []
    for provider, label in LABELS.items():
        # Without a key of the proxy, a request may still bring its own credential.
        brings = ["a claude.ai login"] if provider == ANTHROPIC and settings.ANTHROPIC_LOGIN_PASSTHROUGH else []
        brings += ["callers' own provider keys"] if settings.ENABLE_OPEN_BYOK_PASSTHROUGH else []
        if provider_key(provider):
            on.append(label)
        elif brings:
            on.append(f"{label} for {' and '.join(brings)} only ({KEY_SETTINGS[provider]} is not set)")
        else:
            off.append(f"{label} ({KEY_SETTINGS[provider]} is not set)")
    return on, off


def _shown(path: str) -> str:
    return "/" + path.lstrip("/")[:200]
