"""Enterprise Configuration Module for LLM-Shield-Proxy.

Centralizes documented environment variables and runtime settings using Pydantic Settings.
"""

from __future__ import annotations

import contextvars
import hashlib
import io
import logging
import os
import re
import secrets
import threading
import types
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal, NamedTuple, Optional, Set, cast

from pydantic import Field, field_validator, model_validator
from pydantic_core import PydanticCustomError
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

from llm_shield_proxy.core.built_in_defaults import only_defaults
from llm_shield_proxy.core.profile_file import ProfileFile

logger = logging.getLogger(__name__)
_config_reload_lock: threading.Lock = threading.Lock()
_REPO_ROOT: Path = Path(__file__).resolve().parent.parent
_ENV_FILE_PATH: str = str(_REPO_ROOT / ".env")

# Key prefixes that look enough like a real provider credential to be forwarded as
# BYOK when ENABLE_OPEN_BYOK_PASSTHROUGH is on. This is a shape check, never an
# authentication decision -- see that flag's description. Operators override the
# list with BYOK_KEY_PREFIXES rather than editing it here, because the set of
# providers a deployment fronts is a deployment fact, not a property of the proxy.
DEFAULT_BYOK_KEY_PREFIXES: tuple[str, ...] = (
    "sk-proj-",  # OpenAI
    "sk-ant-",  # Anthropic
    "AIza",  # Google AI Studio / Gemini
    "sk-or-v1-",  # OpenRouter
)

# Keys whose values carry structure rather than prose. Rewriting one does not
# protect anybody and can break the request: a tool stops routing, a schema stops
# validating, a model name stops resolving. Operators extend this with
# PAYLOAD_PROTECTED_KEYS rather than editing it here.
#
# `enum` is deliberately NOT here. An enum value can be an email, and skipping it sent
# that to the provider in clear. Tokenising it keeps the schema consistent (the same
# value always gets the same token within a vault), and the model's tool arguments are
# rehydrated on every path, so the application still receives a value its enum allows.
DEFAULT_PROTECTED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "model",
        "type",
        "role",
        "format",
        "object",
        "index",
        "finish_reason",
        "$ref",
        "$schema",
        "mime_type",
        "encoding_format",
    }
)


# Query parameters the provider routes forward under QUERY_FORWARD=allowlist (case-sensitive),
# each with the shape its value must have (a regular expression the whole decoded value must
# match; query_scan drops a value that does not, reason unexpected_value). The provider and
# route of the public API reference that uses each name are in the comment beside it.
# Opaque cursors and object ids (OPAQUE_QUERY_PARAMETERS) cannot be told from a random secret;
# query_scan also drops known key formats, bare numbers and IPv4 addresses there.
# Not built in, an operator adds them with QUERY_FORWARD_ALLOW: `filter` (Gemini, Vertex AI,
# OpenAI list filters: an expression that can hold a name), `metadata[...]`, `readMask`,
# `orderBy`, `search`, `created_after`, `upload_id`, `upload_protocol`, OpenRouter's `id`.
# Ollama's API takes no query parameters on the routes its clients call.
_QUERY_BOOL = "true|false"
_QUERY_COUNT = r"\d{1,6}"
_QUERY_WORD = r"[a-z][a-z0-9_\-]{0,31}"
_QUERY_OPAQUE = r"[A-Za-z0-9._\-/+=]{1,256}"
_QUERY_FIELD_PATH = r"(?=.{1,128}$)[a-z_]+(?:\[\*\])?(?:\.[a-z_]+(?:\[\*\])?)*"
QUERY_VALUE_SHAPES: dict[str, str] = {
    "alt": "json|media|proto|sse",  # Gemini, Vertex AI: :streamGenerateContent (alt=sse)
    "api-version": r"\d{4}-\d{2}-\d{2}(?:-[a-z]+)?|preview|latest|v\d+(?:\.\d+)?",  # Azure OpenAI: every route
    "beta": _QUERY_BOOL,  # Anthropic SDK beta calls: /v1/messages, /v1/models
    "stream": _QUERY_BOOL,  # OpenAI: GET /v1/responses/{id}
    "include_obfuscation": _QUERY_BOOL,  # OpenAI: GET /v1/responses/{id}
    "created_by_me": _QUERY_BOOL,  # Mistral: GET /v1/fine_tuning/jobs, /v1/batch/jobs
    "default_only": _QUERY_BOOL,  # Cohere: GET /v1/models
    # OpenAI list routes (files, batches, fine_tuning/jobs, vector_stores, chat/completions,
    # responses/{id}/input_items, conversations/{id}/items, assistants, messages, runs);
    # Anthropic: /v1/models, /v1/messages/batches, /v1/files; Cohere: /v1/datasets.
    "limit": _QUERY_COUNT,
    "page": _QUERY_COUNT,  # Mistral: /v1/files, /v1/fine_tuning/jobs, /v1/batch/jobs
    "page_size": _QUERY_COUNT,  # Mistral lists; Cohere: GET /v1/models
    "pageSize": _QUERY_COUNT,  # Gemini, Vertex AI lists
    "offset": _QUERY_COUNT,  # Cohere: GET /v1/datasets
    "starting_after": _QUERY_COUNT,  # OpenAI: GET /v1/responses/{id}, a stream sequence number
    "expiry": _QUERY_COUNT,  # Mistral: GET /v1/files/{id}/url, hours
    "start_time": r"\d{1,10}",  # OpenAI: organization usage and costs, Unix seconds
    "order": "asc|desc",  # OpenAI list routes
    "order_by": _QUERY_WORD,  # OpenAI: GET /v1/evals (created_at, updated_at)
    "bucket_width": "1m|1h|1d",  # OpenAI: organization usage
    "group_by[]": _QUERY_WORD,  # OpenAI: organization usage (project_id, model, ...)
    "variant": "video|thumbnail|spritesheet",  # OpenAI: GET /v1/videos/{id}/content
    "purpose": _QUERY_WORD,  # OpenAI, Mistral: GET /v1/files
    "status": r"[A-Za-z][A-Za-z_]{0,39}",  # Mistral: job lists (QUEUED, RUNNING, ...)
    "endpoint": _QUERY_WORD,  # Cohere: GET /v1/models (chat, embed, rerank, ...)
    "source": _QUERY_WORD,  # Anthropic: GET /v1/skills; Mistral: GET /v1/files
    "sample_type": _QUERY_WORD,  # Mistral: GET /v1/files
    "validationStatus": _QUERY_WORD,  # Cohere: GET /v1/datasets
    "datasetType": r"[a-z][a-z0-9\-]{0,63}",  # Cohere: GET /v1/datasets
    "category": _QUERY_WORD,  # OpenRouter: GET /api/v1/models
    "supported_parameters": r"[a-z_]{1,64}(?:,[a-z_]{1,64}){0,15}",  # OpenRouter: GET /api/v1/models
    "view": r"[A-Z][A-Z_]{0,63}",  # Vertex AI: publishers/*/models/* get
    "include": _QUERY_FIELD_PATH,  # OpenAI: GET /v1/responses/{id}, input_items, run steps
    "include[]": _QUERY_FIELD_PATH,
    "updateMask": r"(?=.{1,128}$)[A-Za-z_]+(?:\.[A-Za-z_]+)*(?:,[A-Za-z_]+(?:\.[A-Za-z_]+)*)*",  # Gemini: PATCH cachedContents
    # A model id. A fine-tuned model's suffix is chosen by the caller (ft:...:acme:<suffix>:...).
    "model": r"[A-Za-z0-9._:/\-]{1,128}",  # OpenAI: GET /v1/chat/completions; Mistral: job lists
    "after": _QUERY_OPAQUE,  # OpenAI list routes: an object id
    "before": _QUERY_OPAQUE,  # OpenAI list routes: an object id
    "after_id": _QUERY_OPAQUE,  # Anthropic list routes: an object id
    "before_id": _QUERY_OPAQUE,  # Anthropic list routes: an object id
    "run_id": _QUERY_OPAQUE,  # OpenAI: GET /v1/threads/{id}/messages
    "pageToken": _QUERY_OPAQUE,  # Gemini, Vertex AI lists: an opaque cursor
    "page_token": _QUERY_OPAQUE,  # Cohere: GET /v1/models: an opaque cursor
}
BUILTIN_QUERY_PARAMETERS: frozenset[str] = frozenset(QUERY_VALUE_SHAPES)
OPAQUE_QUERY_PARAMETERS: frozenset[str] = frozenset(
    {"after", "before", "after_id", "before_id", "run_id", "pageToken", "page_token", "model"}
)

# A query parameter name that carries a credential: never forwarded, and refused in
# QUERY_FORWARD_ALLOW. A name is split into parts on - _ . [ ] and at camelCase boundaries.
# Short words count only as a whole part: as text inside a longer part they are common
# ("monkey", "design", "encoding", "author", "barcode"). Long words are unmistakable and count
# anywhere in the name with the separators removed ("usersessionid", "x-mypassword").
# So "country_code" is refused: "code" as a whole part is an OAuth code. So is "tokenizer".
# `nonce` is not a credential. The built-in names pageToken and page_token are cursors: the
# built-in table wins for exactly those names, and an operator can never add a refused name.
_CREDENTIAL_QUERY_WORDS = frozenset(
    {"key", "keyid", "keys", "apikey", "sig", "sas", "pwd", "pass", "passwd", "pin", "otp", "totp", "mfa",
     "code", "auth", "oauth", "jwt", "sid", "secret", "token", "cookie", "bearer", "hmac", "session",
     "password", "signature", "credential", "credentials", "assertion", "passphrase", "authorization"}
)
_CREDENTIAL_QUERY_SUBSTRINGS = (
    "password", "passwd", "passphrase", "secret", "signature", "credential", "cookie", "bearer",
    "assertion", "session", "hmac", "token", "apikey", "accesskey", "privatekey", "authorization",
    "subscriptionkey",
)
_NAME_PART_SEPARATORS = re.compile(r"[-_.\[\]\s]+")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def is_credential_query_name(name: str) -> bool:
    parts = [part.lower() for piece in _NAME_PART_SEPARATORS.split(name) for part in _CAMEL_BOUNDARY.split(piece) if part]
    folded = "".join(parts)
    return any(part in _CREDENTIAL_QUERY_WORDS for part in parts) or any(
        word in folded for word in _CREDENTIAL_QUERY_SUBSTRINGS
    )


def query_allow_names(configured: Any) -> list[str]:
    """The names of a QUERY_FORWARD_ALLOW value: a comma-separated string or a list (a YAML
    list in policies.yaml). Any other type gives no names (the caller warns)."""
    if isinstance(configured, str):
        parts: list[Any] = configured.split(",")
    elif isinstance(configured, (list, tuple)):
        parts = list(configured)
    else:
        return []
    return [part.strip() for part in parts if isinstance(part, str) and part.strip()]


def credential_query_names(configured: Any) -> list[str]:
    """The names in a QUERY_FORWARD_ALLOW value that carry a credential (built-in names excepted)."""
    return [
        name
        for name in query_allow_names(configured)
        if name not in BUILTIN_QUERY_PARAMETERS and is_credential_query_name(name)
    ]


# The words SHIELD_DEFAULT_MASKING_MODE takes, in any case: those of engines/masking.py MaskingMode,
# which reads the live settings and so cannot be imported here.
MASKING_MODES: tuple[str, ...] = ("SYNTHETIC", "STRUCTURAL_TAG", "SCRUB", "STATELESS_CRYPTO", "HMAC")

# What each SHIELD_PROFILE sets, where the operator did not set it. "balanced" is the defaults.
# The table in website/docs/deployment.md ("How strict: profiles") shows the same values.
PROFILES: dict[str, dict[str, Any]] = {
    "strict": {"ENABLE_RESPONSE_PII_REDACTION": True, "UNMAPPED_BLOB_POLICY": "block"},
    "balanced": {},
    "permissive": {"SHIELD_FAILURE_MODE": "FAIL_OPEN", "NER_PLUGIN_ON_ERROR": "warn"},
}


def profile_values(profile: str) -> dict[str, Any]:
    """The settings of a SHIELD_PROFILE: of a built-in name, or of a profile file that was read."""
    return profile.values if isinstance(profile, ProfileFile) else PROFILES[profile]


def _parse_virtual_keys(value: Optional[str]) -> frozenset[str]:
    return frozenset(k.strip() for k in (value or "").split(",") if k.strip())


def _existing_files(paths: list[str]) -> list[str]:
    """Absolute paths of the files that exist, in order, without repeats."""
    found = [os.path.abspath(path) for path in paths if path and os.path.isfile(path)]
    return list(dict.fromkeys(found))


def _env_file_paths(has_yaml: bool) -> list[str]:
    """The .env files a load reads, in order: a later one wins. Without config.yaml the nearest
    .env above the working directory is one of them."""
    paths = [_ENV_FILE_PATH, ".env"]
    if not has_yaml:
        try:
            from dotenv import find_dotenv

            found = find_dotenv(usecwd=True)
            if found:
                paths.append(found)
        except Exception:  # nosec B110 noqa: S110
            pass
    return paths


# While a reload builds the new settings: the content of the .env files, in order. The files are
# then not opened again, so what was compared is what is applied, and a deleted file still counts.
_env_file_contents: contextvars.ContextVar[Optional[list[bytes]]] = contextvars.ContextVar(
    "env_file_contents", default=None
)


def _parse_env_files(contents: list[bytes]) -> dict[str, Optional[str]]:
    """As pydantic-settings reads the files themselves: UTF-8, names in lower case, a later file wins."""
    from dotenv import dotenv_values

    values: dict[str, Optional[str]] = {}
    for content in contents:
        parsed = dotenv_values(stream=io.StringIO(content.decode("utf-8"), newline=None))
        values.update((name.lower(), value) for name, value in parsed.items())
    return values


def _file_that_sets(name: str, config_path: Optional[str], env_files: list[str]) -> str:
    """The file a setting came from: config.yaml, else the last .env that names it.

    Only the names in each file are compared; no value is kept.
    """
    if config_path:
        return os.path.abspath(config_path)
    try:
        from dotenv import dotenv_values
    except ImportError:  # pragma: no cover - python-dotenv is a dependency
        return ""
    for path in reversed(_existing_files(env_files)):
        try:
            names = {key.upper() for key in dotenv_values(path)}
        except Exception:  # nosec B112 noqa: S112 - an unreadable file names nothing
            continue
        if name.upper() in names:
            return path
    return ""


# Settings that no longer exist, with the release that removed them. extra="ignore" drops
# an unknown name without a word, so removed_settings_text() looks for these.
REMOVED_SETTINGS = {"ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY": "1.9.0"}


def _names_given_a_value(path: str) -> set[str]:
    """The setting names a .env file or config.yaml gives a value, upper case. No value is kept."""
    try:
        items: Any
        if os.path.basename(path) == "config.yaml":
            import yaml

            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            items = data.items() if isinstance(data, dict) else ()
        else:
            from dotenv import dotenv_values

            items = dotenv_values(path, encoding="utf-8").items()
        return {str(key).upper() for key, value in items if value not in (None, "")}
    except Exception:  # nosec B110 noqa: S110 - an unreadable file names nothing
        return set()


# Names that .env.example and docker-compose.yml put in a settings file for other programs:
# docker compose reads SHIELD_VIRTUAL_KEY from .env to fill VALID_VIRTUAL_KEYS, and the
# Kubernetes example reads K8S_SIDECAR_IMAGE. They are not settings of the proxy and are not
# reported as unknown. Every other name those two files use is a field of Settings.
NAMES_FOR_OTHER_PROGRAMS = frozenset({"SHIELD_VIRTUAL_KEY", "K8S_SIDECAR_IMAGE"})

# Closest-name cutoff for "did you mean" (difflib ratio, 0 to 1).
_SUGGESTION_CUTOFF = 0.85

# In the environment a name near one of these settings is more likely another program's (LOGLEVEL).
_COMMON_SETTING_NAMES = frozenset({"HOST", "PORT", "WORKERS", "LOG_LEVEL"})
# Read from the process environment by the code that uses it (the MCP route), never from a settings file.
ENVIRONMENT_ONLY_SETTINGS = frozenset({"UPSTREAM_MCP_BASE_URL"})
# Names that are not misspellings: the ones above and two of other tools. In the environment so is
# any name with the prefix of a provider's SDK or of the platform.
_KNOWN_ENVIRONMENT_NAMES = NAMES_FOR_OTHER_PROGRAMS | ENVIRONMENT_ONLY_SETTINGS | {"VAULT_ROLE", "TELEMETRY_DISABLED"}
_PREFIXES_OF_OTHER_PROGRAMS = (
    "ANTHROPIC_", "OPENAI_", "GEMINI_", "GOOGLE_", "AZURE_", "AWS_", "HF_", "OTEL_", "KUBERNETES_", "DOCKER_", "PYTHON",
)


def _names_in_file(path: str) -> list[str]:
    """Every setting name a .env file or config.yaml holds, as written. No value is kept."""
    if os.path.basename(path) == "config.yaml":
        import yaml

        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return [str(key) for key in data] if isinstance(data, dict) else []
    from dotenv import dotenv_values

    return [str(key) for key in dotenv_values(path, encoding="utf-8")]


def unknown_setting_names(paths: Any) -> list[tuple[str, str, str]]:
    """(file, name, closest setting or "") for each name in `paths` that is not a setting.

    Only files are read; see misspelt_environment_names() for the environment. Names compare in upper case, as
    pydantic-settings does. Never raises: a file that cannot be read names nothing.
    """
    import difflib

    fields = {name.upper() for name in Settings.model_fields}
    near = sorted(fields | ENVIRONMENT_ONLY_SETTINGS)
    found: list[tuple[str, str, str]] = []
    for path in paths:
        try:
            names = _names_in_file(path)
        except Exception:  # nosec B112 noqa: S112 - an unreadable file is reported elsewhere
            continue
        for name in dict.fromkeys(names):
            upper = name.upper()
            if upper in fields or upper in NAMES_FOR_OTHER_PROGRAMS:
                continue
            known = upper in _KNOWN_ENVIRONMENT_NAMES
            close = [] if known else difflib.get_close_matches(upper, near, n=1, cutoff=_SUGGESTION_CUTOFF)
            found.append((str(path), name, close[0] if close else ""))
    return found


def misspelt_environment_names() -> list[tuple[str, str]]:
    """(name, closest setting) for each environment variable that is nearly a setting's name.

    Every other name is another program's and is not reported. No value is kept.
    """
    import difflib

    fields = {name.upper() for name in Settings.model_fields}
    near = sorted((fields | ENVIRONMENT_ONLY_SETTINGS) - _COMMON_SETTING_NAMES)
    found: list[tuple[str, str]] = []
    for name in sorted(name for name, value in os.environ.items() if value):
        known = name.upper() in fields | _KNOWN_ENVIRONMENT_NAMES
        if not known and not name.upper().startswith(_PREFIXES_OF_OTHER_PROGRAMS):
            close = difflib.get_close_matches(name.upper(), near, n=1, cutoff=_SUGGESTION_CUTOFF)
            found += [(name, close[0])] if close else []
    return found


def removed_settings_text(paths: Any) -> str:
    """One sentence per removed setting still given a value, naming every place: the
    environment and each of `paths` (.env files, config.yaml). Empty when none is set."""
    env_names = {key.upper() for key, value in os.environ.items() if value}
    in_files = [(path, _names_given_a_value(path)) for path in paths]
    sentences = []
    for name, version in REMOVED_SETTINGS.items():
        places = ["the environment"] if name in env_names else []
        places += [path for path, names in in_files if name in names]
        if places:
            sentences.append(f"{name} was removed in {version} and has no effect; remove it from {' and '.join(places)}.")
    return " ".join(sentences)


def _not_applied(path: str) -> str:
    return f"Settings file {path} was not applied" if path else "A settings file was not applied"


def _rejected_file_line(
    errors: Any, source: Any, has_yaml: bool, config_path: str, env_files: list[str], base_files: list[str]
) -> str:
    """One line for a load pydantic rejected: the file, the setting and why, never the value."""
    from llm_shield_proxy.core.startup_checks import validation_message

    first = errors[0]
    # Only the setting's name (location[0]) is shown: a deeper part can be a key inside it.
    location = first.get("loc") or ()
    message = validation_message(first, own_rules=True)
    more = f" ({len(errors) - 1} more problem(s) after this one)" if len(errors) > 1 else ""
    if location:
        name = str(location[0])
        fix = "Fix the file, or the path in SHIELD_PROFILE." if first.get("type") == "profile_file" else f"Fix {name} in that file or remove it from the file."
        return (
            f"{_not_applied(source(name))}: setting {name} is not valid: {message}{more}. {fix}"
        )
    # A rule across several settings: name the files this load added to the first one.
    added = [f for f in _existing_files(env_files + ([config_path] if has_yaml else [])) if f not in base_files]
    return f"{_not_applied(', '.join(added))}: {message}{more}. Fix the settings it names in that file."


class Settings(BaseSettings):
    """Centralized, validated runtime configuration schema for LLM-Shield-Proxy."""

    # AST Parser Protections
    AST_MAX_DEPTH: int = Field(default=40, description="Max allowed depth of JSON payload")
    AST_BRACKET_MULTIPLIER: int = Field(default=10, description="Heuristic multiplier for total brackets vs depth to prevent JSON bombs")

    # Server Configuration
    # Security Note: Binding to 0.0.0.0 is explicitly required for Docker container deployments
    HOST: str = Field(default="0.0.0.0", description="Proxy listen host")  # nosec B104 # noqa: S104
    PORT: int = Field(default=8000, description="Proxy listen port")
    WORKERS: int = Field(default=1, description="Number of uvicorn worker processes")
    LOG_LEVEL: str = Field(default="INFO", description="Standard logging level")
    AUDIT_LOG_FORMAT: Literal["STANDARD", "RFC6902_DIFF"] = Field(
        default="STANDARD", description="Format for audit logs (STANDARD or RFC6902_DIFF)"
    )
    FIPS_STRICT_MODE: bool = Field(default=True, description="Strict fail-closed for FIPS tests")
    AUDIT_SIGNING_PRIVATE_KEY: Optional[str] = Field(
        default=None,
        description=(
            "Ed25519 private key used to sign audit receipts, as a PEM string or a "
            "32-byte seed (base64 or hex). An ephemeral key is generated at startup if unset "
            "(receipts remain internally verifiable but are not stable across restarts). "
            "A value that is not such a key fails startup."
        ),
    )
    AUDIT_SIGNING_KEY_FILE: Optional[str] = Field(
        default=None,
        description=(
            "Path to an Ed25519 private key mounted by the operator's secret manager. "
            "Takes precedence over AUDIT_SIGNING_PRIVATE_KEY and fails startup if unreadable or invalid."
        ),
    )
    AUDIT_DURABILITY: Literal["best_effort", "durable", "required"] = Field(
        default="best_effort",
        description=(
            "Audit delivery mode. best_effort preserves non-blocking stdout behavior; durable/required "
            "require AUDIT_DURABLE_PATH and never silently drop records."
        ),
    )
    AUDIT_DURABLE_PATH: Optional[str] = Field(
        default=None,
        description="Append-only JSONL path for durable audit evidence; supports {instance_id} and {pid} tokens.",
    )
    AUDIT_DURABLE_FSYNC: bool = Field(default=True, description="fsync each durable audit record before acknowledgement")
    AUDIT_ENQUEUE_TIMEOUT_SECONDS: float = Field(
        default=5.0, description="Maximum wait for durable/required audit queue acknowledgement"
    )
    ENABLE_EXT_PROC: bool = Field(default=True, description="Enable Envoy ext_proc gRPC hook")
    EXT_PROC_SOCK_PATH: str = Field(
        default="/var/run/llm-shield/ext_proc.sock", description="Path to the ext_proc UDS socket"
    )

    # Upstream Provider Configuration
    DEFAULT_UPSTREAM_PROVIDER: Literal["openai", "azure", "anthropic", "bedrock"] = Field(
        default="openai", description="Default upstream provider type"
    )
    ANTHROPIC_API_VERSION: str = Field(default="2023-06-01", description="Anthropic API version header")
    ANTHROPIC_ADAPTER_ALL_ROUTES: bool = Field(
        default=False,
        description=(
            "Convert every request bound for an Anthropic host with the OpenAI-to-Anthropic adapter, "
            "as 1.8.0 did. Off: only chat/completions requests are converted, and a native "
            "/v1/messages request goes up in its own format."
        ),
    )
    AWS_REGION: str = Field(
        default="us-east-1",
        description=(
            "AWS Region a Bedrock request is signed for under BEDROCK_AUTH=sigv4 when the host name "
            "does not say it (bedrock-runtime.<region>.amazonaws.com does)."
        ),
    )
    BEDROCK_AUTH: Literal["api_key", "sigv4"] = Field(
        default="api_key",
        description=(
            "How a request to a Bedrock runtime host is authenticated. 'api_key': with a provider key "
            "(a Bedrock API key), like any other provider. 'sigv4': signed with AWS Signature Version 4 "
            "using the proxy's own AWS credentials (environment, profile, ECS task role, EKS pod role or "
            "instance role), after redaction, and no provider key is added. Only https requests to the "
            "Bedrock host in UPSTREAM_BASE_URL or FALLBACK_BASE_URL are signed, and only when the proxy "
            "supplies the credential (a virtual key or OVERRIDE_CLIENT_AUTH). Needs botocore."
        ),
    )
    UPSTREAM_BASE_URL: str = Field(
        default="https://api.openai.com",
        description=(
            "The address every request goes to. When it is not set, and the proxy has ANTHROPIC_API_KEY or "
            "GEMINI_API_KEY (or EXTRA_PROVIDERS is set, or ANTHROPIC_LOGIN_PASSTHROUGH is on), the path of each "
            "request names its provider: OpenAI, Anthropic, Gemini or a named one. Set it, also to its default value, to send everything to one address."
        ),
    )
    EXTRA_PROVIDERS: str = Field(
        default="",
        description=(
            "Providers with a name next to the cloud ones, such as a local model server: name=address, then "
            "optionally a space and the name of the environment variable that holds the provider's key. Entries "
            "are separated by commas. Clients reach each one under /<name>/, for example /ollama/v1."
        ),
    )
    UPSTREAM_API_KEY: Optional[str] = Field(default=None, description="Fallback upstream API key")
    OPENAI_API_KEY: Optional[str] = Field(default=None, description="Centralized OpenAI API key")
    GEMINI_API_KEY: Optional[str] = Field(default=None, description="Centralized Google Gemini API key")
    ANTHROPIC_API_KEY: Optional[str] = Field(default=None, description="Centralized Anthropic API key")
    DEEPSEEK_API_KEY: Optional[str] = Field(default=None, description="Centralized DeepSeek API key")
    UPSTREAM_KEY_HEADER: Literal["auto", "authorization"] = Field(
        default="auto",
        description=(
            "The header that carries a provider key the proxy adds (for a virtual key, under "
            "OVERRIDE_CLIENT_AUTH, and FALLBACK_API_KEY on a failover). 'auto': x-goog-api-key on the "
            "Gemini API, api-key on Azure OpenAI, Authorization: Bearer elsewhere. 'authorization': "
            "Authorization: Bearer everywhere, as 1.9.0 did."
        ),
    )

    # Egress Gateway Configuration
    AIR_GAPPED_MODE: bool = Field(default=False, description="Enable strict Zero-Internet egress gateway mode")
    EGRESS_GATEWAY_URL: Optional[str] = Field(default=None, description="Internal proxy/gateway URL for Air-Gapped mode")
    FORWARD_CLIENT_AUTH: bool = Field(default=False, description="Forward client auth headers in air-gapped mode")
    ENABLE_K8S_WEBHOOK: bool = Field(
        default=False,
        description="Serve the Kubernetes mutating admission webhook at /v1/k8s/mutate. The Helm chart sets it when webhook.enabled is true.",
    )
    K8S_WEBHOOK_AUTH_TOKEN: Optional[str] = Field(default=None, description="Optional bearer token for K8s admission webhook")
    K8S_SIDECAR_IMAGE: str = Field(
        default="ghcr.io/ninadphalak/llm-shield-proxy:latest",
        description="Container image appended by the Kubernetes admission webhook",
    )
    K8S_SIDECAR_SECRET_NAME: Optional[str] = Field(
        default=None,
        description=(
            "Secret the injected sidecar loads its environment from (envFrom), for example "
            "VALID_VIRTUAL_KEYS and a provider key. A pod's llm-shield.io/keys-secret "
            "annotation overrides it. Without one the sidecar rejects every request."
        ),
    )

    # Virtual Key Scoping & Multi-Tenancy
    VALID_VIRTUAL_KEYS: str = Field(default="", description="Comma-separated list of authorized virtual API keys")
    ENABLE_DEEP_PAYLOAD_REDACTION: bool = Field(
        default=True,
        description=(
            "Redact strings in request fields outside the known request shapes: metadata, "
            "response_format, and any provider-specific or unrecognised field. Turning this off "
            "lets those fields reach the provider unredacted. Message text of every routed "
            "provider shape (OpenAI, Anthropic, Gemini contents and systemInstruction, Cohere "
            "message, chat_history, preamble and documents, Bedrock inputText), tool definitions "
            "in tools, functions and Bedrock Converse toolConfig, Cohere tool_results, and user are "
            "redacted either way, and so is a conversation (a list of messages in messages, contents "
            "or chat_history) nested in one of those fields."
        ),
    )
    PAYLOAD_PROTECTED_KEYS: str = Field(
        default="",
        description=(
            "Comma-separated JSON keys deep redaction must never rewrite, added to the built-in "
            "structural set. Use it when a value has to reach the provider byte for byte, for "
            "example add 'name' if a tool's function name is ever rewritten."
        ),
    )
    REFERENCE_FIELD_SCAN: Literal["structured", "off"] = Field(
        default="structured",
        description=(
            "How the request walk reads identifiers, type tags, model names, signatures and the "
            "text fields of a media payload (tool call ids, `name`, `type`, `model`, an image URL, "
            "a file id). 'structured' reads them with the structured detectors only (email, SSN, "
            "card with a valid check digit, IBAN, AWS, OpenAI and Anthropic keys, GitHub and Slack "
            "tokens, JWTs, private keys; a bare digit run inside a longer value "
            "is an id, not a card), and a value written there is replaced; bytes that are not encoded binary are scanned as "
            "text. 'off' forwards them as sent, as 1.11.0 did. Keys in PAYLOAD_PROTECTED_KEYS and a "
            "virtual key's payload_skip_keys are skipped either way. Overridable per virtual key."
        ),
    )
    UNMAPPED_BLOB_POLICY: Literal["skip", "warn", "block"] = Field(
        default="warn",
        description=(
            "What to do with a blob the walk does not inspect: base64 that encodes binary and is "
            "longer than PAYLOAD_MAX_REDACT_STRING_LENGTH, or a base64 data: URI of binary data, in a field not "
            "known to hold media. Text is never a blob; it is scanned in full. 'skip' forwards it silently. 'warn' forwards it and writes a "
            "signed audit record naming the JSON path, so the security team learns which custom "
            "paths to add to payload_skip_keys. 'block' rejects the request with 413. Roll out on "
            "warn, tune payload_skip_keys from the audit trail, then move to block. This and the "
            "ceiling are both overridable per virtual key in policies.yaml, like any other setting."
        ),
    )
    DOCUMENT_SCAN: Literal["off", "redact", "block"] = Field(
        default="off",
        description=(
            "Read the text of PDF and Word (.docx) documents a request carries inline (an Anthropic "
            "document block with a base64 source, an OpenAI file part, a Responses input_file, a "
            "Gemini inlineData part, a Bedrock Converse document block) and scan it like message text. 'off' sends them as they are, "
            "as before. 'redact' sends a document in which nothing is found as it is, and replaces "
            "one with personal data by its text with the values replaced (its layout and pictures "
            "are not sent). 'block' refuses a request whose document holds personal data (400, "
            "type document_refused). Needs pypdf (the documents extra; the container image has "
            "it). Text in pictures is not read. Overridable per virtual key."
        ),
    )
    DOCUMENT_SCAN_UNREADABLE: Literal["refuse", "forward"] = Field(
        default="refuse",
        description=(
            "With DOCUMENT_SCAN on: what to do with a PDF or Word document whose text cannot be "
            "read in full (encrypted, larger than DOCUMENT_SCAN_MAX_BYTES, more pages than "
            "DOCUMENT_SCAN_MAX_PAGES, slower than DOCUMENT_SCAN_TIMEOUT_SECONDS, a page that is "
            "only a picture, embedded files, or a file that does not parse). 'refuse' answers 400 "
            "(type document_refused) and sends nothing; 'forward' sends it as it is and logs a "
            "warning. Overridable per virtual key."
        ),
    )
    DOCUMENT_SCAN_MAX_BYTES: int = Field(
        default=10 * 1024 * 1024,
        gt=0,
        description="Largest PDF or Word document, in bytes after base64 decoding, that DOCUMENT_SCAN reads.",
    )
    DOCUMENT_SCAN_MAX_PAGES: int = Field(
        default=500, gt=0, description="Most pages of a PDF document that DOCUMENT_SCAN reads."
    )
    DOCUMENT_SCAN_TIMEOUT_SECONDS: float = Field(
        default=10.0,
        gt=0,
        le=300,
        description=(
            "Most time DOCUMENT_SCAN spends reading one document's text, checked between pages. "
            "A document that takes longer is unreadable (see DOCUMENT_SCAN_UNREADABLE)."
        ),
    )
    PAYLOAD_MAX_REDACT_STRING_LENGTH: int = Field(
        default=8192,
        ge=0,
        description=(
            "Base64 that encodes binary and is longer than this, or a base64 data: URI, "
            "outside a known media field is treated as an attachment: its first and last 256 characters are "
            "inspected and UNMAPPED_BLOB_POLICY decides the rest. Text of any length (message "
            "text, tool-call arguments, tool results) is scanned in full. Scanning one base64 "
            "image costs more than the rest of a payload combined; raising this slows every "
            "request that carries a blob. Measure the cost on your own traffic with "
            "benchmarks/payload_walk_latency.py before changing it."
        ),
    )
    PAYLOAD_MAX_SCAN_CHARS: int = Field(
        default=10 * 1024 * 1024,
        gt=0,
        description=(
            "Most characters of request text one request may pass through the detectors, on "
            "every route that scans request text (provider routes, /v1/guard/redact, /v1/mcp, "
            "ext_proc). A request past it is refused with 413 (type scan_budget_exceeded) and "
            "nothing is forwarded, under FAIL_OPEN too. Reply text is not counted. Characters are "
            "counted after Unicode normalization, once per scan; the default admits any body "
            "MAX_PAYLOAD_SIZE_BYTES admits, except text that normalization lengthens or that "
            "is scanned twice. "
            "Lower it to bound the CPU time one request can cost. Overridable per virtual key."
        ),
    )
    REQUEST_HEADER_PII_POLICY: Literal["redact", "block", "pass"] = Field(
        default="redact",
        description=(
            "What happens to personal data in a request header the proxy forwards to the provider. "
            "'redact' replaces each detected value with a fixed marker such as [REDACTED_EMAIL], "
            "never restored, and writes a REQUEST_HEADER_PII audit record naming the header and "
            "entity type. 'block' rejects the request with 400 (type request_header_pii) and "
            "forwards nothing. 'pass' forwards header values unscanned, as 1.7.3 did. Credential "
            "headers, protocol headers and REQUEST_HEADER_SCAN_EXEMPT are never scanned. "
            "Overridable per virtual key."
        ),
    )
    REQUEST_HEADER_SCAN_EXEMPT: str = Field(
        default="",
        description=(
            "Comma-separated request header names forwarded without a scan, added to the built-in "
            "credential and protocol headers. Case-insensitive; a trailing * matches a prefix "
            "(x-my-gateway-*). Use it for a header that carries an id the provider must receive "
            "byte for byte. Overridable per virtual key."
        ),
    )
    REQUEST_HEADER_PAYMENT_NAMES: str = Field(
        default="",
        description=(
            "Comma-separated request header names to treat as payment headers, added to the names "
            "with a card, cc, pan, payment or credit segment. Case-insensitive; a trailing * matches "
            "a prefix. A card number written as bare digits is redacted (or blocked) only in a "
            "payment header; elsewhere a whole-value one is forwarded and reported with a "
            "REQUEST_HEADER_POSSIBLE_CARD audit record. Overridable per virtual key."
        ),
    )
    FORWARD_SESSION_ID_HEADER: bool = Field(
        default=False,
        description=(
            "Forward the client's X-Session-ID header to the provider. Off by default: it is the "
            "proxy's own session key and the provider does not need it. Turn it on when a gateway "
            "or Envoy route behind the proxy reads it. It is then scanned like any other header."
        ),
    )
    REQUEST_HEADER_FORWARD: Literal["scan", "allowlist"] = Field(
        default="scan",
        description=(
            "Which request headers reach the provider. 'scan' forwards every header except the "
            "proxy's own and hop-by-hop headers, after the scan REQUEST_HEADER_PII_POLICY "
            "describes. 'allowlist' forwards only credential headers, protocol headers, "
            "REQUEST_HEADER_SCAN_EXEMPT and REQUEST_HEADER_FORWARD_ALLOW names, removes every "
            "other header, and writes one REQUEST_HEADER_NOT_FORWARDED audit record per removed "
            "name. Also applies to the Envoy ext_proc listener. Overridable per virtual key."
        ),
    )
    REQUEST_HEADER_FORWARD_ALLOW: str = Field(
        default="",
        description=(
            "Comma-separated request header names forwarded under REQUEST_HEADER_FORWARD=allowlist, "
            "added to the credential, protocol and exempt headers. Case-insensitive; a trailing * "
            "matches a prefix (x-my-gateway-*). They are still scanned. Overridable per virtual key."
        ),
    )
    REQUEST_PATH_PII_POLICY: Literal["redact", "block", "pass"] = Field(
        default="redact",
        description=(
            "Personal data in the URL path and query, on the provider routes and in the Envoy "
            "ext_proc listener (`:path`). Each path segment, query name and query value is "
            "percent-decoded and scanned on its own with the identifier rules. A piece of digits "
            "only is an id and is not scanned, except a query value under a payment name "
            "(card number check, REQUEST_QUERY_PAYMENT_NAMES), an SSN or national id name (9-digit "
            "SSN check) or a phone name (phone check). 'redact' replaces a piece with a detection by "
            "REDACTED_<TYPE> (on the provider routes a query pair with one is dropped) and writes "
            "one REQUEST_PATH_PII audit record per URL part. 'block' answers 400 "
            "(request_path_pii). Under both, a URL with more than 128 pieces or 8,192 characters "
            "is answered 414 (request_path_pii) and a detector error 503. The values of signed-URL "
            "parameters (GCS, S3, Azure SAS, CloudFront) and of key, token and access_token are "
            "forwarded unscanned; known key and token formats are hidden in logs. 'pass' forwards "
            "the URL as sent and logs it as 1.8.0 did. Overridable per virtual key."
        ),
    )
    REQUEST_QUERY_PAYMENT_NAMES: str = Field(
        default="",
        description=(
            "Comma-separated URL query names to treat as payment names, added to the names with a "
            "card, cc, ccn, pan, payment or credit part. Case-insensitive; a trailing * matches a "
            "prefix. Under REQUEST_PATH_PII_POLICY a query value of digits only is checked as a "
            "card number (prefix, length, check digit) only under a payment name. Overridable per "
            "virtual key."
        ),
    )
    QUERY_FORWARD: Literal["allowlist", "none"] = Field(
        default="allowlist",
        description=(
            "Which URL query parameters the provider routes forward. 'allowlist' forwards a "
            "parameter only when its name is on the built-in list (alt, api-version, beta, limit, "
            "after and the other pagination and version parameters of the provider APIs) or in "
            "QUERY_FORWARD_ALLOW, and only when its value is at most 256 characters, has the "
            "name's value shape (QUERY_VALUE_SHAPES), matches no known key format and has no "
            "finding under the identifier rules; at most 32 such pairs per request. A random-looking "
            "secret in a cursor or id cannot be told from a cursor and is forwarded. A pair that "
            "fails is dropped with a QUERY_PARAMETER_DROPPED audit record that names the "
            "parameter and the reason, never the value. Every other parameter is dropped. "
            "'none' drops the whole query, as 1.8.0 did. Overridable per virtual key."
        ),
    )
    QUERY_FORWARD_ALLOW: str = Field(
        default="",
        description=(
            "Comma-separated query parameter names forwarded under QUERY_FORWARD=allowlist, added "
            "to the built-in list (a list in policies.yaml). Case-sensitive, compared after one "
            "percent-decoding. Their values get every check but the shape. A name that carries a credential (key, api_key, token, sig, "
            "signature and the like) is refused at start-up and ignored in policies.yaml: a "
            "credential never travels in a forwarded query. Overridable per virtual key."
        ),
    )
    MCP_KEY_PII_POLICY: Literal["redact", "pass"] = Field(
        default="redact",
        description=(
            "Object keys in the params of an MCP call on /v1/mcp. 'redact' scans each key like a "
            "request body key (high-confidence detections such as emails, SSNs, cards and secrets) "
            "and replaces one with a detection by a stand-in; keys count toward "
            "PAYLOAD_MAX_SCAN_CHARS. 'pass' forwards keys as sent and does not count them, as 1.8.0 "
            "did. Values are scanned either way. Overridable per virtual key."
        ),
    )
    AUDIT_SESSION_ID: Literal["auto", "digest", "raw"] = Field(
        default="auto",
        description=(
            "How audit records and stream receipts name the client's X-Session-ID. 'auto' writes "
            "an id made only of letters, digits and ._:- (at most 128 characters) with no finding "
            "under the header rules as sent, so UUIDs and request ids read as before; bare digit "
            "runs, IP addresses and dotted names are kept too. Any other id (an email, a formatted "
            "phone, card or SSN number, also joined to other text) becomes sid- plus 16 hex characters "
            "of an HMAC-SHA256 under the audit key. 'digest' hides every id. 'raw' writes the id "
            "as sent, as 1.8.0 did. Without AUDIT_SIGNING_PRIVATE_KEY or AUDIT_SIGNING_KEY_FILE "
            "the digest differs between processes and restarts. Overridable per virtual key."
        ),
    )
    CORS_ALLOWED_ORIGINS: str = Field(default="", description="Comma-separated browser origins that may read the proxy's replies; * allows all, empty allows none")
    ALLOW_CLIENT_UPSTREAM_OVERRIDE: bool = Field(
        default=False,
        description=(
            "Whether to permit clients to override the upstream URL via X-Upstream-Base-Url (and the "
            "failover target via X-Shield-Fallback-Url). A host picked this way gets a proxy-held key "
            "only if it is a known provider's API host (that provider's key) or the configured upstream "
            "host; any other host is refused for virtual keys, and a caller's own key is forwarded as sent."
        ),
    )
    OVERRIDE_CLIENT_AUTH: bool = Field(default=False, description="Strip client auth and inject UPSTREAM_API_KEY")
    ENABLE_OPEN_BYOK_PASSTHROUGH: bool = Field(
        default=False,
        description=(
            "Allow callers presenting an unrecognized key that merely looks like a provider key "
            "(see BYOK_KEY_PREFIXES) to pass through as BYOK without matching VALID_VIRTUAL_KEYS. "
            "Disabled by default: unauthenticated callers are rejected with 401 unless this is explicitly enabled."
        ),
    )
    BYOK_KEY_PREFIXES: str = Field(
        default="",
        description=(
            "Comma-separated key prefixes accepted by ENABLE_OPEN_BYOK_PASSTHROUGH. Empty uses the built-in "
            "list (OpenAI, Anthropic, Google, OpenRouter). Setting it REPLACES that list rather than extending "
            "it, so a deployment fronting a single provider can narrow the surface. Blank entries are dropped: "
            "an empty prefix would match every key and turn the gate into allow-all."
        ),
    )

    ANTHROPIC_LOGIN_PASSTHROUGH: bool = Field(
        default=False,
        description=(
            "Send Claude Code's own claude.ai login to https://api.anthropic.com in the Authorization header it "
            "came in. Only for a caller with a key of VALID_VIRTUAL_KEYS in X-Shield-Virtual-Key, on /v1/messages "
            "and /v1/messages/count_tokens. `llm-shield-proxy agent claude` turns it on for a run without an API key."
        ),
    )

    # Rate Limiting
    ENABLE_RATE_LIMITING: bool = Field(default=False, description="Enable distributed Token Bucket rate limiter")
    RATE_LIMIT_RPM: int = Field(default=6000, description="Requests per minute per virtual key")
    RATE_LIMIT_BURST: int = Field(default=200, description="Maximum burst size for rate limiter")
    GUARD_STREAM_RATE_LIMIT_RPM: Optional[int] = Field(
        default=None,
        gt=0,
        description=(
            "Rate of /v1/guard/rehydrate/stream calls per minute per virtual key, under "
            "ENABLE_RATE_LIMITING. A gateway makes one such call per streamed chunk, so these "
            "calls have their own bucket and do not use up RATE_LIMIT_RPM. Unset: ten times "
            "RATE_LIMIT_RPM. In 1.8.0 they took tokens from the request bucket."
        ),
    )
    GUARD_STREAM_RATE_LIMIT_BURST: Optional[int] = Field(
        default=None,
        gt=0,
        description=(
            "Burst size of the /v1/guard/rehydrate/stream bucket per virtual key, under "
            "ENABLE_RATE_LIMITING. Unset: ten times RATE_LIMIT_BURST."
        ),
    )
    RATE_LIMIT_LOCAL_CACHE_MAXSIZE: int = Field(
        default=50_000,
        description="Maximum local in-memory fallback tenant buckets cached per process before LRU eviction (used when REDIS_URL is unset)",
    )
    RATE_LIMIT_LOCAL_CACHE_TTL_SECONDS: int = Field(
        default=3600,
        description="TTL in seconds for local in-memory fallback tenant buckets (used when REDIS_URL is unset)",
    )

    # Resilience & Failure Modes
    SHIELD_PROFILE: str = Field(
        default="balanced",
        description=(
            "Sets a group of settings at once (see PROFILES). 'strict' refuses the request or removes the "
            "value when in doubt. 'balanced' is the defaults. 'permissive' keeps the traffic flowing when a "
            "scan fails, so personal data can then reach the provider. The path of a profile file "
            "(core/profile_file.py) starts from one of the three and changes it. A setting the operator sets wins."
        ),
    )
    SHIELD_FAILURE_MODE: Literal["FAIL_CLOSED", "FAIL_OPEN"] = Field(
        default="FAIL_CLOSED", description="Default behavior upon engine failure"
    )
    STARTUP_URL_CHECK: Literal["refuse", "warn"] = Field(
        default="refuse",
        description=(
            "What the llm-shield-proxy command does when UPSTREAM_BASE_URL, FALLBACK_BASE_URL, "
            "REDIS_URL or EGRESS_GATEWAY_URL has no scheme and host: refuse to start (exit "
            "status 2), or warn and start, as 1.8.0 did."
        ),
    )
    STARTUP_SETTINGS_FILE_CHECK: Literal["refuse", "warn"] = Field(
        default="refuse",
        description=(
            "What the proxy does at start-up when config.yaml or a .env file from a parent "
            "folder has a value it rejects: refuse to start (exit status 2), or warn, ignore "
            "that file and start, as 1.8.0 did. Read from the environment or ./.env only."
        ),
    )
    EXPECTED_REPLICAS: int = Field(
        default=1,
        ge=1,
        description=(
            "Most copies of the proxy that serve the same clients: pods, ECS tasks or hosts "
            "behind one load balancer. The proxy cannot count them itself; the Helm chart and "
            "the ECS module set it. Above 1 without REDIS_URL, start-up follows "
            "SHARED_STATE_CHECK."
        ),
    )
    SHARED_STATE_CHECK: Literal["warn", "refuse"] = Field(
        default="warn",
        description=(
            "What the proxy does at start-up when EXPECTED_REPLICAS or WORKERS is above 1 and "
            "REDIS_URL is not set, so each process keeps its own session vaults, rate limits "
            "and agent-loop counts: warn and start, or refuse to start (exit status 2)."
        ),
    )
    DRAIN_TIMEOUT_SECONDS: int = Field(
        default=25,
        description=(
            "Max seconds the llm-shield-proxy command waits for open requests and streams after "
            "SIGTERM; open streams get an error event 2 s before it. 0 waits without a limit."
        ),
    )
    ENABLE_RETRY_FAILOVER: bool = Field(default=True, description="Enable upstream retry and explicit failover logic")
    MAX_RETRIES: int = Field(
        default=3,
        description=(
            "Maximum retries of the same provider after a connection error, a connect timeout, or a "
            "provider 408 or 5xx other than 529, unless the provider sends x-should-retry: false "
            "or a retry-after over 10 s. 429 and 529 follow RETRY_ON_RATE_LIMIT. Any other 4xx "
            "is not retried, and neither is a call that passed HTTP_TIMEOUT_SECONDS after it was sent."
        ),
    )
    RETRY_ON_RATE_LIMIT: bool = Field(
        default=False,
        description=(
            "Retry a provider 429 or 529 inside the proxy, as 1.8.0 did. Off, the reply goes "
            "straight back to the client with the provider's retry headers, so the client's own "
            "backoff decides; failover to FALLBACK_BASE_URL still happens. On, a retry waits at "
            "least the provider's retry-after, and a retry-after over 60 s is not waited for."
        ),
    )
    FALLBACK_BASE_URL: Optional[str] = Field(default=None, description="Global fallback provider URL")
    FALLBACK_API_KEY: Optional[str] = Field(default=None, description="Fallback provider API key")

    # mTLS & Custom CA Support
    ENABLE_MTLS: bool = Field(default=False, description="Enable mutual TLS (legacy)")
    SSL_CA_BUNDLE_PATH: Optional[str] = Field(default=None, description="Path to custom CA bundle (legacy)")
    SSL_CLIENT_CERT_PATH: Optional[str] = Field(default=None, description="Path to mTLS client certificate (legacy)")
    SSL_CLIENT_KEY_PATH: Optional[str] = Field(default=None, description="Path to mTLS client key (legacy)")

    # Standardized TLS/SSL Configuration
    TLS_CERT_FILE: Optional[str] = Field(default=None, description="Path to server public certificate for inbound TLS")
    TLS_KEY_FILE: Optional[str] = Field(default=None, description="Path to server private key for inbound TLS")
    CLIENT_CA_FILE: Optional[str] = Field(default=None, description="Path to CA bundle to verify inbound mTLS clients")
    CA_BUNDLE_FILE: Optional[str] = Field(default=None, description="Path to custom CA bundle. For the provider it replaces the system's certificates, for Vault it is added to them.")
    INSECURE_SKIP_VERIFY: bool = Field(default=False, description="Bypass outbound upstream certificate validation")
    OUTBOUND_CLIENT_CERT: Optional[str] = Field(default=None, description="Path to client certificate for outbound mTLS")
    OUTBOUND_CLIENT_KEY: Optional[str] = Field(default=None, description="Path to client private key for outbound mTLS")

    # HashiCorp Vault Integration
    ENABLE_VAULT_SECRETS: bool = Field(default=False, description="Enable HashiCorp Vault dynamic secrets")
    VAULT_ADDR: Optional[str] = Field(default=None, description="Vault server address")
    VAULT_AUTH_METHOD: Literal["TOKEN", "KUBERNETES", "APPROLE"] = Field(default="TOKEN")
    VAULT_TOKEN: Optional[str] = Field(default=None, description="Direct Vault Token")
    VAULT_ROLE_ID: Optional[str] = Field(default=None, description="AppRole Role ID")
    VAULT_SECRET_ID: Optional[str] = Field(default=None, description="AppRole Secret ID")
    VAULT_K8S_ROLE: Optional[str] = Field(default=None, description="Kubernetes Auth Role")
    VAULT_SECRET_PATH: Optional[str] = Field(default=None, description="KV secret path")
    VAULT_REFRESH_INTERVAL_SECONDS: int = Field(default=300, description="Interval for async secret refresh")

    # Session Storage Configuration
    REDIS_URL: Optional[str] = Field(
        default=None, description="Redis connection URL for distributed vault state (e.g., redis://localhost:6379/0)"
    )
    SESSION_TTL_SECONDS: int = Field(default=3600, description="Time-to-live in seconds for session vault states")
    MAX_SESSION_VAULTS: int = Field(default=10000, description="Maximum capacity of in-memory LRU session vault cache")
    KEEP_VALUES_FOR_NEXT_TURN: bool = Field(
        default=True,
        description=(
            "For a Responses API request without X-Session-ID, keep its values and stand-ins under the id of "
            "the reply for NEXT_TURN_VALUES_SECONDS, so a later request that names it in previous_response_id gets "
            "them restored. Not for a request with store set to false."
        ),
    )
    NEXT_TURN_VALUES_SECONDS: int = Field(
        default=28800,
        ge=1,
        description=(
            "How long the values of KEEP_VALUES_FOR_NEXT_TURN are kept after their last use (8 hours). "
            "SESSION_TTL_SECONDS is for sessions (X-Session-ID) only."
        ),
    )
    EXPIRED_TURN_POLICY: Literal["refuse", "answer"] = Field(
        default="refuse",
        description=(
            "A Responses API request names an earlier reply (previous_response_id) whose values the proxy kept and "
            "no longer has. 'refuse': HTTP 400, nothing is forwarded. 'answer': it is answered with the header "
            "X-Shield-Previous-Response: unknown, and a stand-in in the reply can look like a real value."
        ),
    )
    EXPIRED_TURN_MARKER_SECONDS: int = Field(
        default=2592000,
        ge=1,
        description=(
            "How long the proxy remembers, as a hash without a value, that a Responses API reply had values, for "
            "EXPIRED_TURN_POLICY. At least NEXT_TURN_VALUES_SECONDS is used."
        ),
    )
    VAULT_MAX_ENTRIES_PER_SESSION: int = Field(
        default=10000,
        ge=0,
        description=(
            "Most distinct values one session vault may hold. A request that would add one "
            "more is refused with HTTP 413 (vault_entry_limit_exceeded) and nothing is "
            "forwarded. 0 means no limit, the 1.7.3 behaviour. Settable per role."
        ),
    )
    SCAN_CACHE_ENABLED: bool = Field(
        default=False,
        description=(
            "Keep, per session, where the detectors found something in each request string, so a "
            "string the session sends again is not scanned again. Applies to provider-route "
            "requests with X-Session-ID only. Stores span offsets and type names, never text, "
            "values or tokens; values are still minted through the session vault, so the provider "
            "receives the same bytes. Settable per role."
        ),
    )
    SCAN_CACHE_MAX_BYTES: int = Field(
        default=33554432,
        ge=0,
        description=(
            "Accounted size of the scan cache of one process, in bytes. The least recently used "
            "entries are dropped past it. 0 turns the cache off. Not read from a role."
        ),
    )

    # Redaction & Detection Cascade Settings
    RELAY_UPSTREAM_ERROR_MESSAGES: bool = Field(
        default=True,
        description=(
            "When the provider answers 4xx/5xx, pass its error message back to the client after "
            "scrubbing it: every credential the proxy sent upstream is removed, the text goes "
            "through the PII engine one-way, and it is cut at 512 characters. The other members of "
            "the provider's error body come back too, cleaned the same way. Off, the error body "
            "holds only 'Failed to communicate with upstream provider.' and the status; the "
            "provider's rate-limit headers are still passed on unless "
            "HIDE_UPSTREAM_RATE_LIMIT_HEADERS is on."
        ),
    )
    UPSTREAM_ERROR_GENERIC_TYPE: bool = Field(
        default=False,
        description=(
            "Give every relayed provider error the type 'upstream_error' and the HTTP status as "
            "its code, as 1.8.0 did. Off, the provider's own type, code and param stay in their "
            "places in the error body (scrubbed like the message), and so do its other members."
        ),
    )
    HIDE_UPSTREAM_RATE_LIMIT_HEADERS: bool = Field(
        default=False,
        description=(
            "Drop the provider's retry-after, x-should-retry, rate-limit and request-id headers "
            "from error replies, as 1.8.0 did."
        ),
    )
    ENABLE_RESPONSE_PII_REDACTION: bool = Field(
        default=False,
        description=(
            "Redact PII the MODEL produced -- values that were never in the request and so "
            "are not in the vault -- before the response reaches the client. Off by default "
            "because it changes what callers receive: a value the model rephrases rather "
            "than quotes will not match a vault token, so it is redacted and not restored. "
            "Turning it on trades that risk against egressing model-originated PII, which "
            "is what happens with it off. Request-path redaction is unaffected either way."
        ),
    )
    RESPONSE_PII_SCAN_WINDOW: int = Field(
        default=64,
        ge=16,
        le=4096,
        description=(
            "Characters held back at the emit boundary when ENABLE_RESPONSE_PII_REDACTION "
            "is on, so a detectable value cannot straddle two chunks and escape a "
            "chunk-local scan. Bounded on purpose: this is the retention window, and an "
            "unbounded one would reintroduce whole-response buffering."
        ),
    )
    SHIELD_DEFAULT_MASKING_MODE: str = Field(
        default="SYNTHETIC",
        description="Default masking mode (SYNTHETIC, STRUCTURAL_TAG, SCRUB, STATELESS_CRYPTO, HMAC), in any case",
    )
    SHIELD_ENCRYPTION_KEY: Optional[str] = Field(
        default=None, description="256-bit AES-GCM encryption key for stateless cryptographic masking (base64 or hex)"
    )
    STORED_VALUES_ENCRYPTION_KEYS: Optional[str] = Field(
        default=None,
        description=(
            "256-bit keys (hex or base64, comma-separated) for the real values that the proxy stores in Redis. "
            "The first one encrypts, all of them decrypt. Unset: the values are stored in clear text. The word "
            "'none' in the first place stores new values in clear text and still reads encrypted ones."
        ),
    )
    ENABLE_SYNTHETIC_SWAPPING: bool = Field(
        default=True, description="Enable Faker-based realistic synthetic entity swapping instead of token placeholders"
    )
    PHONE_STAND_IN_KEEPS_PREFIX: bool = Field(
        default=False,
        description=(
            "Which digits of a phone number stay in its synthetic stand-in. False (default): none; "
            "the stand-in has the groups, separators, brackets and '+' of the number, and every "
            "digit is drawn, the country code too. True keeps the country code and, outside the "
            "US and Canada, the 0 before a national number and one national digit, so the provider "
            "sees the country and often whether it is a mobile number; in a few countries that "
            "digit is the whole area code (+33 1, +81 3, +61 2, +353 1). Settable per role in "
            "policies.yaml; no request header sets it."
        ),
    )
    ENABLE_TIER2_ENTROPY: bool = Field(
        default=True, description="Enable Tier 2 Shannon Entropy detection for unformatted high-entropy secrets"
    )
    SHANNON_ENTROPY_THRESHOLD: float = Field(
        default=4.5, description="Entropy threshold in bits/symbol (tau_H >= 4.5) for flagging raw secrets"
    )
    SHANNON_MIN_LENGTH: int = Field(default=16, description="Minimum token length to apply Shannon entropy analysis")
    SYNTAX_HASHES: Literal["keep", "redact"] = Field(
        default="keep",
        description=(
            "Hashes whose syntax says they are hashes: 'sha256:<hex>' and the other algorithm "
            "prefixes, image digests, 'sha512-' integrity strings, git's 'commit', 'index' "
            "and 'Merge:' lines, 'commit <40 hex>' in a sentence, and a digest after its "
            "algorithm's name and a colon ('sha256 of the tarball: <hex>'). 'keep' (default) "
            "sends them unchanged when they sit inside larger text with no key-like word or "
            "credential label near them, which includes a password hash written with its "
            "algorithm prefix. 'redact' replaces them, as 1.12.0 did. Bare hex is replaced, "
            "but with 'keep' not a hash that the request already sends in one of these shapes."
        ),
    )
    REDACT_LOOKALIKES: bool = Field(
        default=False,
        description=(
            "Values that only look like a detected type: the user and host of a URL with a "
            "port on a private host name ('postgres://app@db.internal:5432'), an ordinary "
            "number of 7 to 13 digits that is no US or Canadian phone number and starts with "
            "no trunk 0 ('1204500'), two groups of four digits, and a card-shaped number with "
            "no issuer prefix that fails Luhn, each with no phone, SSN, tax or card word near it. False "
            "(default) sends them unchanged in request text. True replaces them, as 1.12.0 "
            "did; set it where 'dddd dddd' is a local phone number (Hong Kong, Singapore)."
        ),
    )
    DETECT_IPV6_ADDRESSES: bool = Field(
        default=True,
        description=(
            "Replace IPv6 addresses in text values and replies as IP_ADDRESS (new in 1.10.0). "
            "False sends them as 1.9 did and keeps IPv4 addresses replaced."
        ),
    )
    DETECT_EU_IDS: bool = Field(
        default=True,
        description=(
            "Replace the numbers that name a person in some European countries (a codice fiscale, a "
            "DNI), each as a type of its own, in text values and replies. The documentation of the "
            "supported types lists them. The label of a number stays. False sends them unchanged, as "
            "earlier versions did."
        ),
    )
    DETECT_PASSWORDS: bool = Field(
        default=True,
        description=(
            "Replace as PASSWORD the password of a URL (scheme://user:PASSWORD@host) and, while "
            "DETECT_LABELED_SECRETS is on, a password after a label (DB_PASS=, password:, "
            "--password, a JSON field named password) and a password in a sentence or on a "
            "command line in text values and replies. False sends all of them unchanged, as 1.11 did."
        ),
    )
    DETECT_LABELED_SECRETS: bool = Field(
        default=True,
        description=(
            "Replace the value after a label that names a password or a key, in text values, "
            "the string values of JSON fields and replies: DB_PASS=, password:, --password and "
            "a JSON field named password as PASSWORD; API_KEY=, client_secret:, GITHUB_TOKEN=, "
            "--token and Authorization: Bearer as SECRET_KEY. Also a password in a sentence or on a "
            "command line, such as mysql -p, as PASSWORD. Only the value is replaced; the "
            "label stays. A variable, a template, a placeholder, a path or a reference to a "
            "secret store is left alone. False sends these values unchanged, as 1.12.0 did."
        ),
    )
    DETECT_DATES_OF_BIRTH: bool = Field(
        default=True,
        description=(
            "Replace as DATE_OF_BIRTH a date written right after a label that says it is a date "
            "of birth (DOB, D.O.B., date of birth, birth date, birthdate, birthday, born, born on, "
            "and the like in German, French, Italian, Spanish, Dutch and Polish) "
            "in text values and replies. The label stays. A date with no such label is left "
            "alone. False sends dates of birth unchanged, as earlier versions did."
        ),
    )
    DETECT_VAT_NUMBERS: bool = Field(
        default=True,
        description=(
            "Replace as VAT_NUMBER a VAT number of Germany, France, Italy, Spain, the Netherlands or "
            "Poland, in text values and replies: written with its country code (DE111111125), or right "
            "after a label that says what it is (USt-IdNr., N\u00b0 TVA, P. IVA, NIF-IVA, btw-id, VAT "
            "number). The label stays. False sends VAT numbers unchanged, as earlier versions did."
        ),
    )
    DETECT_POSTAL_ADDRESSES: bool = Field(
        default=True,
        description=(
            "Replace as POSTAL_ADDRESS a street address (house number, capitalised street name "
            "and street type, with a unit and a US city, state and ZIP code when they follow) "
            "and a post office box, in text values and replies. False sends them unchanged, as "
            "earlier versions did."
        ),
    )
    DETECT_EUROPEAN_ADDRESSES: bool = Field(
        default=True,
        description=(
            "Replace as POSTAL_ADDRESS also a street and house number as they are written in Germany, "
            "France, Italy, Spain, the Netherlands and Poland, with the flat, the postcode and the town when "
            "they follow. False sends them unchanged, as earlier versions did, and keeps the US form "
            "replaced. DETECT_POSTAL_ADDRESSES=false turns off both."
        ),
    )
    REDACTION_ALLOW_VALUES: str | list[str] = Field(
        default="",
        description=(
            "Comma-separated values never replaced in text values, the fields of "
            "REFERENCE_FIELD_SCAN (ids, model names, media URLs) and replies (a list in "
            "config.yaml or policies.yaml): a detection whose whole text equals an entry, ASCII "
            "letters compared case-insensitively. '*@example.com' keeps every address at exactly "
            "that domain, '*.internal.example.com' every host name ending in that suffix. A "
            "detection that holds or overlaps an allowed value is still replaced. Keys, tokens "
            "and encoded values are always replaced; an entry shaped like a key is refused at "
            "start-up. At most 1,000 entries of at most 256 characters. Settable per role."
        ),
    )
    DETECT_OTHER_EU_VAT_NUMBERS: bool = Field(
        default=True,
        description=(
            "Replace as VAT_NUMBER also the VAT numbers of the other 21 EU member states, in text values and "
            "replies: with the country code and a right check digit (ATU10223006), or after a label that says "
            "what it is (OIB, CVR, DI\u010c, \u0391\u03a6\u039c, VAT number). The label stays. False sends them unchanged, as earlier "
            "versions did, and keeps the numbers of the first six countries replaced. "
            "DETECT_VAT_NUMBERS=false turns off both."
        ),
    )
    SYSTEM_PROMPT_VALUES: Literal["one_way", "restore"] = Field(
        default="one_way",
        description=(
            "What the reply holds when the model repeats a value of the system prompt (Anthropic "
            "system, Responses instructions, Gemini systemInstruction, Cohere preamble, a system or "
            "developer message). The provider gets a stand-in either way. 'one_way': the stand-in "
            "stays in the reply. 'restore': the value is put back, like one from a user message. "
            "Whoever reads the reply can then get any value of the system prompt, so use it only "
            "when the prompt holds no other person's data and no key or password. Settable per role."
        ),
    )
    DETECT_NATIONAL_PHONES: bool = Field(
        default=True,
        description=(
            "Replace as PHONE also a phone number written the national way, with no country code, of Germany, "
            "France, Italy, Spain, the Netherlands and Poland, in text values and replies: French, Spanish and "
            "some Dutch and Polish forms by their groups (06 12 34 56 78), the others with a word near them that "
            "says it is a phone number. False sends them as earlier versions did."
        ),
    )
    TOOL_DESCRIPTION_VALUES: Literal["one_way", "restore"] = Field(
        default="one_way",
        description=(
            "What the reply holds when the model repeats a value of a tool description (every "
            "description and title inside tools and functions). The provider gets a stand-in either "
            "way. 'one_way': the stand-in stays in the reply. 'restore': the value is put back, like "
            "one from a user message. Whoever reads the reply can then get any value of the tool "
            "descriptions, so use it only when they hold no other person's data and no key or "
            "password. Settable per role."
        ),
    )
    DETECT_ID_DOCUMENTS: bool = Field(
        default=True,
        description=(
            "Replace the number of a passport (PASSPORT_NUMBER) and of a national identity card (ID_CARD_NUMBER) "
            "after a label that says what it is, in English, German, French, Italian, Spanish, Dutch or Polish, "
            "in text values and replies. The label stays. False sends them as earlier versions did."
        ),
    )
    REDACTION_DISABLED_TYPES: str | list[str] = Field(
        default="",
        description=(
            "Comma-separated entity type names (EMAIL, PHONE, IP_ADDRESS, ... and custom pattern "
            "names) not replaced in text values, the fields of REFERENCE_FIELD_SCAN and replies. "
            "An unknown name is refused at "
            "start-up. Turning off a key or token type sends those keys to the provider, and "
            "logs a warning at start-up. Settable per role."
        ),
    )
    ENABLE_TIER3_ONNX_NER: bool = Field(
        default=False, description="Enable Tier 3 ONNX Runtime contextual Named Entity Recognition"
    )
    ONNX_MODEL_PATH: Optional[str] = Field(
        default=None, description="Filesystem path to quantized ONNX BERT-NER model weights"
    )
    ONNX_MAX_WINDOWS_PER_TEXT: int = Field(
        default=64,
        gt=0,
        description=(
            "Most windows the local name model (ONNX_MODEL_PATH) reads of one text. The model reads "
            "512 tokens at a time, so a longer text is read in overlapping windows; the default "
            "holds 28,608 tokens: about 128,000 characters of English, 92,000 of Python, 48,000 of "
            "JSON or 28,600 of Chinese. A request with a longer text is refused "
            "with 413 (type scan_budget_exceeded) under FAIL_CLOSED. Under FAIL_OPEN it is "
            "forwarded with the names in the windows that were read replaced, and a WARNING is "
            "logged. Overridable per virtual key."
        ),
    )
    ONNX_ALLOW_SPINNING: Optional[bool] = Field(
        default=None,
        description=(
            "Whether the idle threads of the local name model (ONNX_MODEL_PATH) keep processor cores "
            "busy for a short time after each text, waiting for the next one, before they sleep. Unset "
            "or false: they sleep at once, with one worker and with several. Set true for one worker "
            "with spare CPUs that mostly gets one request at a time, when the lowest latency of a "
            "lone request matters. Read at start-up."
        ),
    )
    NER_PLUGIN_URL: Optional[str] = Field(
        default=None,
        description=(
            "URL of a name-detection service you run (Presidio Analyzer's /analyze, or any "
            "service that speaks the same JSON; see engines/ner_plugin.py). Setting it turns name "
            "(PERSON) redaction on without an ONNX file. The service receives request text before "
            "it is redacted, so it must run inside your own network: the proxy refuses to send "
            "text to an address outside it unless NER_PLUGIN_ALLOW_PUBLIC_HOST is true. With "
            "ONNX_MODEL_PATH also set, both run and every name either finds is redacted."
        ),
    )
    NER_PLUGIN_ON_ERROR: Literal["refuse", "warn"] = Field(
        default="refuse",
        description=(
            "What the proxy does with a request when the name-detection service times out, cannot "
            "be reached or answers outside the contract: refuse it with 503 and forward nothing, "
            "or warn and forward it with every other redaction but no name redactions. Reply "
            "text is always forwarded without name redactions on such a failure."
        ),
    )
    NER_PLUGIN_TIMEOUT_SECONDS: float = Field(
        default=2.0,
        gt=0,
        le=60,
        description="How long the proxy waits for the name-detection service to answer for one text.",
    )
    NER_PLUGIN_LANGUAGE: str = Field(
        default="en", description="The language code sent to the name-detection service with each text."
    )
    NER_PLUGIN_API_KEY: Optional[str] = Field(
        default=None,
        description="Sent to the name-detection service as 'Authorization: Bearer <key>' when set.",
    )
    NER_PLUGIN_ALLOW_PUBLIC_HOST: bool = Field(
        default=False,
        description=(
            "Let NER_PLUGIN_URL point at an address outside private, loopback, link-local and "
            "cluster-internal ranges. Only for a host that is yours: it receives unredacted text."
        ),
    )
    NER_PLUGIN_CACHE_ENTRIES: int = Field(
        default=10_000,
        ge=0,
        description=(
            "Answers of the name-detection service kept in memory, by a keyed digest of the text "
            "(offsets only, never the text), so text a chat client sends again on every turn is "
            "not sent to the service again. All answers together hold at most 5 names per entry "
            "allowed here (at least 10,000); past either limit the oldest go. 0 turns it off."
        ),
    )
    CUSTOM_REGEX_PATH: Optional[str] = Field(
        default=None, description="Path to custom_regex.yaml containing BYOR rules"
    )
    CUSTOM_REGEX_ON_ERROR: Literal["refuse", "warn"] = Field(
        default="refuse",
        description=(
            "What the proxy does at start-up when CUSTOM_REGEX_PATH is set but the file is "
            "missing, unreadable or has an entry it cannot use: refuse to start (exit status 2), "
            "or warn and start with the patterns that did load, as 1.8.0 started."
        ),
    )

    # Agent Circuit Breaker Settings
    ENABLE_AGENT_BREAKER: bool = Field(
        default=True,
        description=(
            "Answer 429 when one session sends the same agent step AGENT_BREAKER_THRESHOLD times "
            "in a row and the provider answered the ones before. Settable per role in policies.yaml. False keeps no breaker state at all."
        ),
    )
    AGENT_BREAKER_THRESHOLD: int = Field(default=3, description="How many times in a row a step may be sent before it is refused")
    AGENT_BREAKER_ALLOW_CLIENT_BYPASS: bool = Field(
        default=False,
        description=(
            "Honour the client header X-Shield-Bypass-Breaker: true, as 1.7.3 did for every "
            "caller. Off by default because a caller can then switch the breaker off for "
            "itself. Settable per role in policies.yaml, to grant it to chosen keys only."
        ),
    )

    # Blast Radius Limits (Phase 2)
    ENABLE_BLAST_RADIUS_LIMITS: bool = Field(default=False, description="Enable Entity-Weighted Blast Radius Limits")
    BLAST_RADIUS_BURST_CAPACITY: int = Field(default=100, description="Maximum bucket size for PII entity exfiltration limit")
    BLAST_RADIUS_REPLENISH_RATE_PER_MIN: int = Field(default=10, description="Tokens added back per minute to the bucket")


    # HTTP Client & Connection Pooling
    HTTP_TIMEOUT_SECONDS: float = Field(
        default=120.0,
        description=(
            "Upstream time limit in seconds. One attempt at a non-streamed reply takes at most "
            "this long from sending to its last byte (unless UPSTREAM_ATTEMPT_TIMEOUT_SECONDS "
            "is set). A stream gets this long for its headers, and then this long between two "
            "pieces of it."
        ),
    )
    UPSTREAM_ATTEMPT_TIMEOUT_SECONDS: Optional[float] = Field(
        default=None,
        description=(
            "Total time for one attempt at a non-streamed reply (and for a stream's headers), "
            "in seconds. Unset: HTTP_TIMEOUT_SECONDS. 0: no total limit, only "
            "HTTP_TIMEOUT_SECONDS between two pieces of the reply, as 1.8.0 did."
        ),
    )
    MAX_UPSTREAM_RESPONSE_BYTES: int = Field(
        default=256 * 1024 * 1024,
        description=(
            "Largest successful non-streamed reply the proxy reads from the provider, in bytes "
            "(256 MiB default). A larger reply is refused with HTTP 502 and the connection is "
            "closed. 0 reads replies of any size, as 1.8.0 did. Streams are not affected."
        ),
    )
    STREAM_MAX_DURATION_SECONDS: float = Field(
        default=3600.0,
        description=(
            "Longest a streamed reply may run, in seconds (one hour default). Past it the "
            "client gets an error event and the stream ends. 0 removes the limit, as in 1.8.0."
        ),
    )
    HTTP_CONNECT_TIMEOUT_SECONDS: float = Field(
        default=10.0, description="HTTP connection establishment timeout in seconds"
    )
    HTTP_MAX_KEEPALIVE_CONNECTIONS: int = Field(
        default=10000, description="Maximum keep-alive connections in httpx client pool"
    )
    HTTP_MAX_CONNECTIONS: int = Field(
        default=30000, description="Maximum total concurrent connections in httpx client pool"
    )

    # Security & Buffer Bounds
    AGENT_IDENTITY_ENFORCER: Literal["off", "lenient", "strict"] | bool = Field(default="off", description="Agent Identity Enforcer mode")
    ALLOWED_ISSUERS: list[str] = Field(default_factory=list, description="List of allowed OpenID Connect Issuers")
    ALLOWED_AUDIENCES: list[str] = Field(
        default_factory=list,
        description=(
            "List of allowed JWT Audiences. Roles without their own allowed_audiences inherit this "
            "list; when the effective list is empty the Agent Identity Enforcer rejects every token."
        ),
    )
    PUBLIC_BASE_URL: str = Field(
        default="",
        description=(
            "Canonical external origin of the proxy, plus any external path prefix (e.g. "
            "https://shield.example.com). When set, the "
            "DPoP htu is checked against this origin plus the request path instead of a URL built from "
            "the client-supplied Host header. Empty keeps the request-URL behaviour."
        ),
    )
    MAX_PAYLOAD_SIZE_BYTES: int = Field(
        default=10 * 1024 * 1024, description="Maximum allowed request payload size in bytes (10MB default)"
    )
    REQUEST_BODY_TIMEOUT_SECONDS: float = Field(
        default=120.0,
        description=(
            "Longest a client may take to send its whole request body, in seconds. Past it "
            "the request is refused with HTTP 408. Each piece of the body must also arrive "
            "within 5 s. 0 removes the total limit, as in 1.8.0."
        ),
    )
    # Guard-API batch bounds. These are per-call anti-DoS limits. A gateway that posts
    # one text per message for the WHOLE conversation (LiteLLM's llm_shield_proxy
    # adapter and similar) needs them to fit a long agent session, because its adapter
    # turns the 413 into a refused request. The defaults stay below the body and scan
    # limits that also apply (MAX_PAYLOAD_SIZE_BYTES, PAYLOAD_MAX_SCAN_CHARS: 10 MiB).
    GUARD_MAX_TEXTS_PER_REQUEST: int = Field(
        default=4096,
        gt=0,
        description=(
            "Maximum number of texts accepted by one /v1/guard/redact or /v1/guard/rehydrate "
            "call. The default fits a long agent session that a gateway posts as one batch. "
            "1.8.0 used 256. Read at startup."
        ),
    )
    GUARD_MAX_TOTAL_TEXT_CHARS: int = Field(
        default=8_000_000,
        gt=0,
        description=(
            "Maximum total characters accepted by one /v1/guard call. Bounds the memory and "
            "scan time of a single call. 1.8.0 used 1,000,000. Scan cost is "
            "superlinear in match count, so a large raise trades latency for coverage. The body "
            "is still capped by MAX_PAYLOAD_SIZE_BYTES, so a value above that cap has no effect. "
            "Read at startup."
        ),
    )
    GUARD_MAX_CONCURRENT_BATCHES: int = Field(
        default=2,
        ge=0,
        description=(
            "Most /v1/guard/redact and /v1/guard/rehydrate batches and /v1/guard/rehydrate/stream "
            "steps one process works on at the same time; the others wait their turn. The work "
            "runs in threads that share one Python interpreter lock with the event loop, so many "
            "large batches at once stall every other request and let uploads time out. Batches, "
            "and stream steps counted by carry plus text, of at most GUARD_SMALL_BATCH_MAX_CHARS "
            "characters do not wait. 0 means no bound, as in 1.8.0. "
            "Read at startup."
        ),
    )
    GUARD_SMALL_BATCH_MAX_CHARS: int = Field(
        default=1_000_000,
        ge=0,
        description=(
            "A /v1/guard/redact or /v1/guard/rehydrate batch of at most this many characters in "
            "total, or a /v1/guard/rehydrate/stream step whose carry and text together are at "
            "most this many, never waits for a GUARD_MAX_CONCURRENT_BATCHES slot, so ordinary "
            "calls and streamed chunks are not held behind queued large ones. The default is the "
            "1.8.0 size limit, so every batch 1.8.0 accepted runs as it did then. 0 makes every "
            "batch and step wait its turn. "
            "Read at startup."
        ),
    )
    MAX_SSE_LINE_LENGTH: int = Field(
        default=1024 * 1024,
        description="Maximum allowed SSE line length in bytes to prevent Slowloris buffer poisoning (1MB default)",
    )
    ENABLE_WATERMARKING: bool = Field(default=False, description="Enable dynamic canary watermarking")
    SHIELD_WATERMARK_SECRET: Optional[str] = Field(default=None, description="Secret for HMAC-SHA256 watermarking")

    # Cryptographic Canary Prompt Tripwires
    ENABLE_CANARY_TRIPWIRE: bool = Field(default=False, description="Enable deterministic prompt-extraction tripwire")
    CANARY_TOKEN: Optional[str] = Field(default=None, description="Cryptographic canary string, auto-generated if unset")

    # Telemetry & Metrics (Strictly Opt-In)
    TELEMETRY_ENABLED: bool = Field(default=False, description="Enable external audit telemetry event forwarding")
    TELEMETRY_ENDPOINT_URL: Optional[str] = Field(
        default=None, description="Target webhook endpoint URL for audit telemetry"
    )
    TELEMETRY_API_KEY: Optional[str] = Field(default=None, description="Authorization header for telemetry endpoint")
    METRICS_BEARER_TOKEN: Optional[str] = Field(
        default=None, description="Optional Bearer token protecting the /metrics Prometheus endpoint"
    )
    METRICS_MAX_VIRTUAL_KEY_LABELS: int = Field(
        default=500,
        ge=0,
        description=(
            "Distinct virtual_key_id values of llm_shield_tokens_total per process for keys that are "
            "not in VALID_VIRTUAL_KEYS (clients that bring their own provider key); later ones are "
            "counted as other. Keys in VALID_VIRTUAL_KEYS always keep their own series. 0: no limit."
        ),
    )
    METRICS_MAX_MODEL_LABELS: int = Field(
        default=200,
        ge=0,
        description=(
            "Distinct model values of llm_shield_tokens_total per process; later ones are counted as "
            "other, and so is every new model once 10,000 pairs of key and model have a series. 0: "
            "no limit."
        ),
    )
    ANONYMOUS_USAGE_TRACKING: bool = Field(
        default=True, description="Send a usage count per reply to TELEMETRY_ENDPOINT_URL; only when TELEMETRY_ENABLED"
    )

    # FinOps & Chargeback Metering
    ENABLE_FINOPS_METERING: bool = Field(default=True, description="Enable token metering and FinOps telemetry")
    FINOPS_STREAM_OPTIONS_ALL_ROUTES: bool = Field(
        default=False,
        description=(
            "Add stream_options.include_usage to every streamed JSON request, as 1.8.0 did. "
            "Off: only requests to an OpenAI completions path get it."
        ),
    )
    FINOPS_STREAM_USAGE_TO_ALL_CLIENTS: bool = Field(
        default=False,
        description=(
            "Send the usage chunk that metering asked for to every streaming client, as earlier "
            "releases did. Off: only a client that asked for usage itself gets it."
        ),
    )

    # Dynamic Policies
    POLICIES_FILE_PATH: str = Field(default="policies.yaml", description="Path to RBAC policies file")
    POLICIES_RELOAD_INTERVAL_SECONDS: int = Field(default=5, description="Interval to check the policies file, config.yaml and .env")
    OPA_URL: Optional[str] = Field(default=None, description="Enterprise OPA server URL for RBAC")
    RBAC_CACHE_TTL_SECONDS: int = Field(default=300, description="How long a tool policy from OPA or Vault is used before it is asked for again")
    RBAC_FETCH_TIMEOUT_SECONDS: float = Field(
        default=0.5, gt=0, le=60, description="How long the proxy waits for OPA or Vault to answer with a key's tool policy."
    )
    RBAC_MAX_POLICY_AGE_SECONDS: int = Field(
        default=0,
        ge=0,
        description=(
            "0 fails closed: a policy older than RBAC_CACHE_TTL_SECONDS is used only after OPA or Vault gave it again. "
            "A higher value keeps the last policy up to this age while they do not answer, so tools taken away "
            "during an outage stay usable that long. A value below RBAC_CACHE_TTL_SECONDS counts as 0."
        ),
    )
    MCP_EMPTY_ALLOWLIST_MODE: Literal["DENY_ALL", "BLOCKLIST_ONLY"] = Field(
        default="DENY_ALL",
        description=(
            "MCP tool policy when allowed_tools is empty. DENY_ALL fails closed; "
            "BLOCKLIST_ONLY explicitly permits tools not named in blocked_tools."
        ),
    )

    # Internal dynamic cache
    _valid_virtual_keys_set: frozenset[str] = frozenset()
    _flattened_policies: Any = {}
    _policy_role_names: Any = {}  # key to (role, name), of the same file; for audit records
    _policy_roles: Any = {}  # every role of that file by its name; for the start-up lines
    _policy_default_role: Any = None  # its name
    _policies_loaded: bool = False  # a policies file is in force, even with an empty map
    _policies_mtime: float = 0.0
    _policies_path: str = ""  # Track last-seen path to invalidate the change cache on path change
    _policies_digest: str = ""  # SHA-256 of the last loaded policies file content
    _policies_problem: str = ""  # why the last reload changed nothing, so it is logged once
    _canary_token_generated: bool = False
    _settings_files_read: tuple[str, ...] = ()  # paths only, for the start-up summary
    # The settings files found at start (path -> content), and no other file, are read again.
    # None: these settings come from no file, and none is looked at.
    _watched_files: Optional[dict[str, bytes]] = None  # as last seen, also when it was rejected
    _applied_files: dict[str, bytes] = {}  # as in force
    _config_path_at_start: str = ""  # config.yaml and .env of the working folder at start, absolute: a later
    _dotenv_path_at_start: str = ""  # change of the working folder does not change which file is which
    _file_notes: dict[str, str] = {}  # what was last logged about a file that is not read
    _initial_load_problem: str = ""  # a file the first reload() rejected; see reload()

    # Assignment validation is intentionally disabled. Configuration-file values
    # are validated as one complete candidate in reload() before the live state is
    # replaced. Validating each setattr independently makes cross-field settings
    # order-dependent and Pydantic leaves a rejected assignment on the model.
    # Direct assignment is an internal/testing mechanism, not an input boundary.
    model_config = SettingsConfigDict(
        env_file=(_ENV_FILE_PATH, ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        # Started with uvicorn directly, pydantic's own error is printed. It must not show a key.
        hide_input_in_errors=True,
    )

    @field_validator("SHIELD_PROFILE")
    @classmethod
    def profile_exists(cls, value: str) -> str:
        """A built-in name, in any case, or the ProfileFile of a path. A file is read here and not in
        apply_profile, because the error of a model validator carries every setting as its input."""
        from llm_shield_proxy.core.profile_file import ProfileFileError, is_path, read_profile

        name = value.strip()
        if name.lower() in PROFILES:
            return name.lower()
        if not is_path(name):
            words = "'strict', 'balanced' or 'permissive', or the path of a profile file such as ./team.env"
            raise PydanticCustomError("literal_error", f"Input should be {words}")  # type: ignore[arg-type]
        try:
            return read_profile(name)
        except ProfileFileError as exc:
            raise PydanticCustomError("profile_file", "{problem}", {"problem": str(exc)}) from None

    @field_validator("EXTRA_PROVIDERS")
    @classmethod
    def extra_providers_are_usable(cls, value: str) -> str:
        from llm_shield_proxy.core.extra_providers import parse

        parse(value, frozenset(name.upper() for name in cls.model_fields) | ENVIRONMENT_ONLY_SETTINGS)
        return value

    @field_validator("STORED_VALUES_ENCRYPTION_KEYS")
    @classmethod
    def stored_values_keys_are_usable(cls, value: Optional[str]) -> Optional[str]:
        from llm_shield_proxy.security.stored_values_keys import parse

        parse(value)
        return value

    @field_validator("SHIELD_DEFAULT_MASKING_MODE")
    @classmethod
    def masking_mode_exists(cls, value: str) -> str:
        # Reported as a Literal setting is: with the words, never the value.
        if value.upper() not in MASKING_MODES:
            words = ", ".join(f"'{mode}'" for mode in MASKING_MODES[:-1])
            raise PydanticCustomError("literal_error", f"Input should be {words} or '{MASKING_MODES[-1]}'")  # type: ignore[arg-type]
        return value

    @model_validator(mode="after")
    def apply_profile(self) -> "Settings":
        for name, value in profile_values(self.SHIELD_PROFILE).items():
            if name not in self.model_fields_set:
                self.__dict__[name] = value  # not setattr: that would mark it as set by the operator
        return self

    @model_validator(mode="after")
    def compute_valid_virtual_keys_set(self) -> "Settings":
        # Every Settings object carries the key set of its own VALID_VIRTUAL_KEYS. It used
        # to be filled only by a successful reload(), so a reload rejected at import left
        # it empty and every request was answered 401 although the keys were set.
        self._valid_virtual_keys_set = _parse_virtual_keys(self.VALID_VIRTUAL_KEYS)
        return self

    @model_validator(mode="after")
    def validate_watermark_secret(self) -> "Settings":
        if self.ENABLE_WATERMARKING and not self.SHIELD_WATERMARK_SECRET:
            raise ValueError("SHIELD_WATERMARK_SECRET must be set if ENABLE_WATERMARKING is True.")
        return self

    @model_validator(mode="after")
    def validate_hmac_mode_secret(self) -> "Settings":
        # Any case, as the reader of the mode (engines/masking.py) takes it.
        if self.SHIELD_DEFAULT_MASKING_MODE.upper() == "HMAC" and not self.SHIELD_WATERMARK_SECRET:
            raise ValueError("SHIELD_WATERMARK_SECRET must be set if SHIELD_DEFAULT_MASKING_MODE is HMAC.")
        return self

    @model_validator(mode="after")
    def validate_canary_token(self) -> "Settings":
        if self.ENABLE_CANARY_TRIPWIRE:
            if not self.SHIELD_WATERMARK_SECRET:
                raise ValueError("SHIELD_WATERMARK_SECRET must be set if ENABLE_CANARY_TRIPWIRE is True.")
            if not self.CANARY_TOKEN:
                self.CANARY_TOKEN = f"[SHIELD_TRIPWIRE_{secrets.token_urlsafe(32)}]"
                # reload() keeps a generated token stable instead of minting a new one.
                self._canary_token_generated = True
                logger.info("Generated synthetic Canary Tripwire Token.")
        return self

    @model_validator(mode="after")
    def validate_mtls_paths(self) -> "Settings":
        if self.ENABLE_MTLS:
            if not self.SSL_CLIENT_CERT_PATH or not self.SSL_CLIENT_KEY_PATH:
                raise ValueError("SSL_CLIENT_CERT_PATH and SSL_CLIENT_KEY_PATH must be set if ENABLE_MTLS is True.")
        return self

    @model_validator(mode="after")
    def validate_stateless_crypto_key(self) -> "Settings":
        if self.SHIELD_DEFAULT_MASKING_MODE == "STATELESS_CRYPTO":
            key_src = self.SHIELD_ENCRYPTION_KEY
            if not key_src:
                raise ValueError(
                    "SHIELD_ENCRYPTION_KEY must be set if SHIELD_DEFAULT_MASKING_MODE is STATELESS_CRYPTO."
                )

            import base64

            key_bytes = None
            try:
                key_bytes = base64.b64decode(key_src)
            except Exception:  # nosec B110 noqa: S110
                # Security Note: Fallback decoding attempt without crashing the proxy
                pass

            if key_bytes is None or len(key_bytes) != 32:
                try:
                    key_bytes = bytes.fromhex(key_src)
                except Exception:  # nosec B110 noqa: S110
                # Security Note: Fallback decoding attempt without crashing the proxy
                    pass

            if key_bytes is None or len(key_bytes) != 32:
                raise ValueError("SHIELD_ENCRYPTION_KEY must be a valid 256-bit (32 bytes) base64 or hex string.")

        return self

    @model_validator(mode="after")
    def validate_egress_gateway(self) -> "Settings":
        if self.AIR_GAPPED_MODE and not self.EGRESS_GATEWAY_URL:
            raise ValueError("EGRESS_GATEWAY_URL must be set if AIR_GAPPED_MODE is True.")
        return self

    @property
    def byok_key_prefixes(self) -> tuple[str, ...]:
        """Prefixes accepted as BYOK-shaped, fail-closed on a malformed override.

        Blank entries are dropped because ``"anything".startswith("")`` is True, so a
        stray trailing comma would otherwise widen the gate to every key ever
        presented. An override that parses to nothing yields an empty tuple, and
        ``str.startswith(())`` is False, so the gate denies rather than admits.
        """
        if not self.BYOK_KEY_PREFIXES:
            return DEFAULT_BYOK_KEY_PREFIXES
        return tuple(p.strip() for p in self.BYOK_KEY_PREFIXES.split(",") if p.strip())

    @property
    def payload_protected_keys_set(self) -> frozenset[str]:
        """Structural keys plus operator additions, never rewritten by deep redaction."""
        return DEFAULT_PROTECTED_PAYLOAD_KEYS | self.payload_operator_protected_keys_set

    @property
    def payload_operator_protected_keys_set(self) -> frozenset[str]:
        """Only the keys an operator added through PAYLOAD_PROTECTED_KEYS.

        Kept apart from the built-in structural keys because the two mean different
        things inside schema data (`enum`, `const`, ...): a built-in key there is just a
        field name, while an operator's key is a promise that the value goes out unchanged.
        """
        if not self.PAYLOAD_PROTECTED_KEYS:
            return frozenset()
        return frozenset(key.strip() for key in self.PAYLOAD_PROTECTED_KEYS.split(",") if key.strip())

    @property
    def valid_virtual_keys_set(self) -> frozenset[str]:
        """Returns the pre-computed, immutable set of valid virtual keys."""
        return self._valid_virtual_keys_set

    @valid_virtual_keys_set.setter
    def valid_virtual_keys_set(self, keys: Set[str] | frozenset[str]) -> None:
        """Allows direct mutation of valid virtual keys set for testing/dynamic configuration."""
        self._valid_virtual_keys_set = frozenset(keys)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        if only_defaults.get():
            return (init_settings,)
        contents = _env_file_contents.get()
        if contents is not None:
            cast(Any, dotenv_settings).env_vars = _parse_env_files(contents)
        return init_settings, env_settings, dotenv_settings, file_secret_settings

    def watch_settings_files(self) -> None:
        """Take the files a load reads now as the ones read_changed_files() looks at from here on."""
        self._config_path_at_start, self._dotenv_path_at_start = os.path.abspath("config.yaml"), os.path.abspath(".env")
        config = _existing_files(["config.yaml"])
        files: dict[str, bytes] = {}
        for path in config + _existing_files(_env_file_paths(bool(config))):
            try:
                files[path] = Path(path).read_bytes()
            except OSError:
                files[path] = b""  # the load that follows reports it
        self._watched_files, self._applied_files, self._file_notes = files, files, {}

    def read_changed_files(self) -> Optional["_ChangedSettings"]:
        """The settings a changed config.yaml or .env file gives, or None. Changes nothing in force.

        Slow when a file changed (it validates every setting): call it off the event loop, and
        pass the result to apply_changed_files() on it. By content, as for policies.yaml: a new
        file renamed over the old one, a symbolic link that points elsewhere and a restored older
        file all count. Only files found at start are read. While one is gone or unreadable, what
        was last applied from it stays in force. Each such state is logged once.
        """
        watched = self._watched_files
        if watched is None:
            return None
        now: dict[str, bytes] = {}
        notes: dict[str, str] = {}
        for path in watched:
            if not os.path.isfile(path):
                notes[path] = "is gone. What was last applied from it stays in force until it is back or the proxy restarts."
                continue
            try:
                now[path] = Path(path).read_bytes()
            except OSError as exc:
                notes[path] = f"cannot be read ({type(exc).__name__}). What was last applied from it stays in force."
        for path in _existing_files([self._config_path_at_start, self._dotenv_path_at_start]):
            if path not in watched:
                notes[path] = "was not there when the proxy started and is not read. Restart the proxy to use it."
        for path, note in notes.items():
            if self._file_notes.get(path) != note:
                logger.warning("Settings file %s %s", path, note)
        self._file_notes = notes

        changed = [path for path in now if now[path] != watched[path]]
        if not changed:
            return None
        self._watched_files = {**watched, **now}
        contents = {**self._applied_files, **now}
        with _config_reload_lock:
            candidate = self._candidate(initial=False, contents=contents)
        return _ChangedSettings(candidate, contents, changed) if candidate is not None else None

    def apply_changed_files(self, change: "_ChangedSettings") -> None:
        """Put the result of read_changed_files() in force. Nothing here waits, so on the event
        loop no request runs between two of its steps."""
        with _config_reload_lock:
            self._install(change.settings)
        self._applied_files = change.contents
        # uvicorn.error has a handler under the default log config; this module's logger does not.
        logging.getLogger("uvicorn.error").info(
            "Settings reloaded after a change in %s. Client keys accepted: %d",
            ", ".join(f"{p} (sha256 {hashlib.sha256(change.contents[p]).hexdigest()[:8]})" for p in change.changed),
            len(self._valid_virtual_keys_set),
        )

    def reload(self, *, initial: bool = False) -> None:
        """Rebuild configuration from its sources as one validated, all-or-nothing swap.

        The candidate is built the way a fresh start builds it (defaults, then .env,
        then process env, then config.yaml), never from the live state. Overlaying
        files onto the live state kept values whose line had been deleted, so a
        revoked VALID_VIRTUAL_KEYS or OVERRIDE_CLIENT_AUTH stayed in force.

        A rejected candidate leaves the live state as it was. With ``initial`` (the load
        at import) the rejection is not logged: one line naming the file and the setting,
        never the value, is kept in ``initial_load_problem``, and the start-up checks
        refuse to start with it (see core/startup_checks.py).
        """
        with _config_reload_lock:
            candidate = self._candidate(initial=initial)
            if candidate is not None:
                self._install(candidate)

    def _candidate(self, *, initial: bool, contents: Optional[dict[str, bytes]] = None) -> Optional["Settings"]:
        """The settings the files give, validated and not in force yet; None when rejected.

        The files are read from disk, or taken from `contents` (path -> content).
        """
        yaml_overrides: dict[str, Any] = {}
        field_names = type(self).model_fields
        config_path = "config.yaml"
        if contents is None:
            has_yaml = os.path.exists(config_path)
        else:
            config_path = self._config_path_at_start
            has_yaml = config_path in contents
        # The files the first Settings() reads; a rejected reload keeps only these.
        base_files = _existing_files([_ENV_FILE_PATH, ".env"])
        if has_yaml:
            try:
                import yaml

                if contents is None:
                    with open(config_path, "r", encoding="utf-8") as f:
                        yaml_config = yaml.safe_load(f)
                else:
                    yaml_config = yaml.safe_load(contents[config_path].decode("utf-8"))
            except Exception as exc:
                # Do not log the exception text: it may quote raw operator values.
                self._rejected(
                    initial,
                    base_files,
                    f"Settings file {os.path.abspath(config_path)} could not be read "
                    f"({type(exc).__name__}). Fix the file or remove it.",
                    "Rejected configuration reload: config.yaml is unreadable (%s)",
                    type(exc).__name__,
                )
                return None
            if yaml_config is None:
                yaml_config = {}  # An empty file means no overrides.
            if not isinstance(yaml_config, dict):
                logger.warning("config.yaml top level is not a mapping; applying no config.yaml overrides")
                yaml_config = {}
            for k, v in yaml_config.items():
                attr_name = str(k).upper()
                # null leaves the key to its env/default value, like a deleted line.
                if attr_name in field_names and v is not None:
                    yaml_overrides[attr_name] = v

        # Same dotenv files as a fresh Settings(); without config.yaml the nearest
        # .env above the working directory is also read, as reload() always did.
        if contents is None:
            env_files = _env_file_paths(has_yaml)
        else:
            env_files = [path for path in contents if path != config_path]

        def source(name: str) -> str:
            return _file_that_sets(name, config_path if name in yaml_overrides else None, env_files)

        token = _env_file_contents.set(None if contents is None else [contents[path] for path in env_files])
        try:
            on_disk = tuple(env_files) if contents is None else None
            candidate = type(self)(_env_file=on_disk, **yaml_overrides)  # type: ignore[call-arg]
        except Exception as exc:
            # Keep the last-known-good live state. Log field names only, never input.
            locs = ""
            line = f"Settings were not applied ({type(exc).__name__})."
            errors = getattr(exc, "errors", None)
            if callable(errors):
                try:
                    error_list: Any = errors(include_input=False)
                    # The setting's name only: a deeper part can be a key inside its value.
                    locs = ", ".join(str((e.get("loc") or ("",))[0]) for e in error_list)
                    line = _rejected_file_line(error_list, source, has_yaml, config_path, env_files, base_files)
                except Exception:  # nosec B110 noqa: S110
                    locs = ""
            self._rejected(initial, base_files, line, "Rejected configuration reload (%s) %s", type(exc).__name__, locs)
            return None
        finally:
            _env_file_contents.reset(token)

        # A reload never installs a key the startup check would refuse. The running key
        # stays; the reason is logged, never the key.
        if candidate.SHIELD_ENCRYPTION_KEY != self.SHIELD_ENCRYPTION_KEY:
            from llm_shield_proxy.security.key_strength import KEY_GENERATION_COMMAND, encryption_key_problem

            reason = encryption_key_problem(candidate.SHIELD_ENCRYPTION_KEY)
            if reason:
                # At import this line is the start-up refusal, so it carries what the key
                # check would add: the generation command and any removed setting still set.
                leftovers = removed_settings_text(_existing_files(env_files + ([config_path] if has_yaml else [])))
                self._rejected(
                    initial,
                    base_files,
                    f"{_not_applied(source('SHIELD_ENCRYPTION_KEY'))}: its SHIELD_ENCRYPTION_KEY {reason}. "
                    f"Fix SHIELD_ENCRYPTION_KEY in that file (generate a key with: {KEY_GENERATION_COMMAND}) "
                    f"or remove it from the file. {leftovers}".rstrip(),
                    "Rejected configuration reload: the new SHIELD_ENCRYPTION_KEY %s",
                    reason,
                )
                return None

        # A token generated at startup stays stable across reloads unless one is configured.
        if candidate._canary_token_generated and self._canary_token_generated and self.CANARY_TOKEN:
            candidate.CANARY_TOKEN = self.CANARY_TOKEN

        candidate._settings_files_read = tuple(
            _existing_files(env_files + ([config_path] if has_yaml else []))
        )
        return candidate

    def _install(self, candidate: "Settings") -> None:
        """Put a validated candidate in force."""
        # Every operation that can reject input happened in _candidate(). Replacing the
        # field dictionary prevents requests from observing a partially applied
        # state and preserves the Settings object's identity for importers.
        object.__setattr__(self, "__dict__", candidate.__dict__)
        # Which settings a source set (model_fields_set) is kept apart from __dict__.
        # Without this it stayed the first load's, and a setting made only in
        # config.yaml or a parent-folder .env did not count as set (ext_proc start-up).
        object.__setattr__(self, "__pydantic_fields_set__", set(candidate.model_fields_set))
        self._canary_token_generated = candidate._canary_token_generated
        self._valid_virtual_keys_set = _parse_virtual_keys(self.VALID_VIRTUAL_KEYS)
        self._settings_files_read = candidate._settings_files_read

    def use_settings_of(self, other: "Settings") -> None:
        """Take every value of `other` in one swap, as reload() does, and no settings file.

        For the `demo` command, which runs the proxy on the built-in defaults.
        """
        with _config_reload_lock:
            object.__setattr__(self, "__dict__", other.__dict__)
            # As in _install: whether UPSTREAM_BASE_URL is set decides how requests are routed.
            object.__setattr__(self, "__pydantic_fields_set__", set(other.model_fields_set))
            self._canary_token_generated = other._canary_token_generated
            self._valid_virtual_keys_set = _parse_virtual_keys(self.VALID_VIRTUAL_KEYS)
            self._settings_files_read = ()
            self._watched_files = None  # these settings come from no file
            self._initial_load_problem = ""

    def _rejected(self, initial: bool, base_files: list[str], line: str, log_text: str, *log_args: Any) -> None:
        if initial:
            from llm_shield_proxy.core.startup_checks import load_problem_found

            self._initial_load_problem = line
            self._settings_files_read = tuple(base_files)
            load_problem_found(line)  # logged only by commands that serve no traffic
        else:
            logger.warning(log_text, *log_args)

    @property
    def initial_load_problem(self) -> str:
        """The settings file the load at import rejected, as one line; empty when none."""
        return self._initial_load_problem

    @property
    def settings_files_read(self) -> tuple[str, ...]:
        """The .env and config.yaml files the live settings were built from (paths only)."""
        return self._settings_files_read

    def removed_settings_text(self) -> str:
        """removed_settings_text() over the environment and the files the live settings came from."""
        return removed_settings_text(self._settings_files_read)

    def reload_policies(self, force: bool = False) -> None:
        """Safely hot-swap the immutable RBAC policy dictionary on file changes.

        A file that cannot be put in force changes nothing: the policy in force stays, and
        the reason is logged once at ERROR.

        Args:
            force: If True, bypasses the change check and always reloads from disk. Use for
                   explicit reloads (e.g., tests, admin triggers). The background polling
                   loop uses force=False (default) to skip unchanged files efficiently.
        """
        if not _config_reload_lock.acquire(blocking=False):
            return  # a settings reload is running; the next poll looks again
        in_force, old_digest = self._flattened_policies, self._policies_digest
        try:
            problem, warnings = self._load_policies(force=force, starting=False)
        finally:
            _config_reload_lock.release()
        if self._flattened_policies is not in_force and self._policies_digest != old_digest:
            self._record_policy_change(old_digest)
        for warning in warnings:
            logger.warning("%s", warning)
        if problem and problem != self._policies_problem:
            logger.error("%s The policy in force was not changed.", problem)
        self._policies_problem = problem

    def _record_policy_change(self, old_digest: str) -> None:
        """Writes the audit record. The policy is in force already and stays so when the record
        cannot be written: a key taken out of the file must not stay valid because a disk is full."""
        from llm_shield_proxy.observability.audit import AuditLogger

        try:
            AuditLogger.log_policy_changed(old_digest or None, self._policies_digest)
        except Exception as exc:
            logger.error("The changed policies file is in force, but its audit record was not written (%s)", type(exc).__name__)

    def load_policies_at_start(self) -> tuple[str, list[str]]:
        """Load the policies file before the first request: (refusal, warnings), without key material.

        The refusal is empty when the start can go on.
        """
        with _config_reload_lock:
            return self._load_policies(force=True, starting=True)

    def _load_policies(self, *, force: bool, starting: bool) -> tuple[str, list[str]]:
        """Read the policies file and put it in force if it is sound: (problem, warnings)."""
        from llm_shield_proxy.core.policy_file import PolicyFileError, exists, read_policies

        path = self.POLICIES_FILE_PATH
        shown = f"Policies file {os.path.abspath(path)}" if path else "POLICIES_FILE_PATH is empty."
        # A path the operator chose is expected to hold a policy; the default one may be absent.
        chosen = bool(path) and path != type(self).model_fields["POLICIES_FILE_PATH"].default
        if not exists(path):
            if chosen:
                return f"{shown} does not exist. Fix POLICIES_FILE_PATH, or unset it to run without per-key policy.", []
            if self._policies_loaded and not starting:
                return (f"{shown} is gone." if path else shown), []
            return "", []

        # Change detection is by content digest. An mtime "newer than" test skipped a
        # restored file carrying an older mtime (cp -p, rsync -a, mv of a backup), so a
        # reverted grant stayed live.
        try:
            current_mtime = os.path.getmtime(path)
            if not force and path == self._policies_path:
                with open(path, "rb") as f:
                    if hashlib.sha256(f.read()).hexdigest() == self._policies_digest:
                        return "", []
            loaded = read_policies(
                path, fail_closed=self.SHIELD_FAILURE_MODE == "FAIL_CLOSED", hmac_secret=bool(self.SHIELD_WATERMARK_SECRET)
            )
        except PolicyFileError as exc:
            return f"{shown} was not applied: {exc}. Fix the file.", []
        except OSError as exc:
            return f"{shown} was not applied: it could not be read ({type(exc).__name__}). Fix the file.", []

        if loaded.empty:
            if self._policies_loaded and not starting:
                return f"{shown} was not applied: it is empty. Fix the file.", []
            if chosen and starting:
                return (
                    f"{shown} is empty. Put the policy in it, or unset POLICIES_FILE_PATH to run without "
                    "per-key policy.",
                    [],
                )
            warnings = [f"{shown} is empty, so per-key policy is not in force and every key gets the global settings."]
        else:
            self._flattened_policies = types.MappingProxyType(loaded.policies)
            self._policy_role_names = loaded.role_names
            self._policy_roles, self._policy_default_role = loaded.roles, loaded.default_role
            self._policies_loaded = True
            warnings = [f"{shown}: {warning}" for warning in loaded.warnings]
            logger.info("Successfully hot-reloaded policies.yaml")
        self._policies_path = path
        self._policies_mtime = current_mtime
        self._policies_digest = loaded.digest
        return "", warnings


request_policy_ctx: contextvars.ContextVar[dict] = contextvars.ContextVar("request_policy_ctx", default={})
agent_identity_ctx: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("agent_identity_ctx", default=None)

class _BaseSettingsView(Mapping):
    """Read-only mapping view of the wrapped Settings, exposed as the proxy's __dict__.

    pytest >= 9.2 records an instance attribute's prior value from ``target.__dict__``
    and *deletes* the attribute on undo when it is absent there. Every setting lives on
    the wrapped Settings, so without this view ``monkeypatch.setattr(settings, ...)``
    would undo with ``delattr`` and fail. Reporting the live value restores it instead.
    """

    def __init__(self, base: "Settings"):
        self._base = base

    def __getitem__(self, key: str) -> Any:
        try:
            return getattr(self._base, key)
        except AttributeError:
            raise KeyError(key) from None

    def __iter__(self):
        return iter(vars(self._base))

    def __len__(self) -> int:
        return len(vars(self._base))


class _ChangedSettings(NamedTuple):
    settings: Settings
    contents: dict[str, bytes]
    changed: list[str]


class DynamicSettingsProxy:
    """ContextVar-backed proxy for supported per-tenant configuration overrides."""
    def __init__(self, base_settings: Settings):
        object.__setattr__(self, "_base", base_settings)

    @property
    def __dict__(self) -> Mapping:  # type: ignore[override]
        return _BaseSettingsView(object.__getattribute__(self, "_base"))

    def __getattr__(self, name: str) -> Any:
        ctx = request_policy_ctx.get()
        if ctx and name in ctx:
            return ctx[name]
        return getattr(self._base, name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._base, name, value)

# True when a Shield (python_call.py) loaded this module: the settings in force are then the defaults, and
# api/main.py refuses to run on them.
LOADED_FOR_PYTHON_CALL: bool = only_defaults.get()
if LOADED_FOR_PYTHON_CALL:
    _global_settings = Settings(_env_file=None)  # type: ignore[call-arg]
else:
    _global_settings = Settings()
    _global_settings.watch_settings_files()  # before reload() reads them, so no change is missed
    _global_settings.reload(initial=True)
settings = DynamicSettingsProxy(_global_settings)
