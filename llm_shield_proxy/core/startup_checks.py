"""Settings checks run by the `llm-shield-proxy` command before the server starts.

A bad setting stops the command with one line per problem, naming the setting and the
fix, and exit status 2. The value itself is never printed: it may be a key.
"""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple
from urllib.parse import urlparse

EXIT_BAD_SETTING = 2

# Ends each line of a URL refusal: the setting that starts the proxy anyway, as 1.8.0 did.
URL_CHECK_WARN_HINT = "Or, if this URL is not used, set STARTUP_URL_CHECK=warn to start anyway."


# pydantic error types whose message is fixed text or comes from the schema only (a type
# name, the allowed literal values). Any other message may quote part of the input (a URL,
# a UUID, a union tag), so it is replaced by NOT_VALID.
_FIXED_TEXT_ERRORS = frozenset(
    {
        "missing",
        "string_type",
        "string_unicode",
        "list_type",
        "dict_type",
        "model_type",
        "model_attributes_type",
        "int_type",
        "int_parsing",
        "int_from_float",
        "float_type",
        "float_parsing",
        "bool_type",
        "bool_parsing",
        "literal_error",
        "profile_file",  # core/profile_file.py: the file, the line and the setting, never a value
    }
)
NOT_VALID = "the value is not valid"


def validation_message(item: Any, *, own_rules: bool = False) -> str:
    """The message of one pydantic error, only when it cannot carry any of the input.

    ``own_rules`` also allows the text of a ValueError raised by the model's own validators,
    for a model whose validators raise fixed text only (Settings).
    """
    kind = item.get("type")
    if kind in _FIXED_TEXT_ERRORS or (own_rules and kind == "value_error"):
        return str(item.get("msg") or NOT_VALID).rstrip(".")
    return NOT_VALID


def validation_error_lines(error: Any) -> List[str]:
    """One line per setting a pydantic ValidationError rejected, without the value."""
    lines: List[str] = []
    for item in error.errors(include_input=False):
        message = validation_message(item, own_rules=True)
        location = item.get("loc") or ()
        if not location:
            # A rule across several settings; its message names them.
            lines.append(f"Settings are not valid: {message}.")
            continue
        name = str(location[0])
        fix = f"Fix {name} in the environment or the .env file, or unset it to use the default."
        if item.get("type") == "profile_file":
            fix = "Fix the file, or the path in SHIELD_PROFILE."
        lines.append(f"Setting {name} is not valid: {message}. {fix}")
    return lines


def _url_problem(name: str, value: str, schemes: Tuple[str, ...]) -> str:
    parsed = urlparse(value)
    allowed = " or ".join(f"{scheme}://" for scheme in schemes)
    if parsed.scheme not in schemes or not (parsed.netloc or parsed.scheme == "unix"):
        return f"Setting {name} is not a usable URL. Fix: give a full URL starting with {allowed}."
    return ""


def on_egress_gateway(url: str, gateway_url: str) -> bool:
    """Whether `url` has the scheme, host and port of the egress gateway; its path may differ."""

    def origin(value: str) -> Tuple[str, str, Optional[int]]:
        parsed = urlparse(value)
        port = parsed.port or {"https": 443, "http": 80}.get(parsed.scheme)
        return parsed.scheme, (parsed.hostname or "").rstrip("."), port

    try:
        return bool(origin(url)[1]) and origin(url) == origin(gateway_url)
    except ValueError:  # a malformed port
        return False


def url_setting_problems(settings: Any) -> List[str]:
    """Problems with the URL settings the proxy dials, one line each."""
    checks: List[Tuple[str, Any, Tuple[str, ...]]] = [("UPSTREAM_BASE_URL", settings.UPSTREAM_BASE_URL, ("https", "http"))]
    if settings.FALLBACK_BASE_URL:
        checks.append(("FALLBACK_BASE_URL", settings.FALLBACK_BASE_URL, ("https", "http")))
    if settings.REDIS_URL:
        checks.append(("REDIS_URL", settings.REDIS_URL, ("redis", "rediss", "unix")))
    if settings.AIR_GAPPED_MODE and settings.EGRESS_GATEWAY_URL:
        checks.append(("EGRESS_GATEWAY_URL", settings.EGRESS_GATEWAY_URL, ("https", "http")))
    problems = [_url_problem(name, value or "", schemes) for name, value, schemes in checks]
    return [problem for problem in problems if problem]


def extra_providers_refusal(settings: Any, vault_was_read: bool = False) -> str:
    """The refusal line for EXTRA_PROVIDERS next to other settings and the environment, or "".

    Its own form is checked when it is read (core/extra_providers.py)."""
    from llm_shield_proxy.core import extra_providers

    entries = extra_providers.configured(settings)
    if entries and settings.AIR_GAPPED_MODE:
        return (
            "EXTRA_PROVIDERS cannot be used with AIR_GAPPED_MODE: its requests would not go through the egress gateway. "
            "Unset one of them."
        )
    if settings.ENABLE_VAULT_SECRETS and not vault_was_read:
        return ""  # the key can come from there
    for entry in entries.values():
        if entry.key_name and not extra_providers.key_of(entry, settings.ENABLE_VAULT_SECRETS):
            return extra_providers.missing_key_text(entry)
    return ""


def _is_this_computer(host: str) -> bool:
    """Whether `host`, from an address the operator set, names this computer. String work, no pattern."""
    if host == "localhost" or host.endswith(".localhost") or host in ("::1", "host.docker.internal"):
        return True
    rest = host[4:]
    return host.startswith("127.") and bool(rest) and all(char in "0123456789." for char in rest)


def _named_provider_lines(settings: Any) -> List[str]:
    from llm_shield_proxy.core import extra_providers

    return [
        f"  Named provider {entry.name}: {url_for_log(entry.address)}, "
        + (f"key from {entry.key_name}" if entry.key_name else "no key")
        for entry in extra_providers.configured(settings).values()
    ]


def keys_over_plain_http(settings: Any) -> str:
    """The warning for named providers whose key leaves this computer unencrypted, or ""."""
    from llm_shield_proxy.core import extra_providers

    names = [
        entry.name
        for entry in extra_providers.configured(settings).values()
        if entry.key_name
        and entry.address.startswith("http://")
        and not _is_this_computer(urlparse(entry.address).hostname or "")
    ]
    if not names:
        return ""
    return (
        f"EXTRA_PROVIDERS: the key of {', '.join(names)} goes over plain http to another computer. "
        "Use an https:// address, unless the network between them is trusted."
    )


# Ends a refusal for processes without a shared store: the setting that starts anyway.
SHARED_STATE_WARN_HINT = "Or set SHARED_STATE_CHECK=warn to start anyway."


def shared_state_problem(settings: Any, workers: int = 1) -> str:
    """The line for several processes that would each keep their own state, or "".

    Without REDIS_URL every process keeps its own session vaults, rate-limit buckets and
    agent-loop counts. The proxy cannot count its replicas, so EXPECTED_REPLICAS says how
    many there are; ``workers`` is the number of worker processes of this one.
    """
    if settings.REDIS_URL:
        return ""
    replicas = int(settings.EXPECTED_REPLICAS or 1)
    found = []
    if replicas > 1:
        found.append(f"EXPECTED_REPLICAS is {replicas}")
    if workers > 1:
        found.append(f"{workers} worker processes run")
    if not found:
        return ""
    return (
        f"{' and '.join(found)}, and REDIS_URL is not set, so each process keeps its own session "
        "vaults, rate limits and agent-loop counts. A restore that reaches another process than "
        "the redaction leaves the stand-ins in the text, and each process applies the rate "
        "limits on its own. Set REDIS_URL so all of them share one store."
    )


# --- Refusals raised while the app starts (its lifespan) ---------------------------------

SETTINGS_FILE_WARN_HINT = "Or set STARTUP_SETTINGS_FILE_CHECK=warn to start without that file."


class StartupRefusal(RuntimeError):
    """A start-up check refused to start. Its text is the one line to print, with the fix.

    It never carries a setting's value. The app's lifespan raises it; StartupRefusalReporter
    turns the server's traceback for it into that one line.
    """


# Set when a refusal reached the server, so the `llm-shield-proxy` command can exit with
# EXIT_BAD_SETTING instead of the server's own start-up failure status.
_refused: List[str] = []


def refused_at_startup() -> bool:
    return bool(_refused)


def settings_file_refusal(settings: Any) -> str:
    """The refusal line for a settings file the load at import rejected, or ""."""
    problem = settings.initial_load_problem
    if not problem or settings.STARTUP_SETTINGS_FILE_CHECK == "warn":
        return ""
    return f"{problem} {SETTINGS_FILE_WARN_HINT}"


def configured_audit_key(settings: Any) -> Any:
    """The Ed25519 key in AUDIT_SIGNING_KEY_FILE, else in AUDIT_SIGNING_PRIVATE_KEY (PEM or a
    32-byte seed in base64 or hex), or None when neither is set. A key that is set and cannot be
    loaded raises StartupRefusal: records are never signed with another key than the configured one."""
    from pathlib import Path

    from llm_shield_proxy.compliance.evidence import load_ed25519_private_key_material

    raw = settings.AUDIT_SIGNING_PRIVATE_KEY
    key_file = settings.AUDIT_SIGNING_KEY_FILE
    if key_file:
        try:
            raw = Path(key_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise StartupRefusal(
                f"Could not read AUDIT_SIGNING_KEY_FILE {key_file} ({type(exc).__name__}). "
                "Fix the path or the file's permissions."
            ) from exc
        except UnicodeDecodeError:
            raw = ""  # not text, so not a key: refused below
    if not (key_file or raw):
        return None
    try:
        return load_ed25519_private_key_material(raw or "")
    except Exception as exc:
        if key_file:
            raise StartupRefusal(
                f"AUDIT_SIGNING_KEY_FILE {key_file} does not hold an Ed25519 private key (PEM, or a "
                "32-byte seed in base64 or hex). Put the audit signing key in that file."
            ) from exc
        # No text of the error: it can describe the value.
        raise StartupRefusal(
            f"AUDIT_SIGNING_PRIVATE_KEY is set but does not hold an Ed25519 private key ({type(exc).__name__}). "
            "Set it to a PEM with its line breaks, or to a 32-byte seed in base64 or hex, or unset it "
            "to sign with a key made at each start."
        ) from None


def refusal_before_workers(settings: Any) -> str:
    """The refusal line for what can be decided without the app, or "".

    uvicorn runs several workers in processes of their own. When one refuses to start, the
    parent ends with exit status 0 or starts the worker again, so the command looks before it
    starts them. It must stay cheap: it does not import the detection engine or api.main, load
    a model or contact a service. What only those can tell is left to the workers."""
    import logging

    before = logging.root.manager.disable
    logging.disable(logging.WARNING)  # each worker logs its warnings itself
    try:
        _check_before_workers(settings)
    except StartupRefusal as refused:
        return str(refused)
    finally:
        logging.disable(before)
    return ""


def _check_before_workers(settings: Any) -> None:
    """Only rules a worker's own function decides, called here, and "the file can be read"."""
    from importlib.util import find_spec

    from llm_shield_proxy.engines.document_scan import reader_problem
    from llm_shield_proxy.security.key_strength import weak_key_refusal

    configured_audit_key(settings)
    _check_audit_log(settings)
    _check_files_are_readable(settings)
    name_service_problem = ""
    if (settings.NER_PLUGIN_URL or "").strip():
        from llm_shield_proxy.engines.ner_plugin import url_problem

        name_service_problem = url_problem(settings.NER_PLUGIN_URL.strip())
    refusal = (
        settings.load_policies_at_start()[0]
        # The two libraries are looked up first: importing them takes time and memory.
        or (reader_problem() if find_spec("pypdf") is None else "")
        or (bedrock_sigv4_check(settings)[0] if find_spec("botocore") is None else "")
        or name_service_problem
        or query_forward_refusal(settings)
        or extra_providers_refusal(settings)
        # With Vault on the key can come from there, so only a worker knows it.
        or ("" if settings.ENABLE_VAULT_SECRETS else weak_key_refusal(settings.SHIELD_ENCRYPTION_KEY, settings.removed_settings_text()))
    )
    if refusal:
        raise StartupRefusal(refusal)


def inbound_tls_refusal(
    cert: Optional[str], key: Optional[str], client_ca: Optional[str], one_process: bool = False
) -> str:
    """The refusal line for the files of inbound TLS, or "". With none of the three the proxy serves http.

    A part of them used to start plain http without a word. The files are loaded with the function
    uvicorn uses. No path is shown: a key pasted in place of its path would be printed.
    A pipe can be read once, so with ``one_process`` it is left to the server.
    """
    if not cert and not key:
        if not client_ca:
            return ""
        return (
            "CLIENT_CA_FILE is set but TLS_CERT_FILE and TLS_KEY_FILE are not, so the proxy cannot ask clients for a "
            "certificate. Set TLS_CERT_FILE and TLS_KEY_FILE too (--tls-cert-file, --tls-key-file), or unset CLIENT_CA_FILE."
        )
    if not cert or not key:
        given, absent = ("TLS_CERT_FILE", "TLS_KEY_FILE") if cert else ("TLS_KEY_FILE", "TLS_CERT_FILE")
        return (
            f"{given} is set but {absent} is not, so the proxy cannot serve https. Set both "
            "(--tls-cert-file, --tls-key-file), or unset both to serve plain http."
        )
    import os
    import ssl
    import stat

    given_paths = [path for path in (cert, key, client_ca) if path and os.path.exists(path)]
    pipes = {path for path in given_paths if one_process and stat.S_ISFIFO(os.stat(path).st_mode)}
    try:
        for name, path in (("TLS_CERT_FILE", cert), ("TLS_KEY_FILE", key), ("CLIENT_CA_FILE", client_ca)):
            if path and path not in pipes:
                _require_readable(name, path)
        if pipes:
            return ""
        with open(key, "rb") as stream:
            if b"ENCRYPTED" in stream.read():
                return ""  # the server asks for the password; asking here too would be one time more
        from uvicorn.config import create_ssl_context

        create_ssl_context(cert, key, None, ssl.PROTOCOL_TLS_SERVER, ssl.CERT_NONE, client_ca, None)
    except StartupRefusal as refused:
        return str(refused)
    except (ImportError, TypeError):
        return ""  # another uvicorn: the server decides
    except (OSError, ValueError) as exc:  # ssl.SSLError is an OSError
        return (
            f"The files for inbound TLS cannot be used ({type(exc).__name__}). "
            "Fix TLS_CERT_FILE, TLS_KEY_FILE and CLIENT_CA_FILE, or the options that name them."
        )
    return ""


def _require_readable(name: str, path: str) -> None:
    try:
        with open(path, "rb") as stream:
            stream.read(1)
    except OSError as exc:
        raise StartupRefusal(
            f"The file {name} names cannot be read ({type(exc).__name__}). Fix the path or the file's permissions."
        ) from exc


def _check_audit_log(settings: Any) -> None:
    from llm_shield_proxy.observability import audit_sink

    path = settings.AUDIT_DURABLE_PATH or ""
    before_placeholder, placeholder, _ = path.partition("{")
    try:
        if placeholder:
            # {pid} or {instance_id}: each worker opens a file of its own, never this process. A
            # sink makes the folder of its file and nothing else until the first record.
            audit_sink.JSONLFileAuditSink(before_placeholder + "x")
        else:
            audit_sink.open_durable_sink(settings.AUDIT_DURABILITY, path)
    except audit_sink.SINK_ERRORS as exc:
        raise StartupRefusal(audit_sink.sink_refusal(exc)) from exc


def _check_files_are_readable(settings: Any) -> None:
    """The files a worker is sure to open with these settings. Their content is the worker's to judge."""
    import os

    client = ("OUTBOUND_CLIENT_CERT", "OUTBOUND_CLIENT_KEY")
    client_used = all(getattr(settings, name) for name in client)
    if settings.ENABLE_MTLS and not client_used:
        client, client_used = ("SSL_CLIENT_CERT_PATH", "SSL_CLIENT_KEY_PATH"), True
    for name, used in (
        ("CUSTOM_REGEX_PATH", settings.CUSTOM_REGEX_ON_ERROR != "warn"),
        ("ONNX_MODEL_PATH", settings.ENABLE_TIER3_ONNX_NER),
        ("CA_BUNDLE_FILE", not settings.INSECURE_SKIP_VERIFY),  # a folder is allowed
        *((name, client_used) for name in client),
    ):
        path = getattr(settings, name)
        if not (used and path) or (name == "CA_BUNDLE_FILE" and os.path.isdir(path)):
            continue
        _require_readable(name, path)


def check_before_serving(settings: Any) -> None:
    """Checks the app runs first in its lifespan, whichever server starts it."""
    import logging

    logger = logging.getLogger(__name__)
    refusal = settings_file_refusal(settings)
    if refusal:
        raise StartupRefusal(refusal)
    if settings.initial_load_problem:
        logger.warning("%s Starting without that file (STARTUP_SETTINGS_FILE_CHECK=warn).", settings.initial_load_problem)
    # Logged through the server's logger: the app's own loggers have no handler of their own,
    # so an INFO line there would not show.
    server_log = logging.getLogger("uvicorn.error")

    # The per-key policy is in force before the first request, or the proxy does not start.
    refusal, policy_warnings = settings.load_policies_at_start()
    if refusal:
        raise StartupRefusal(refusal)
    for line in policy_warnings:
        server_log.warning("%s", line)

    # Custom patterns (CUSTOM_REGEX_PATH) that did not load: 1.8.0 started without them, so
    # values the operator meant to protect reached the provider.
    from llm_shield_proxy.engines.pii_engine import pii_engine

    problem = pii_engine.custom_regex_problem
    if problem and settings.CUSTOM_REGEX_ON_ERROR != "warn":
        raise StartupRefusal(f"{problem} Fix the file, or set CUSTOM_REGEX_ON_ERROR=warn to start without it.")
    if problem:
        logger.warning("%s Starting without the patterns that did not load (CUSTOM_REGEX_ON_ERROR=warn).", problem)
    refusal, warning = custom_pattern_name_check(settings, pii_engine)
    if refusal:
        raise StartupRefusal(refusal)
    if warning:
        server_log.warning("%s", warning)
    from llm_shield_proxy.engines.document_scan import reader_problem

    problem = reader_problem()
    if problem:
        raise StartupRefusal(problem)
    if pii_engine.name_model_problem:
        # Until 1.12.0 the proxy started and replaced no names; only /readyz said so.
        raise StartupRefusal(pii_engine.name_model_problem)
    ner_plugin_refusal, ner_plugin_warning = ner_plugin_check(settings, pii_engine)
    if ner_plugin_refusal:
        raise StartupRefusal(ner_plugin_refusal)
    if ner_plugin_warning:
        server_log.warning("%s", ner_plugin_warning)
    refusal = query_forward_refusal(settings) or extra_providers_refusal(settings)
    if refusal:
        raise StartupRefusal(refusal)
    refusal, warning = redaction_choices_check(settings, pii_engine)
    if refusal:
        raise StartupRefusal(refusal)
    refusal, warning_sigv4 = bedrock_sigv4_check(settings)
    if refusal:
        raise StartupRefusal(refusal)
    if warning_sigv4:
        server_log.warning("%s", warning_sigv4)
    if warning:
        server_log.warning("%s", warning)
    warning = keys_over_plain_http(settings)
    if warning:
        server_log.warning("%s", warning)
    if settings.CUSTOM_REGEX_PATH:
        # Also when none loaded: "Loaded 0" is how an operator sees that nothing protects them.
        names = pii_engine.custom_pattern_names
        server_log.info("Loaded %d custom patterns: %s", len(names), ", ".join(names) or "none")
    problem = shared_state_problem(settings)
    if problem and settings.SHARED_STATE_CHECK == "refuse":
        raise StartupRefusal(f"{problem} {SHARED_STATE_WARN_HINT}")
    if problem:
        server_log.warning("%s", problem)
    for warning in role_switches_without_effect(settings, pii_engine):
        server_log.warning("%s", warning)
    report_unknown_setting_names(settings, server_log)


# Most role names in one line.
_MOST_ROLES_LISTED = 5


def _role_name(settings: Any, name: Any) -> str:
    """A role's name for a start-up line, or its place in the file when the name can hold a key."""
    from llm_shield_proxy.api.main import written_role_name

    return written_role_name(name, "") or f"number {list(settings._policy_roles).index(name) + 1} in the file"


def role_switches_without_effect(settings: Any, engine: Any) -> List[str]:
    """One warning for each switch that a role turns on and that does nothing, because the proxy lacks what it needs."""

    def turned_on_in(switch: str, unless: str = "") -> str:
        names = [n for n, role in settings._policy_roles.items() if role and role.get(switch) and not role.get(unless)]
        shown = ", ".join(_role_name(settings, name) for name in names[:_MOST_ROLES_LISTED])
        return shown + (f" and {len(names) - _MOST_ROLES_LISTED} more" if len(names) > _MOST_ROLES_LISTED else "")

    lines = []
    # A role can only turn name detection off: the model and the name service are the whole proxy's.
    if not engine.name_redaction_active and (roles := turned_on_in("ENABLE_TIER3_ONNX_NER")):
        lines.append(
            f"People's names are not detected for role {roles}: ENABLE_TIER3_ONNX_NER: true has no effect in a "
            "role, which can only turn name detection off. To detect names, set ENABLE_TIER3_ONNX_NER=true with "
            "ONNX_MODEL_PATH, or NER_PLUGIN_URL, in the proxy's own settings."
        )
    # A token is made at start only when the proxy's own setting turns the tripwire on.
    if not settings.CANARY_TOKEN and (roles := turned_on_in("ENABLE_CANARY_TRIPWIRE", unless="CANARY_TOKEN")):
        lines.append(
            f"The canary tripwire is off for role {roles}: ENABLE_CANARY_TRIPWIRE: true has no effect in a role "
            "while there is no canary token. To turn it on, set CANARY_TOKEN, in the proxy's own settings or in the role."
        )
    return lines


def query_forward_refusal(settings: Any) -> str:
    """The refusal line for a credential name in QUERY_FORWARD_ALLOW, or "".

    A credential never travels in a forwarded query (a per-key value ignores such a name)."""
    from llm_shield_proxy.core.config import credential_query_names

    refused = credential_query_names(settings.QUERY_FORWARD_ALLOW)
    if not refused:
        return ""
    return (
        f"QUERY_FORWARD_ALLOW lists {', '.join(refused)}, which names a credential, and a credential "
        "never travels in a forwarded query. Remove the name from QUERY_FORWARD_ALLOW."
    )


def custom_pattern_name_check(settings: Any, engine: Any) -> Tuple[str, str]:
    """(refusal, warning) for custom pattern names with a ":". Either may be "".

    A session vault in Redis stores "<r|w>:<type>:<value>" and reads the type up to the next
    ":". With a type ACME:ID the next request of the session read the value as "ID:<value>"
    and restored that. The in-memory vault does not write this text, so it restores such a
    type correctly: there it is a warning, for the day REDIS_URL is set.
    """
    entries = engine.custom_patterns_with_colon
    if not entries:
        return "", ""
    where = f"Custom patterns file {settings.CUSTOM_REGEX_PATH} (CUSTOM_REGEX_PATH): {', '.join(entries)} has a ':' in its name"
    fix = "Rename it with letters, digits and underscores only"
    if not settings.REDIS_URL:
        return "", f"{where}. This works without REDIS_URL, but the proxy will not start with it once REDIS_URL is set. {fix}."
    broken = "and with REDIS_URL set its values come back wrong from the second request of a session on"
    if settings.CUSTOM_REGEX_ON_ERROR == "warn":
        return "", f"{where}, {broken}. {fix}. Starting anyway (CUSTOM_REGEX_ON_ERROR=warn)."
    return f"{where}, {broken}. {fix}, or set CUSTOM_REGEX_ON_ERROR=warn to start anyway.", ""


def bedrock_sigv4_check(settings: Any) -> Tuple[str, str]:
    """(refusal, warning) for BEDROCK_AUTH=sigv4. Either may be "". No value is shown.

    Refused without botocore: every Bedrock request would fail. A warning when neither
    UPSTREAM_BASE_URL nor FALLBACK_BASE_URL is an https Bedrock runtime host, since then
    nothing is signed.
    """
    if getattr(settings, "BEDROCK_AUTH", "api_key") != "sigv4":
        return "", ""
    from llm_shield_proxy.api import bedrock_sigv4

    try:
        import botocore.auth  # noqa: F401
    except ImportError:
        return bedrock_sigv4.MISSING_BOTOCORE, ""
    for url in (settings.UPSTREAM_BASE_URL, settings.FALLBACK_BASE_URL):
        parsed = urlparse(url or "")
        if bedrock_sigv4.signs_for(parsed.hostname, parsed.scheme):
            return "", ""
    return "", (
        "BEDROCK_AUTH=sigv4 is set, but neither UPSTREAM_BASE_URL nor FALLBACK_BASE_URL is an https "
        "Bedrock runtime host (bedrock-runtime.<region>.amazonaws.com), so no request is signed."
    )


def ner_plugin_check(settings: Any, engine: Any) -> Tuple[str, str]:
    """(refusal, warning) for NER_PLUGIN_URL: unusable as written, or outside your network.

    The service receives request text before redaction, so a URL that points outside the
    operator's network is refused here, before any text is sent (the client checks again
    before its first call, for the commands that serve no traffic).
    """
    if not (settings.NER_PLUGIN_URL or "").strip():
        return "", ""
    if engine.ner_plugin_problem:
        return engine.ner_plugin_problem, ""
    if not engine.enable_tier3:
        return "", ""
    from llm_shield_proxy.engines.ner_plugin import public_host_problem

    return public_host_problem(settings.NER_PLUGIN_URL.strip(), bool(settings.NER_PLUGIN_ALLOW_PUBLIC_HOST))


# Most names listed in the one INFO line for a file.
_MOST_NAMES_LISTED = 8


def report_unknown_setting_names(settings: Any, log: Any) -> None:
    """Report the names in a settings file or the environment that are not settings. Never the value.

    A name close to a setting (a likely misspelling) gets one warning with the suggestion.
    Any other name in the environment is not mentioned. The other names of a file, often a shared .env with other programs' names, get one INFO
    line per file. Never stops start-up: if the scan fails, nothing is logged.
    """
    try:
        import os

        from llm_shield_proxy.core.config import (
            ENVIRONMENT_ONLY_SETTINGS,
            misspelt_environment_names,
            unknown_setting_names,
        )

        misspelt = "%s sets %s, which is not a setting of this version, so it is ignored. Did you mean %s?"
        for name, close in misspelt_environment_names():
            log.warning(misspelt, "The environment", name, close)
        others: dict[str, list[str]] = {}
        for path, name, close in unknown_setting_names(settings.settings_files_read):
            if name.upper() in ENVIRONMENT_ONLY_SETTINGS:
                if not os.environ.get(name.upper()):
                    log.warning(
                        "%s sets %s, which the proxy reads from the process environment only, so it is ignored here. "
                        "Set it as an environment variable of the proxy, for example with export or docker run -e.",
                        path,
                        name,
                    )
            elif close:
                log.warning(misspelt, path, name, close)
            else:
                others.setdefault(path, []).append(name)
        for path, names in others.items():
            shown = ", ".join(names[:_MOST_NAMES_LISTED])
            more = len(names) - _MOST_NAMES_LISTED
            tail = f" and {more} more" if more > 0 else ""
            log.info(
                "%s also sets %d names that are not settings of this version and are ignored: %s%s.",
                path,
                len(names),
                shown,
                tail,
            )
    except Exception:  # nosec B110 noqa: S110 - a failed scan must not stop start-up
        pass


def redaction_choices_check(settings: Any, engine: Any) -> Tuple[str, str]:
    """(refusal, warning) for REDACTION_ALLOW_VALUES and REDACTION_DISABLED_TYPES, "" for none.

    A line names an entry by its number, never its text. Used by the server and `redact`.
    """
    import unicodedata

    from llm_shield_proxy.engines import redaction_choices as choices
    from llm_shield_proxy.engines.pii_engine import request_scan_budget

    _allow, problems = choices.allow_list(settings.REDACTION_ALLOW_VALUES)
    disabled, more = choices.disabled_types(settings.REDACTION_DISABLED_TYPES, engine.entity_types)
    profile = getattr(settings, "SHIELD_PROFILE", "")
    line = getattr(profile, "lines", {}).get("REDACTION_DISABLED_TYPES")
    if line and "REDACTION_DISABLED_TYPES" not in settings.model_fields_set:
        more = [f"The profile file {profile}, line {line}: {problem}" for problem in more]
    problems += more
    for number, entry in enumerate(choices.setting_items(settings.REDACTION_ALLOW_VALUES) or [], start=1):
        if problems:
            break
        if entry.startswith("*"):
            continue
        # A budget of its own, sized to the entry bound, not to PAYLOAD_MAX_SCAN_CHARS.
        with request_scan_budget(separate=True, limit=choices.MAX_ALLOW_ENTRY_CHARS):
            found = engine.detect_spans(unicodedata.normalize("NFKC", entry), operator_choices=False)
        if {span[2] for span in found} & choices.NEVER_ALLOWED_TYPES:
            problems.append(
                f"REDACTION_ALLOW_VALUES entry {number} looks like a key, a token or an encoded value, "
                "and those are always replaced"
            )
    if problems:
        return f"{problems[0]}. Fix the setting or unset it.", ""
    off = sorted(disabled & choices.NEVER_ALLOWED_TYPES)
    if not off:
        return "", ""
    return "", (
        f"REDACTION_DISABLED_TYPES turns off {', '.join(off)}: keys, tokens and encoded values of "
        "these types are sent to the provider unchanged."
    )


# The address the `llm-shield-proxy` command binds, for the start-up summary. Empty when
# another server starts the app, or with more than one worker: the server's own
# "running on" line says it then.
LISTEN_ADDRESS = ""

# Path segments the summary may show. It is an allow-list because a secret can be any
# string: a short token in a path (a gateway or webhook URL) cannot be told from a word by
# its length or its characters. A segment not on the list, such as a deployment name or a
# token, hides the whole path.
_SHOWN_PATH_WORDS = frozenset({"api", "openai", "anthropic", "v1", "inference", "compatible-mode"})
_API_VERSION_SEGMENT = re.compile(r"^v[0-9]+((alpha|beta)[0-9]*)?$", re.IGNORECASE)


def _segment_is_shown(segment: str) -> bool:
    return segment.lower() in _SHOWN_PATH_WORDS or bool(_API_VERSION_SEGMENT.match(segment))


def url_for_log(url: str) -> str:
    """`url` without anything that can hold a credential: never userinfo, query or fragment.

    The path is kept only when every segment is on the allow-list (API version words and a
    few fixed names); otherwise only scheme, host and port are shown.
    Anything but an http or https URL with a host is not shown at all: without a scheme,
    `user:password@host` parses as scheme `user` and path `password@host`.
    """
    if not url:
        return "(not set)"
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if parsed.scheme not in ("http", "https") or not host:
        return "(not shown: not an http or https URL with a host)"
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    shown = f"{parsed.scheme}://{host}" + (f":{port}" if port else "")
    path = parsed.path.rstrip("/")
    risky = parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.params
    if path and not risky and all(_segment_is_shown(part) for part in path.split("/")[1:]):
        return shown + path
    return shown + (" (rest of the URL not shown)" if path or risky else "")


def _provider_key_state(settings: Any) -> str:
    if getattr(settings, "BEDROCK_AUTH", "api_key") == "sigv4":
        from llm_shield_proxy.api import bedrock_sigv4

        parsed = urlparse(settings.UPSTREAM_BASE_URL or "")
        if bedrock_sigv4.signs_for(parsed.hostname, parsed.scheme):
            return "not needed (Bedrock requests are signed with the proxy's AWS credentials, BEDROCK_AUTH=sigv4)"
    from llm_shield_proxy.api import provider_routes
    from llm_shield_proxy.api.main import resolve_upstream_key

    if provider_routes.path_decides():
        return "yes" if any(map(provider_routes.provider_key, provider_routes.LABELS)) else NO_PROVIDER_KEY
    host = (urlparse(settings.UPSTREAM_BASE_URL or "").hostname or "").lower().rstrip(".")
    if resolve_upstream_key(host):
        return "yes"
    return NO_KEY_FOR_LOCAL_ADDRESS if provider_routes.keyless_address() else NO_PROVIDER_KEY


# Shown after "no": a Shield that serves only /v1/guard/* (LiteLLM's guardrail) needs no
# provider key. The provider routes may not need one either: a role can carry its own key,
# and BYOK passthrough forwards the client's key. A proxy-mode operator still reads "no" first.
NO_PROVIDER_KEY = "no (/v1/guard/* needs none)"
NO_KEY_FOR_LOCAL_ADDRESS = "no (requests go to this local address without a key)"


def _keys_without_a_role(settings: Any) -> str:
    """The client keys that are known and still refused: the policies file gives them no role."""
    from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id

    roles = settings._flattened_policies
    if not settings._policies_loaded or settings.SHIELD_FAILURE_MODE != "FAIL_CLOSED" or "default_role" in roles:
        return ""
    refused = sum(key not in roles and get_virtual_key_id(key) not in roles for key in settings.valid_virtual_keys_set)
    return f" ({refused} without a role in the policies file: refused with HTTP 403)" if refused else ""


def _open_admission(settings: Any) -> str:
    """A setting that lets a client in without a listed key, so "0" does not read as "all 401"."""
    if settings.OVERRIDE_CLIENT_AUTH:
        return " (OVERRIDE_CLIENT_AUTH is on: any caller is accepted)"
    if settings.ENABLE_OPEN_BYOK_PASSTHROUGH:
        return " (ENABLE_OPEN_BYOK_PASSTHROUGH is on: provider keys are accepted too)"
    return ""


def _session_store_state(settings: Any) -> str:
    """Where session vaults and rate limits live. Never the Redis URL: it can hold a password.

    The line does not name REDIS_URL: the warning above it does, and a URL problem is named
    on one line only.
    """
    from llm_shield_proxy.engines import stored_values

    if settings.REDIS_URL:
        return f"Redis, shared by the processes that use it (connection not checked at start), {stored_values.describe()}"
    replicas = int(settings.EXPECTED_REPLICAS or 1)
    if replicas > 1:
        return f"this process only, though EXPECTED_REPLICAS is {replicas}"
    return "this process only"


def profile_state(settings: Any) -> str:
    """The profile, what it changes from the defaults, and the settings of its group that differ from it.

    The settings of a profile take fixed words only, or type names, so no secret can show here.
    """
    from llm_shield_proxy.core.config import PROFILES, Settings, profile_values

    profile = settings.SHIELD_PROFILE
    base, group = getattr(profile, "base", profile), profile_values(profile)
    applied, own = [], []
    for name in dict.fromkeys(name for values in (*PROFILES.values(), group) for name in values):
        value = getattr(settings, name)
        value = ",".join(map(str, value)) if isinstance(value, list) else value
        shown = f"{name}={str(value).lower() if isinstance(value, bool) else value}"
        if value != group.get(name, Settings.model_fields[name].default):
            own.append(shown)
        elif name in group:
            applied.append(shown)
    changes = ", ".join(applied) or ("no setting changed" if group else "the defaults")
    shown_name = f"{profile}, from {base}" if base != profile else base
    return f"{shown_name} ({changes})" + (f"; set by you: {', '.join(own)}" if own else "")


def _forwarding_lines(settings: Any) -> List[str]:
    """Where requests go. With several provider keys, also which providers are on, or why only one is."""
    from llm_shield_proxy.api import provider_routes as routes

    if routes.path_decides():
        on, off = routes.providers_on_and_off()
        states = []
        for state, names in (("on", on), ("off", off)):
            for label, _, why in (name.partition(" ") for name in names):
                states.append(f"{label} {state} {why}".rstrip())
        return [
            "  Forwarding to: the provider that the path of each request belongs to",
            f"  Providers by route: {', '.join(states)}",
        ]
    lines = [f"  Forwarding to: {url_for_log(settings.UPSTREAM_BASE_URL)}"]
    if routes.address_is_set() and not settings.AIR_GAPPED_MODE:
        host = urlparse(settings.UPSTREAM_BASE_URL or "").hostname
        others = [
            routes.KEY_SETTINGS[provider]
            for provider, address in routes.ADDRESSES.items()
            if urlparse(address).hostname != host and routes.provider_key(provider, shared=False)
        ]
        if others:
            # A client that names its provider in X-Upstream-Base-Url gets that provider's key.
            unused = "" if settings.ALLOW_CLIENT_UPSTREAM_OVERRIDE else f" ({', '.join(others)} not used)"
            lines.append(f"  Providers by route: off, one provider: UPSTREAM_BASE_URL is set{unused}")
    return lines


def _document_scan_state(settings: Any) -> str:
    mode = settings.DOCUMENT_SCAN
    if mode == "off":
        return "sent as they are (DOCUMENT_SCAN=off)"
    found = "replaced by their redacted text" if mode == "redact" else "refused"
    unreadable = "sent unread" if settings.DOCUMENT_SCAN_UNREADABLE == "forward" else "refused"
    return f"read; with personal data {found}; unreadable ones {unreadable}"


def _envoy_listener_state(settings: Any) -> str:
    from llm_shield_proxy.api.main import ext_proc_state

    return {
        "running": f"running at {settings.EXT_PROC_SOCK_PATH}",
        "not_installed": "off (an Envoy that uses it needs llm-shield-proxy[ext-proc])",
        "not_started": "off (it could not start, see the warning above)",
    }.get(ext_proc_state(), "off")


def _names_state(settings: Any, engine: Any) -> str:
    if engine.name_redaction_active:
        return "yes"
    if settings.ENABLE_TIER3_ONNX_NER:
        return "no (ENABLE_TIER3_ONNX_NER is on, but neither ONNX_MODEL_PATH nor NER_PLUGIN_URL is set)"
    return "no (the name model is off)"


def _policies_state(settings: Any) -> str:
    """The policies file in force: its path, how much it holds and its default role. Never a key."""
    import os

    if not settings._policies_loaded:
        return "none"
    roles, keys, default = settings._policy_roles, len(settings._policy_role_names), settings._policy_default_role
    default_role = "no default role" if default is None else f"default role: {_role_name(settings, default)}"
    counts = f"{len(roles)} role{'s' * (len(roles) != 1)}, {keys} key{'s' * (keys != 1)} with a role"
    return f"{os.path.abspath(settings._policies_path)} ({counts}, {default_role})"


def _encryption_key_state(settings: Any) -> str:
    if settings.SHIELD_ENCRYPTION_KEY:
        return "set (a value keeps its stand-in after a restart)"
    if settings.ENABLE_VAULT_SECRETS:
        return "read from HashiCorp Vault, when it holds one"
    return (
        "NOT SET. Each start gives the same value another stand-in, so open chats change for the provider and "
        "Claude can refuse its earlier thinking. Set SHIELD_ENCRYPTION_KEY to the output of `openssl rand -hex 32` and keep it"
    )


def startup_summary(settings: Any, engine: Any, mcp_note: str = "") -> str:
    """One block saying where the proxy listens and forwards and what it protects. No value.

    A line may only say what is known at this moment: the server binds the address after it, and
    Redis, the name service and the MCP server are first called for a request."""
    import os

    names_on = bool(engine.name_redaction_active)
    tiers = ["1 (patterns)"]
    if engine.enable_tier2 and settings.ENABLE_TIER2_ENTROPY:
        tiers.append("2 (entropy)")
    plugin = getattr(engine, "_ner_plugin", None) if engine.enable_tier3 else None
    if names_on:
        tiers.append("3 (name model)" if getattr(engine, "_onnx_session", None) else "3 (name service)")
    files = settings.settings_files_read
    lines = ["Start-up summary:"]
    if LISTEN_ADDRESS:
        lines.append(f"  Listen address: {LISTEN_ADDRESS}")
    lines += _forwarding_lines(settings) + _named_provider_lines(settings)
    if settings.AIR_GAPPED_MODE and settings.EGRESS_GATEWAY_URL:
        lines.append(f"  Through the egress gateway: {url_for_log(settings.EGRESS_GATEWAY_URL)}")
        if settings.FALLBACK_BASE_URL and not on_egress_gateway(settings.FALLBACK_BASE_URL, settings.EGRESS_GATEWAY_URL):
            lines.append("  Failover: off (FALLBACK_BASE_URL is not on the egress gateway)")
    lines += [
        f"  Client keys accepted: {len(settings.valid_virtual_keys_set)}{_keys_without_a_role(settings)}{_open_admission(settings)}",
        f"  Provider key set: {_provider_key_state(settings)}",
        f"  Detector tiers on: {', '.join(tiers)}",
        f"  Names detected: {_names_state(settings, engine)}",
        *([f"  Name model: {settings.ONNX_MODEL_PATH}"] if names_on and getattr(engine, "_onnx_session", None) else []),
        *([f"  Name service: {url_for_log(plugin.url)} (first called for a request)"] if plugin is not None else []),
        f"  Custom patterns loaded: {len(engine.custom_pattern_names)}",
    ]
    from llm_shield_proxy.engines.redaction_choices import setting_items

    types_off = setting_items(settings.REDACTION_DISABLED_TYPES)
    if types_off:
        lines.append(f"  Types off: {', '.join(types_off)}")
    lines.append(f"  PDF and Word documents: {_document_scan_state(settings)}")
    lines.append(f"  Session store: {_session_store_state(settings)}")
    lines.append(f"  Encryption key: {_encryption_key_state(settings)}")
    lines.append(f"  Profile: {profile_state(settings)}")
    lines.append(f"  Failure mode: {settings.SHIELD_FAILURE_MODE}")
    lines.append(f"  FIPS 140-3 self-test: {'passed' if settings.FIPS_STRICT_MODE else 'not enforced (FIPS_STRICT_MODE=false)'}")
    if settings.ENABLE_VAULT_SECRETS:
        from llm_shield_proxy.security.vault_client import vault_provider

        lines.append(f"  Secrets from HashiCorp Vault: {vault_provider.describe_secrets()}")
    lines.append(f"  Envoy listener: {_envoy_listener_state(settings)}")
    mcp_server = os.environ.get("UPSTREAM_MCP_BASE_URL")
    lines.append(f"  MCP: {f'upstream {url_for_log(mcp_server)}' if mcp_server else f'no upstream set {mcp_note}'.rstrip()}")
    lines.append(f"  Policies file: {_policies_state(settings)}")
    none = "none besides the policies file" if settings._policies_loaded else "none"
    lines.append(f"  Settings files read: {', '.join(files) or none}")
    return "\n".join(lines)


# --- Commands that serve no traffic ------------------------------------------------------
#
# The subcommands (assess, benchmark, compliance-report, ...) have no start-up check that
# refuses with the lines above, so they log each one at WARNING, once, and carry on, as
# 1.8.0 did. The server does not: its start-up check prints the line itself.
_load_problems_reported: List[str] = []
_report_load_problems: List[bool] = []


def report_load_problems() -> None:
    """Log the settings file, custom patterns and name model problems found so far, and later ones."""
    import sys

    _report_load_problems.append(True)
    config = sys.modules.get("llm_shield_proxy.core.config")
    live = getattr(config, "_global_settings", None)
    if live is not None:
        load_problem_found(live.initial_load_problem)
    engine = getattr(sys.modules.get("llm_shield_proxy.engines.pii_engine"), "pii_engine", None)
    if engine is not None:
        load_problem_found(engine.custom_regex_problem)
        load_problem_found(engine.name_model_problem)


def load_problem_found(line: str) -> None:
    """Called where a settings file, a custom patterns file or a name model is rejected."""
    if not line or not _report_load_problems or line in _load_problems_reported:
        return
    import logging

    _load_problems_reported.append(line)
    logging.getLogger(__name__).warning("%s Continuing without the part that was not applied.", line)


class StartupRefusalReporter:
    """ASGI middleware: a StartupRefusal is reported as its one line, not a traceback.

    Starlette reports a lifespan error to the server with the whole traceback, and uvicorn
    logs it at ERROR: 40 to 50 lines in which the reason is the last one. For a
    StartupRefusal the message becomes that line. The traceback is kept when the server
    logs at debug level. Every other scope passes through unchanged.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "lifespan":
            await self.app(scope, receive, send)
            return

        async def send_one_line(message: Any) -> None:
            if message.get("type") == "lifespan.startup.failed":
                import logging
                import sys

                error = sys.exc_info()[1]
                # The server prints the failure as soon as it gets this message. Audit lines
                # queued before it (the start-up record) are written by background threads,
                # so they are let out first: a refused start ends with the refusal.
                try:
                    from llm_shield_proxy.observability.audit import AuditLogger

                    AuditLogger.wait_for_pending_output()
                except Exception:  # nosec B110 noqa: S110
                    # The report must go out even if the audit module cannot be waited on.
                    pass
                if isinstance(error, StartupRefusal):
                    _refused.append(str(error))
                    if not logging.getLogger("uvicorn.error").isEnabledFor(logging.DEBUG):
                        message = {**message, "message": str(error)}
            await send(message)

        await self.app(scope, receive, send_one_line)
