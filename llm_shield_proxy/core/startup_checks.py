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
        lines.append(
            f"Setting {name} is not valid: {message}. "
            f"Fix {name} in the environment or the .env file, or unset it to use the default."
        )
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


def refusal_before_workers(settings: Any, workers: int = 1, inbound_tls: Tuple[Optional[str], ...] = ()) -> str:
    """The refusal line for what the settings and the local files alone decide, or "".

    uvicorn runs several workers in processes of their own. When one refuses to start, the
    parent ends with exit status 0 or starts the worker again, so the command looks before it
    starts them. It must stay cheap: it does not import the detection engine or api.main, load
    a model or contact a service. What only those can tell is left to the workers.
    ``inbound_tls`` is the certificate, key and client CA file of a server that serves https."""
    import logging

    before = logging.root.manager.disable
    logging.disable(logging.WARNING)  # each worker logs its warnings itself
    try:
        _check_before_workers(settings, workers, inbound_tls)
    except StartupRefusal as refused:
        return str(refused)
    finally:
        logging.disable(before)
    return ""


def _check_before_workers(settings: Any, workers: int, inbound_tls: Tuple[Optional[str], ...]) -> None:
    if inbound_tls:
        _check_inbound_tls(*inbound_tls)
    configured_audit_key(settings)
    _check_audit_log(settings)
    refusal = settings.load_policies_at_start()[0]
    if refusal:
        raise StartupRefusal(refusal)
    if settings.CUSTOM_REGEX_PATH and settings.CUSTOM_REGEX_ON_ERROR != "warn":
        _check_custom_patterns_file(settings)
    _check_libraries_and_model_files(settings)
    if (settings.NER_PLUGIN_URL or "").strip():
        _check_name_service_url(settings)
    from llm_shield_proxy.engines.redaction_choices import allow_list

    problems = allow_list(settings.REDACTION_ALLOW_VALUES)[1]
    refusal = query_forward_refusal(settings) or (f"{problems[0]}. Fix the setting or unset it." if problems else "")
    if refusal:
        raise StartupRefusal(refusal)
    if settings.FIPS_STRICT_MODE:
        from llm_shield_proxy.security.fips_kat import run_fips_kat_self_test

        if not run_fips_kat_self_test():
            raise StartupRefusal(
                "The FIPS 140-3 cryptographic self-test failed, and FIPS_STRICT_MODE is on. "
                "Reinstall the cryptography package and its OpenSSL, then start again."
            )
    if settings.ENABLE_VAULT_SECRETS:
        _check_vault_settings(settings)  # the encryption key can come from Vault: a worker checks it
    else:
        from llm_shield_proxy.security.key_strength import encryption_key_problem, weak_key_message

        weak = encryption_key_problem(settings.SHIELD_ENCRYPTION_KEY)
        if weak:
            raise StartupRefusal(f"{weak_key_message(weak)} {settings.removed_settings_text()}".rstrip())
    _check_outbound_tls(settings)
    if _ext_proc_asked_for(settings):
        _check_ext_proc_listener(settings.EXT_PROC_SOCK_PATH, workers)


class _KeyHasAPassword(Exception):
    """The server asks for the password itself; the check must not ask too."""


def _load_pair(context: Any, cert: str, key: str) -> None:
    def password() -> str:
        raise _KeyHasAPassword

    try:
        context.load_cert_chain(cert, key, password)
    except _KeyHasAPassword:
        pass


def _check_inbound_tls(cert: str, key: str, client_ca: Optional[str]) -> None:
    import ssl

    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        _load_pair(context, cert, key)
        if client_ca:
            context.load_verify_locations(client_ca)
    except (OSError, ValueError) as exc:  # ssl.SSLError is an OSError
        raise StartupRefusal(
            f"The files for inbound TLS cannot be used ({type(exc).__name__}). "
            "Fix TLS_CERT_FILE, TLS_KEY_FILE and CLIENT_CA_FILE, or the options that name them."
        ) from exc


def _check_outbound_tls(settings: Any) -> None:
    """The CA and client certificate files api.main's build_upstream_client reads."""
    import os
    import ssl

    mtls = settings.ENABLE_MTLS
    ca = None if settings.INSECURE_SKIP_VERIFY else settings.CA_BUNDLE_FILE or (mtls and settings.SSL_CA_BUNDLE_PATH)
    cert, key = settings.OUTBOUND_CLIENT_CERT, settings.OUTBOUND_CLIENT_KEY
    if mtls and not (cert and key):
        cert, key = settings.SSL_CLIENT_CERT_PATH, settings.SSL_CLIENT_KEY_PATH
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if ca and not os.path.isdir(ca):
            context.load_verify_locations(ca)
        if cert and key:
            _load_pair(context, cert, key)
    except (OSError, ValueError) as exc:
        raise StartupRefusal(
            f"The TLS files for calls to the provider cannot be used ({type(exc).__name__}). Fix "
            "CA_BUNDLE_FILE, OUTBOUND_CLIENT_CERT and OUTBOUND_CLIENT_KEY, or with ENABLE_MTLS the SSL_ settings."
        ) from exc


def _check_audit_log(settings: Any) -> None:
    """The audit file's folder and its last record. A worker reads every record."""
    path = settings.AUDIT_DURABLE_PATH
    problem = ""
    if not path:
        if settings.AUDIT_DURABILITY != "best_effort":
            problem = f"AUDIT_DURABLE_PATH is required when AUDIT_DURABILITY={settings.AUDIT_DURABILITY}"
    elif "{" not in path:  # with {pid} or {instance_id} each worker has a file of its own
        import json
        import os

        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            if os.path.exists(path):
                with open(path, "rb") as stream:
                    start = max(0, os.path.getsize(path) - 65536)
                    stream.seek(start)
                    lines = [line for line in stream.read().splitlines() if line.strip()]
                if lines and (len(lines) > 1 or not start):  # else one long record, seen in part
                    last = json.loads(lines[-1])
                    if last and not last.get("hash"):
                        problem = "Durable audit tail has no hash; refusing unsafe chain recovery"
        except (OSError, ValueError, AttributeError) as exc:
            problem = f"Unable to recover audit chain from {path}: {type(exc).__name__}"
    if problem:
        raise StartupRefusal(
            f"The audit log could not be set up: {problem}. Fix AUDIT_DURABILITY and AUDIT_DURABLE_PATH."
        )


def _check_custom_patterns_file(settings: Any) -> None:
    """Read CUSTOM_REGEX_PATH and compile its patterns, as the engine does. Quotes nothing from it."""
    import yaml
    from pydantic import ValidationError

    from llm_shield_proxy.core.config_schema import CustomRegexConfig

    path, problem = settings.CUSTOM_REGEX_PATH, ""
    colons: List[str] = []
    sections = CustomRegexConfig.model_fields
    try:
        import re2  # type: ignore

        with open(path, "r", encoding="utf-8") as stream:
            data = yaml.safe_load(stream)
        if not isinstance(data, dict) or not data or any(key not in sections for key in data):
            problem = f"the file needs one or more of {', '.join(sections)} at its top level, and nothing else"
        else:
            options = re2.Options()
            options.log_errors = False
            for number, entry in enumerate(CustomRegexConfig(**data).custom_patterns, start=1):
                try:
                    re2.compile(entry.pattern, options)
                except Exception:
                    problem = f"entry {number} ({entry.name}) is not a pattern RE2 accepts"
                    break
                if ":" in entry.name:
                    colons.append(f"entry {number} ({entry.name})")
    except FileNotFoundError:
        problem = "the file does not exist"
    except ImportError:
        problem = "google-re2 is not installed (pip install google-re2)"
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        problem = "not valid YAML" + (f" (line {mark.line + 1})" if mark else "")
    except ValidationError as exc:
        place: List[Any] = [*exc.errors(include_input=False)[0]["loc"], ""]
        where = f"{place[0]} entry {place[1] + 1}" if len(place) > 1 and isinstance(place[1], int) else str(place[0])
        problem = f"{where} does not have the form the documentation shows"
    except (OSError, ValueError) as exc:
        problem = f"could not be read ({type(exc).__name__})"
    if problem:
        raise StartupRefusal(
            f"Custom patterns file {path} (CUSTOM_REGEX_PATH): {problem}. "
            "Fix the file, or set CUSTOM_REGEX_ON_ERROR=warn to start without it."
        )
    from types import SimpleNamespace

    refusal, _ = custom_pattern_name_check(settings, SimpleNamespace(custom_patterns_with_colon=colons))
    if refusal:
        raise StartupRefusal(refusal)


def _check_libraries_and_model_files(settings: Any) -> None:
    """Optional libraries a setting needs, looked up and not imported, and the name model's files."""
    import os
    from importlib.util import find_spec

    if find_spec("pypdf") is None:
        from llm_shield_proxy.engines.document_scan import reader_problem

        problem = reader_problem()
        if problem:
            raise StartupRefusal(problem)
    model = settings.ONNX_MODEL_PATH
    if settings.ENABLE_TIER3_ONNX_NER and model:
        why = ""
        if find_spec("onnxruntime") is None or find_spec("tokenizers") is None:
            why = "the `ner` extra is not installed"
        else:
            try:
                for path in (model, os.path.join(os.path.dirname(model), "tokenizer.json")):
                    with open(path, "rb") as stream:
                        stream.read(1)
            except OSError as exc:
                why = type(exc).__name__
        if why:
            raise StartupRefusal(
                f"The local name model at {model} (ONNX_MODEL_PATH) cannot be used ({why}), so names would not "
                "be replaced. Fix: check that the model file is there with its tokenizer.json beside it, and that "
                'llm-shield-proxy is installed as "llm-shield-proxy[ner]". '
                "Or set ENABLE_TIER3_ONNX_NER=false to start without name detection by this model."
            )
    if settings.BEDROCK_AUTH == "sigv4" and find_spec("botocore") is None:
        from llm_shield_proxy.api import bedrock_sigv4

        raise StartupRefusal(bedrock_sigv4.MISSING_BOTOCORE)
    missing = [name for name in ("betterproto", "grpclib") if find_spec(name) is None]
    if missing and _ext_proc_asked_for(settings):
        raise StartupRefusal(
            f"The Envoy ext_proc listener is configured but its gRPC library {missing[0]} is not "
            "installed. Install the listener's libraries with pip install 'llm-shield-proxy[ext-proc]' "
            "(uv: also name \"betterproto>=2.0.0b6\"), or set ENABLE_EXT_PROC=false if no Envoy uses it."
        )


def _ext_proc_asked_for(settings: Any) -> bool:
    return bool(settings.ENABLE_EXT_PROC and {"ENABLE_EXT_PROC", "EXT_PROC_SOCK_PATH"} & set(settings.model_fields_set))


def _check_name_service_url(settings: Any) -> None:
    """The URL as written. A host name is looked up by the workers, never here."""
    import ipaddress

    from llm_shield_proxy.engines.ner_plugin import public_host_problem, url_problem

    url = settings.NER_PLUGIN_URL.strip()
    problem = url_problem(url)
    if not problem:
        try:
            ipaddress.ip_address(urlparse(url).hostname or "")
        except ValueError:
            return
        problem = public_host_problem(url, bool(settings.NER_PLUGIN_ALLOW_PUBLIC_HOST))[0]
    if problem:
        raise StartupRefusal(problem)


def _check_vault_settings(settings: Any) -> None:
    """The settings Vault's login needs. Nothing is sent to Vault: a login can be a counted one."""
    import os

    if not settings.VAULT_ADDR or not settings.VAULT_SECRET_PATH:
        return
    method = settings.VAULT_AUTH_METHOD
    token_file = "/var/run/secrets/kubernetes.io/serviceaccount/token"  # nosec B105
    problem = ""
    if method == "TOKEN" and not settings.VAULT_TOKEN:
        problem = "VAULT_TOKEN is required for TOKEN auth method"
    elif method == "APPROLE" and not (settings.VAULT_ROLE_ID and settings.VAULT_SECRET_ID):
        problem = "VAULT_ROLE_ID and VAULT_SECRET_ID are required for APPROLE auth method"
    elif method == "KUBERNETES" and not settings.VAULT_K8S_ROLE:
        problem = "VAULT_K8S_ROLE is required for KUBERNETES auth method"
    elif method == "KUBERNETES" and not os.path.exists(token_file):
        problem = f"Kubernetes service account token not found at {token_file}"
    if problem:
        raise StartupRefusal(
            f"Could not load the secrets from Vault at start-up (ValueError: {problem}). "
            "Fix the VAULT_ settings, or set ENABLE_VAULT_SECRETS=false if Vault is not used."
        )


def _check_ext_proc_listener(sock_path: str, workers: int) -> None:
    """Open the ext_proc listener once per worker, as the workers do, and close it again.

    On Windows it is a fixed port, which a second worker cannot open."""
    import os
    import socket

    opened: List[socket.socket] = []
    try:
        for _ in range(workers):
            if os.name == "nt":
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                opened.append(listener)
                listener.bind(("127.0.0.1", 50051))
                listener.listen()
                continue
            folder = os.path.dirname(sock_path)
            os.makedirs(folder, mode=0o1770, exist_ok=True)
            os.chmod(folder, 0o1770)  # nosec B103 noqa: S103
            if os.path.exists(sock_path):
                os.unlink(sock_path)
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)  # type: ignore[attr-defined]
            opened.append(listener)
            listener.bind(sock_path)
            os.unlink(sock_path)
    except OSError as exc:
        raise StartupRefusal(
            f"The Envoy ext_proc listener could not start at {sock_path} ({type(exc).__name__}). "
            "Set EXT_PROC_SOCK_PATH to a path this user can write, or ENABLE_EXT_PROC=false "
            "if no Envoy uses it."
        ) from exc
    finally:
        for listener in opened:
            listener.close()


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
    refusal = query_forward_refusal(settings)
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
    if settings.CUSTOM_REGEX_PATH:
        # Also when none loaded: "Loaded 0" is how an operator sees that nothing protects them.
        names = pii_engine.custom_pattern_names
        server_log.info("Loaded %d custom patterns: %s", len(names), ", ".join(names) or "none")
    problem = shared_state_problem(settings)
    if problem and settings.SHARED_STATE_CHECK == "refuse":
        raise StartupRefusal(f"{problem} {SHARED_STATE_WARN_HINT}")
    if problem:
        server_log.warning("%s", problem)
    report_unknown_setting_names(settings, server_log)
    server_log.info("%s", startup_summary(settings, pii_engine))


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
    """Report the names in a settings file that are not settings. Never the value.

    A name close to a setting (a likely misspelling) gets one warning with the suggestion.
    The other names of a file, often a shared .env with other programs' names, get one INFO
    line per file. Never stops start-up: if the scan fails, nothing is logged.
    """
    try:
        from llm_shield_proxy.core.config import unknown_setting_names

        others: dict[str, list[str]] = {}
        for path, name, close in unknown_setting_names(settings.settings_files_read):
            if close:
                log.warning(
                    "%s sets %s, which is not a setting of this version, so it is ignored. Did you mean %s?",
                    path,
                    name,
                    close,
                )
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
    if settings.ENABLE_VAULT_SECRETS:
        return "from Vault (loaded after this summary)"
    from llm_shield_proxy.api.main import PROVIDER_KEY_MAP

    host = (urlparse(settings.UPSTREAM_BASE_URL or "").hostname or "").lower().rstrip(".")
    specific = PROVIDER_KEY_MAP.get(host)
    return "yes" if (specific and getattr(settings, specific, None)) or settings.UPSTREAM_API_KEY else NO_PROVIDER_KEY


# Shown after "no": a Shield that serves only /v1/guard/* (LiteLLM's guardrail) needs no
# provider key. The provider routes may not need one either: a role can carry its own key,
# and BYOK passthrough forwards the client's key. A proxy-mode operator still reads "no" first.
NO_PROVIDER_KEY = "no (/v1/guard/* needs none)"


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
    if settings.REDIS_URL:
        return "Redis, shared by the processes that use it"
    replicas = int(settings.EXPECTED_REPLICAS or 1)
    if replicas > 1:
        return f"this process only, though EXPECTED_REPLICAS is {replicas}"
    return "this process only"


def _document_scan_state(settings: Any) -> str:
    mode = settings.DOCUMENT_SCAN
    if mode == "off":
        return "sent as they are (DOCUMENT_SCAN=off)"
    found = "replaced by their redacted text" if mode == "redact" else "refused"
    unreadable = "sent unread" if settings.DOCUMENT_SCAN_UNREADABLE == "forward" else "refused"
    return f"read; with personal data {found}; unreadable ones {unreadable}"


def startup_summary(settings: Any, engine: Any) -> str:
    """One block saying where the proxy listens and forwards and what it protects. No value."""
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
        lines.append(f"  Listening on: {LISTEN_ADDRESS}")
    lines.append(f"  Forwarding to: {url_for_log(settings.UPSTREAM_BASE_URL)}")
    if settings.AIR_GAPPED_MODE and settings.EGRESS_GATEWAY_URL:
        lines.append(f"  Through the egress gateway: {url_for_log(settings.EGRESS_GATEWAY_URL)}")
        if settings.FALLBACK_BASE_URL and not on_egress_gateway(settings.FALLBACK_BASE_URL, settings.EGRESS_GATEWAY_URL):
            lines.append("  Failover: off (FALLBACK_BASE_URL is not on the egress gateway)")
    lines += [
        f"  Client keys accepted: {len(settings.valid_virtual_keys_set)}{_open_admission(settings)}",
        f"  Provider key set: {_provider_key_state(settings)}",
        f"  Detector tiers on: {', '.join(tiers)}",
        f"  Names detected: {'yes' if names_on else 'no (the name model is off)'}",
        *([f"  Name service: {url_for_log(plugin.url)}"] if plugin is not None else []),
        f"  Custom patterns loaded: {len(engine.custom_pattern_names)}",
    ]
    from llm_shield_proxy.engines.redaction_choices import setting_items

    types_off = setting_items(settings.REDACTION_DISABLED_TYPES)
    if types_off:
        lines.append(f"  Types off: {', '.join(types_off)}")
    lines.append(f"  PDF and Word documents: {_document_scan_state(settings)}")
    lines.append(f"  Session store: {_session_store_state(settings)}")
    lines.append(f"  Settings files read: {', '.join(files) if files else 'none'}")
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
