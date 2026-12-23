"""The start says what is in force and what is wrong with the settings.

Each test starts the real command as its own process, with a localhost stub provider where a
provider is needed. No outside network.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.core.config import MASKING_MODES, Settings, misspelt_environment_names
from llm_shield_proxy.engines.masking import MaskingMode
from tests.test_first_hour_startup import (  # noqa: F401
    CLIENT_KEY,
    MARKER,
    UNSET,
    _lines_naming,
    _refused,
    _start_and_stop,
    app_dir,
    stub,
)

# --- a wrong word in a setting that takes fixed words ---------------------------------------

MASKING_LINE = (
    "Setting SHIELD_DEFAULT_MASKING_MODE is not valid: Input should be 'SYNTHETIC', 'STRUCTURAL_TAG', 'SCRUB', "
    "'STATELESS_CRYPTO' or 'HMAC'. Fix SHIELD_DEFAULT_MASKING_MODE in the environment or the .env file, or unset "
    "it to use the default."
)


@pytest.mark.parametrize("word", ["SCRUBB", MARKER, ""])
def test_a_masking_mode_that_does_not_exist_stops_the_start(app_dir, word):  # noqa: F811
    """It started in SYNTHETIC mode, whose values come back in the reply."""
    code, output = _refused(app_dir, SHIELD_DEFAULT_MASKING_MODE=word)
    assert code == 2 and output.strip().splitlines() == [MASKING_LINE]


def test_a_masking_mode_that_does_not_exist_in_config_yaml_stops_the_start(app_dir):  # noqa: F811
    (app_dir / "config.yaml").write_text(f"shield_default_masking_mode: {MARKER}\n", encoding="utf-8")
    code, output = _refused(app_dir)
    (line,) = output.strip().splitlines()
    assert code == 2 and "setting SHIELD_DEFAULT_MASKING_MODE is not valid: Input should be 'SYNTHETIC'" in line
    assert str(app_dir / "config.yaml") in line and MARKER not in output


def test_a_masking_mode_in_lower_case_starts(app_dir, stub):  # noqa: F811
    _start_and_stop(app_dir, stub, SHIELD_DEFAULT_MASKING_MODE="scrub")


def test_every_masking_mode_is_accepted_in_any_case():
    assert MASKING_MODES == tuple(mode.value for mode in MaskingMode)
    for mode in MASKING_MODES:
        for word in (mode, mode.lower(), mode.title()):
            made = Settings(
                SHIELD_DEFAULT_MASKING_MODE=word, SHIELD_WATERMARK_SECRET="s" * 40, SHIELD_ENCRYPTION_KEY="0f" * 32
            )
            assert made.SHIELD_DEFAULT_MASKING_MODE == word


@pytest.mark.parametrize("word", ["WARN", MARKER, ""])
def test_a_log_level_that_does_not_exist_is_one_line(app_dir, word):  # noqa: F811
    """It ended in the server's traceback and exit status 1."""
    code, output = _refused(app_dir, LOG_LEVEL=word)
    assert code == 2 and output.strip().splitlines() == [
        "Setting LOG_LEVEL is not valid: Input should be 'critical', 'error', 'warning', 'info', 'debug' or 'trace'. "
        "Fix LOG_LEVEL in the environment or the .env file, or unset it to use the default."
    ]


# --- a setting name in the environment that is nearly right ---------------------------------


def test_a_misspelt_name_in_the_environment_gets_one_warning(app_dir, stub):  # noqa: F811
    """`docker run -e` with a misspelt name started as if the setting had been left out."""
    output = _start_and_stop(app_dir, stub, ENABLE_RESPONSE_PII_REDACTON=MARKER, SOME_OTHER_PROGRAM=MARKER)
    (line,) = _lines_naming(output, "ENABLE_RESPONSE_PII_REDACTON")
    assert line.startswith("WARNING:") and line.endswith(
        "The environment sets ENABLE_RESPONSE_PII_REDACTON, which is not a setting of this version, so it is ignored. "
        "Did you mean ENABLE_RESPONSE_PII_REDACTION?"
    )
    assert "SOME_OTHER_PROGRAM" not in output and MARKER not in output


def test_a_correct_environment_gets_no_warning(app_dir, stub):  # noqa: F811
    output = _start_and_stop(app_dir, stub, UPSTREAM_MCP_BASE_URL="http://127.0.0.1:9", LOGLEVEL="debug")
    assert "The environment sets" not in output


def test_names_of_other_programs_in_the_environment_are_left_alone(monkeypatch):
    others = (
        "LOGLEVEL PORTS WORKER SSL_CERT_FILE REQUESTS_CA_BUNDLE AZURE_OPENAI_API_KEY OPENAI_ADMIN_KEY OPENAI_BASE_URL "
        "GOOGLE_API_KEY MISTRAL_API_KEY AWS_PROFILE AWS_DEFAULT_REGION VAULT_NAMESPACE REDIS_HOST DATABASE_URL "
        "KUBERNETES_SERVICE_HOST UPSTREAM_MCP_BASE_URL SHIELD_VIRTUAL_KEY K8S_SIDECAR_IMAGE"
    ).split()
    for name in others:
        monkeypatch.setenv(name, "x")
    monkeypatch.setenv("REDIS_ULR", "x")
    monkeypatch.setenv("VALID_VIRTUAL_KEY", "")  # no value: nothing was asked for
    assert [found for found in misspelt_environment_names() if found[0] in {*others, "REDIS_ULR", "VALID_VIRTUAL_KEY"}] == [
        ("REDIS_ULR", "REDIS_URL")
    ]


# --- the start-up summary -------------------------------------------------------------------

POLICY = f"""
roles:
  strict:
    ENABLE_TIER3_ONNX_NER: true
  plain:
    RATE_LIMIT_RPM: 60
  "{CLIENT_KEY}":
    ENABLE_TIER3_ONNX_NER: true
virtual_keys:
  "{CLIENT_KEY}": strict
  "other-{MARKER}": plain
default_role: plain
"""


def _value(output: str, label: str) -> str:
    (line,) = [line for line in output.splitlines() if line.startswith(f"  {label}:")]
    return line.split(": ", 1)[1]


def test_a_default_start_is_one_calm_summary(app_dir, stub):  # noqa: F811
    output = _start_and_stop(app_dir, stub, ENABLE_EXT_PROC=UNSET, EXT_PROC_SOCK_PATH=UNSET)
    assert output.count("Start-up summary:") == 1 and "Startup Diagnostics" not in output
    assert "NOT running" not in output and "will be denied" not in output and "Vault" not in output
    assert _value(output, "Envoy listener").startswith(("off", "running at "))
    assert _value(output, "MCP") == "no upstream set"
    assert _value(output, "Failure mode") == "FAIL_CLOSED"
    assert _value(output, "FIPS 140-3 self-test") == "passed"
    assert _value(output, "Session store") == "this process only"
    assert _value(output, "Policies file") == "none"
    assert _value(output, "Settings files read") == "none"


def test_the_summary_names_the_mcp_server_without_its_credential(app_dir, stub):  # noqa: F811
    output = _start_and_stop(app_dir, stub, UPSTREAM_MCP_BASE_URL=f"http://user:{MARKER}@mcp.test:81/v1")
    assert _value(output, "MCP") == "forwarding to http://mcp.test:81 (rest of the URL not shown)"
    assert "will be denied until an allowlist is configured" in output and MARKER not in output


def test_the_summary_names_the_policies_file_in_force(app_dir, stub):  # noqa: F811
    (app_dir / "policies.yaml").write_text(POLICY, encoding="utf-8")
    output = _start_and_stop(app_dir, stub)
    assert _value(output, "Policies file") == f"{app_dir / 'policies.yaml'} (3 roles, 2 keys, default role: plain)"
    assert _value(output, "Settings files read") == "none besides the policies file"
    assert CLIENT_KEY not in output and MARKER not in output


def test_the_summary_never_shows_a_default_role_that_is_a_key(app_dir, stub):  # noqa: F811
    (app_dir / "policies.yaml").write_text(
        f"roles:\n  \"{CLIENT_KEY}\": {{RATE_LIMIT_RPM: 60}}\ndefault_role: \"{CLIENT_KEY}\"\n", encoding="utf-8"
    )
    output = _start_and_stop(app_dir, stub)
    assert _value(output, "Policies file").endswith("(1 role, 0 keys, default role: number 1 in the file)")
    assert CLIENT_KEY not in output


def test_a_role_that_asks_for_names_without_a_model_gets_one_warning(app_dir, stub):  # noqa: F811
    """The names went to the provider, and no line named the role."""
    (app_dir / "policies.yaml").write_text(POLICY, encoding="utf-8")
    output = _start_and_stop(app_dir, stub)
    (line,) = _lines_naming(output, "People's names are not detected")
    assert line.startswith("WARNING:") and "for role strict, number 3 in the file: " in line
    assert "ENABLE_TIER3_ONNX_NER: true has no effect in a role" in line and "NER_PLUGIN_URL" in line


CANARY_ROLE = "roles: {a: {ENABLE_CANARY_TRIPWIRE: true}}\ndefault_role: a\n"


def test_a_role_that_turns_the_tripwire_on_without_a_token_gets_one_warning(app_dir, stub):  # noqa: F811
    """Nothing was added to the prompt and nothing was checked, and no line said so."""
    (app_dir / "policies.yaml").write_text(CANARY_ROLE, encoding="utf-8")
    output = _start_and_stop(app_dir, stub)
    (line,) = _lines_naming(output, "canary")
    assert line.startswith("WARNING:") and "is off for role a: ENABLE_CANARY_TRIPWIRE: true has no effect" in line
    assert "set CANARY_TOKEN, in the proxy's own settings or in the role" in line


def test_no_tripwire_warning_where_there_is_a_token(app_dir, stub):  # noqa: F811
    (app_dir / "policies.yaml").write_text(CANARY_ROLE, encoding="utf-8")
    assert "tripwire is off" not in _start_and_stop(app_dir, stub, CANARY_TOKEN="made-up-canary-token")
    (app_dir / "policies.yaml").write_text(CANARY_ROLE.replace("true}", "true, CANARY_TOKEN: made-up}"), encoding="utf-8")
    assert "tripwire is off" not in _start_and_stop(app_dir, stub)


@pytest.mark.parametrize(
    "role, extra",
    [
        ("{ENABLE_TIER3_ONNX_NER: false}", {}),
        ("{RATE_LIMIT_RPM: 60}", {}),
        ("{ENABLE_TIER3_ONNX_NER: true}", {"NER_PLUGIN_URL": "http://127.0.0.1:9/analyze"}),
    ],
)
def test_no_role_warning_where_names_are_detected_or_not_asked_for(app_dir, stub, role, extra):  # noqa: F811
    (app_dir / "policies.yaml").write_text(f"roles: {{a: {role}}}\ndefault_role: a\n", encoding="utf-8")
    output = _start_and_stop(app_dir, stub, NER_PLUGIN_ON_ERROR="warn", **extra)
    assert "People's names are not detected" not in output


def test_the_summary_says_why_names_are_not_detected_when_they_were_asked_for(app_dir, stub):  # noqa: F811
    output = _start_and_stop(app_dir, stub, ENABLE_TIER3_ONNX_NER="true")
    assert _value(output, "Names detected") == (
        "no (ENABLE_TIER3_ONNX_NER is on, but neither ONNX_MODEL_PATH nor NER_PLUGIN_URL is set)"
    )
    assert "Name redaction is off" in output
