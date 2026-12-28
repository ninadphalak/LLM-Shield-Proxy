"""SHIELD_PROFILE set to the path of a file: a profile of the operator's own.

The file starts from a built-in profile and changes some of the settings in PROFILE_SETTINGS. The operator's own
settings win over it. Anything wrong in it stops the start and names the file and the line.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Literal, get_origin

import pytest
import yaml

from llm_shield_proxy.core.config import PROFILES, Settings
from llm_shield_proxy.core.profile_file import PROFILE_SETTINGS
from llm_shield_proxy.core.startup_checks import profile_state
from tests.test_first_hour_startup import MARKER, _refused, _start_and_stop, app_dir, stub  # noqa: F401
from tests.test_settings_profiles import REPO, _made, clean  # noqa: F401

DOCS = (REPO / "website/docs/deployment.md").read_text(encoding="utf-8")
SECTION = DOCS.split("### A profile of your own\n")[1].split("\n## ")[0]
TEAM = "# our level\n\nSHIELD_PROFILE=Strict\nDOCUMENT_SCAN=redact  # read files\nUNMAPPED_BLOB_POLICY=warn\n"


def _write(text: str, name: str = "team.env") -> str:
    Path(name).write_text(text, encoding="utf-8")
    return name


# --- What it sets -----------------------------------------------------------------------------


def _changes(made: Settings) -> dict:
    plain = Settings.model_fields
    return {n: v for n, v in made.model_dump().items() if v != plain[n].get_default(call_default_factory=True) and n not in {"SHIELD_PROFILE", "CANARY_TOKEN"}}


@pytest.mark.parametrize("text", [TEAM, "\ufeff" + TEAM.replace("\n", "\r\n")], ids=["plain", "as Windows PowerShell writes it"])
def test_the_file_wins_over_its_base_and_the_base_over_the_default(text):
    Path("team.env").write_bytes(text.encode())
    made = _made(SHIELD_PROFILE="team.env")
    assert _changes(made) == {"ENABLE_RESPONSE_PII_REDACTION": True, "DOCUMENT_SCAN": "redact"}
    assert made.model_fields_set == {"SHIELD_PROFILE"}


@pytest.mark.parametrize("source", ["environment", ".env", "config.yaml"])
def test_a_setting_the_operator_sets_wins_over_the_file(source, monkeypatch):
    given = {"SHIELD_PROFILE": _write(TEAM), "DOCUMENT_SCAN": "off"}
    if source == "environment":
        for name, value in given.items():
            monkeypatch.setenv(name, value)
    elif source == ".env":
        _write("".join(f"{n}={v}\n" for n, v in given.items()), ".env")
    else:
        _write(yaml.safe_dump(given), "config.yaml")
    made = _made()
    made.reload()
    assert _changes(made) == {"ENABLE_RESPONSE_PII_REDACTION": True}


@pytest.mark.parametrize("form", ["{0}", "./{0}", " {0} ", "{1}/{0}", pytest.param(".\\{0}", marks=pytest.mark.skipif(sys.platform != "win32", reason="Windows"))])
def test_a_path_is_a_value_with_a_dot_or_a_slash(form):
    assert _made(SHIELD_PROFILE=form.format(_write(TEAM), Path.cwd())).DOCUMENT_SCAN == "redact"


def test_a_reload_reads_the_file_again_and_a_bad_file_changes_nothing():
    _write("SHIELD_PROFILE=team.env\n", ".env")
    _write(TEAM)
    made = _made()
    _write(TEAM.replace("redact", "block"))
    made.reload()
    assert made.DOCUMENT_SCAN == "block"
    _write("DOCUMENT_SCAN=off\n")
    made.reload()
    assert made.DOCUMENT_SCAN == "block"


# --- What is wrong ----------------------------------------------------------------------------

PROBLEMS = {
    None: " cannot be read (FileNotFoundError)",
    "DOCUMENT_SCAN=redact\n": " has no SHIELD_PROFILE line. Add one with the built-in profile to start from",
    "SHIELD_PROFILE=strict\n\nSHIELD_PROFILE=strict\n": ", line 3: SHIELD_PROFILE is already set in line 1",
    f"SHIELD_PROFILE={MARKER}\n": ", line 1: SHIELD_PROFILE must be 'strict', 'balanced' or 'permissive' here",
    "SHIELD_PROFILE=./other.env\n": ", line 1: SHIELD_PROFILE must be 'strict', 'balanced' or 'permissive' here",
    f"# ours\nSHIELD_PROFILE=strict\nOPENAI_API_KEY={MARKER}\n": ", line 3: OPENAI_API_KEY cannot be set in a profile file. Set it in the environment",
    f"SHIELD_PROFILE=strict\nDOCUMENT_SCANS={MARKER}\n": ", line 2: the name is not a setting that a profile file can hold (did you mean DOCUMENT_SCAN?)",
    f"SHIELD_PROFILE=strict\n{MARKER}=\n": ", line 2: the name is not a setting that a profile file can hold",
    "SHIELD_PROFILE=strict\nDOCUMENT_SCAN=off\nDOCUMENT_SCAN=off\n": ", line 3: DOCUMENT_SCAN is already set in line 2",
    f"SHIELD_PROFILE=strict\nDOCUMENT_SCAN={MARKER}\n": ", line 2: DOCUMENT_SCAN must be exactly one of: off, redact, block",
    f"SHIELD_PROFILE=strict\nDETECT_PASSWORDS={MARKER}\n": ", line 2: DETECT_PASSWORDS is not valid: Input should be a valid boolean, unable to interpret input",
    f"SHIELD_PROFILE=strict\n{MARKER}\n": ", line 2: not a NAME=value line",
    f"SHIELD_PROFILE=strict\n{MARKER} and more\n": ", line 2: not a NAME=value line",
}  # fmt: skip


@pytest.mark.parametrize("text", PROBLEMS)
def test_a_wrong_file_is_refused_with_the_file_and_the_line(text):
    if text is not None:
        _write(text)
    with pytest.raises(ValueError) as error:
        _made(SHIELD_PROFILE="team.env")
    (item,) = error.value.errors()
    assert item["msg"] == f"the profile file team.env{PROBLEMS[text]}" and MARKER not in str(error.value)


def test_a_folder_and_a_file_that_is_not_text_are_refused():
    Path("folder.d").mkdir()
    Path("binary.env").write_bytes(b"\xff\xfe\x00")
    for name in ("folder.d", "binary.env"):
        with pytest.raises(ValueError, match=f"the profile file {re.escape(name)} cannot be read"):
            _made(SHIELD_PROFILE=name)


@pytest.mark.parametrize("server", ["command", "uvicorn"])
def test_a_wrong_file_stops_the_start_and_prints_no_value(app_dir, server):  # noqa: F811
    (app_dir / "team.env").write_text(f"SHIELD_PROFILE=strict\nOPENAI_API_KEY={MARKER}\n", encoding="utf-8")
    argv = [sys.executable, "-m", "uvicorn", "llm_shield_proxy.api.main:app"] if server == "uvicorn" else None
    code, output = _refused(app_dir, argv, SHIELD_PROFILE="./team.env", UPSTREAM_API_KEY=MARKER)
    line = "the profile file ./team.env, line 2: OPENAI_API_KEY cannot be set in a profile file. Set it in the environment"
    assert code != 0 and line in output and MARKER not in output
    if server == "command":
        full = f"Setting SHIELD_PROFILE is not valid: {line}. Fix the file, or the path in SHIELD_PROFILE."
        assert code == 2 and output.strip().splitlines() == [full]


def test_a_wrong_file_named_in_config_yaml_says_what_to_fix(app_dir):  # noqa: F811
    (app_dir / "config.yaml").write_text("shield_profile: ./team.env\n", encoding="utf-8")
    code, output = _refused(app_dir)
    (line,) = output.strip().splitlines()
    assert code == 2 and str(app_dir / "config.yaml") in line
    assert "the profile file ./team.env cannot be read (FileNotFoundError). Fix the file, or the path in SHIELD_PROFILE." in line


def test_a_type_that_does_not_exist_names_the_file_and_the_line(app_dir):  # noqa: F811
    (app_dir / "team.env").write_text(f"SHIELD_PROFILE=strict\nREDACTION_DISABLED_TYPES={MARKER}\n", encoding="utf-8")
    code, output = _refused(app_dir, SHIELD_PROFILE="team.env")
    assert code == 2 and MARKER not in output
    assert "The profile file team.env, line 2: REDACTION_DISABLED_TYPES entry 1 is not an entity type" in output


# --- The list and the log -----------------------------------------------------------------------


def test_every_setting_on_the_list_takes_fixed_words_so_none_can_hold_a_secret():
    assert len(set(PROFILE_SETTINGS)) == len(PROFILE_SETTINGS) and set().union(*PROFILES.values()) <= set(PROFILE_SETTINGS)
    for name in PROFILE_SETTINGS:
        kind = Settings.model_fields[name].annotation
        # The entries of REDACTION_DISABLED_TYPES are checked against the known type names at start-up.
        assert kind is bool or get_origin(kind) is Literal or name == "REDACTION_DISABLED_TYPES", name
        assert not re.search(r"_(KEYS?|SECRET|TOKEN|PASSWORD|URL|PATH|FILE)$", name), name


def test_the_start_logs_the_file_its_base_and_what_the_operator_set(app_dir, stub):  # noqa: F811
    (app_dir / "team.env").write_text(TEAM.replace("redact", "off") + "SYNTAX_HASHES=redact\n", encoding="utf-8")
    output = _start_and_stop(app_dir, stub, SHIELD_PROFILE="./team.env", UNMAPPED_BLOB_POLICY="block")
    assert (
        "  Profile: ./team.env, from strict (ENABLE_RESPONSE_PII_REDACTION=true, DOCUMENT_SCAN=off, SYNTAX_HASHES=redact); "
        "set by you: UNMAPPED_BLOB_POLICY=block\n" in output
    )


def test_fail_open_from_a_file_is_logged_with_the_file(app_dir, stub):  # noqa: F811
    (app_dir / "team.env").write_text("SHIELD_PROFILE=permissive\n", encoding="utf-8")
    assert "WARNING: FAIL_OPEN is on (SHIELD_PROFILE=team.env)" in _start_and_stop(app_dir, stub, SHIELD_PROFILE="team.env")


# --- The docs and the chart ---------------------------------------------------------------------


def test_the_list_in_the_docs_is_the_list_in_the_code():
    shown = SECTION.split("can hold only these settings:\n")[1].split("\n\n")[0]
    assert sorted(re.findall(r"`([A-Z0-9_]+)`", shown)) == sorted(PROFILE_SETTINGS)


def _blocks(language: str, text: str) -> list:
    return re.findall(rf"^```{language}\n(.*?)^```", text, re.MULTILINE | re.DOTALL)


def test_the_example_in_the_docs_is_a_profile_that_loads():
    made = _made(SHIELD_PROFILE=_write(_blocks("bash", SECTION)[0]))
    assert _changes(made) == {**PROFILES["strict"], "DOCUMENT_SCAN": "redact"}
    assert f"  Profile: /etc/llm-shield-profile/{profile_state(made)}\n" == _blocks("text", SECTION)[0]


def test_the_example_for_kubernetes_is_the_same_in_the_docs_and_the_chart_and_mounts_the_file():
    readme = (REPO / "deploy/helm/llm-shield-proxy/README.md").read_text(encoding="utf-8")
    (example,) = _blocks("yaml", SECTION)
    assert example in _blocks("yaml", readme)
    values = yaml.safe_load(example)
    (mount,), (volume,) = values["extraVolumeMounts"], values["extraVolumes"]
    assert mount["name"] == volume["name"] and values["config"]["profile"] == f"{mount['mountPath']}/team.env"
    for text in (SECTION, readme):
        assert f"kubectl create configmap {volume['configMap']['name']} --from-file=team.env" in text
