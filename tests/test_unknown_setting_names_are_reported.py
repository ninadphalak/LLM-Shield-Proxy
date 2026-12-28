"""A name in a .env file or config.yaml that is not a setting is reported at start-up, never its value.

Before, extra="ignore" dropped such a name without a word: a misspelt setting looked set and was not.
"""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from llm_shield_proxy.core import startup_checks
from llm_shield_proxy.core.config import Settings, unknown_setting_names
from tests.test_first_hour_startup import _start_and_stop, app_dir, stub  # noqa: F401

SECRET = "made-up-" + "secret-" + "value-9z"


def _let_the_server_logger_reach_caplog(caplog, monkeypatch) -> None:
    """A server started earlier in this process may have set a level, turned propagation off or
    disabled the logger the start-up lines are written to. Undone after the test."""
    for name in ("uvicorn", "uvicorn.error"):
        logger = logging.getLogger(name)
        monkeypatch.setattr(logger, "propagate", True)
        monkeypatch.setattr(logger, "disabled", False)
        caplog.set_level(logging.INFO, logger=name)


def _warnings(caplog, monkeypatch, *files: Path) -> list[str]:
    """The warning texts logged by the start-up scan of these files, each record counted once."""
    _let_the_server_logger_reach_caplog(caplog, monkeypatch)
    settings = SimpleNamespace(settings_files_read=tuple(str(f) for f in files))
    startup_checks.report_unknown_setting_names(settings, logging.getLogger("uvicorn.error"))
    seen: dict[int, logging.LogRecord] = {id(r): r for r in caplog.records if r.levelno == logging.WARNING}
    return [r.getMessage() for r in seen.values()]


def _infos(caplog) -> list[str]:
    seen: dict[int, logging.LogRecord] = {id(r): r for r in caplog.records if r.levelno == logging.INFO}
    return [r.getMessage() for r in seen.values() if "not settings of this version" in r.getMessage()]


MISSPELT = {
    "DETECT_IPV6_ADRESSES": "DETECT_IPV6_ADDRESSES",
    "REDIS_ULR": "REDIS_URL",
    "UPSTREAM_BASEURL": "UPSTREAM_BASE_URL",
    "UPSTREAM_MCP_BASEURL": "UPSTREAM_MCP_BASE_URL",
    "UPSTREAM_MCP_URL": "UPSTREAM_MCP_BASE_URL",
    "SHIELD_FAILURE_MODES": "SHIELD_FAILURE_MODE",
    "VALID_VIRTUAL_KEY": "VALID_VIRTUAL_KEYS",
}
UNRELATED = [
    "TZ", "DATABASE_URL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION", "GOOGLE_APPLICATION_CREDENTIALS",
    "COMPOSE_PROJECT_NAME", "PYTHONPATH", "NODE_ENV", "SECRET_KEY", "API_KEY", "DEBUG",
]  # fmt: skip


def _write(folder: Path, name: str, text: str) -> Path:
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def test_a_misspelt_name_is_reported_with_the_close_name_and_without_its_value(tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", f"DETECT_IPV6_ADRESSES={SECRET}\nMAX_RETRIES=0\n")
    texts = _warnings(caplog, monkeypatch, env)
    assert len(texts) == 1
    assert str(env) in texts[0] and "DETECT_IPV6_ADRESSES" in texts[0]
    assert "not a setting of this version" in texts[0] and "ignored" in texts[0]
    assert "Did you mean DETECT_IPV6_ADDRESSES?" in texts[0]
    assert all(SECRET not in t for t in texts)


def test_the_mcp_address_in_a_file_is_said_to_belong_in_the_environment(tmp_path, caplog, monkeypatch):
    """The nearest-name hint said UPSTREAM_BASE_URL: following it sent model calls to the tool server."""
    monkeypatch.delenv("UPSTREAM_MCP_BASE_URL", raising=False)
    env = _write(tmp_path, ".env", f"UPSTREAM_MCP_BASE_URL=http://{SECRET}.test/mcp\n")
    assert _warnings(caplog, monkeypatch, env) == [
        f"{env} sets UPSTREAM_MCP_BASE_URL, which the proxy reads from the process environment only, so it is ignored "
        "here. Set it as an environment variable of the proxy, for example with export or docker run -e."
    ]
    assert _infos(caplog) == []


def test_the_mcp_address_in_a_file_and_in_the_environment_is_no_warning(tmp_path, caplog, monkeypatch):
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", "http://127.0.0.1:9/mcp")
    env = _write(tmp_path, ".env", "UPSTREAM_MCP_BASE_URL=http://127.0.0.1:9/mcp\n")
    assert _warnings(caplog, monkeypatch, env) == [] and _infos(caplog) == []


def test_a_known_name_of_another_tool_in_a_file_gets_no_suggestion(tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", "VAULT_ROLE=x\nTELEMETRY_DISABLED=1\n")
    assert _warnings(caplog, monkeypatch, env) == []
    (line,) = _infos(caplog)
    assert "VAULT_ROLE, TELEMETRY_DISABLED" in line


def test_a_name_only_a_newer_version_knows_is_listed_at_info_without_a_warning(tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", f"A_SETTING_FROM_THE_FUTURE={SECRET}\n")
    assert _warnings(caplog, monkeypatch, env) == []
    infos = _infos(caplog)
    assert len(infos) == 1 and "A_SETTING_FROM_THE_FUTURE" in infos[0] and SECRET not in infos[0]


def test_names_the_repository_documents_for_other_programs_are_not_reported(tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", f"SHIELD_VIRTUAL_KEY={SECRET}\nK8S_SIDECAR_IMAGE={SECRET}\n")
    assert _warnings(caplog, monkeypatch, env) == []


def test_every_name_in_the_example_env_file_is_known(tmp_path):
    example = Path(__file__).resolve().parent.parent / ".env.example"
    lines = [ln.lstrip("# ").strip() for ln in example.read_text(encoding="utf-8").splitlines()]
    names = {ln.split("=", 1)[0] for ln in lines if "=" in ln and ln.split("=", 1)[0].isidentifier()}
    names = {n for n in names if n.isupper()}
    copy = _write(tmp_path, ".env", "".join(f"{n}=x\n" for n in sorted(names)))
    assert unknown_setting_names([str(copy)]) == []


def test_a_correct_name_is_not_reported(tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", f"MAX_RETRIES=0\nDETECT_IPV6_ADDRESSES=false\nVALID_VIRTUAL_KEYS={SECRET}\n")
    assert _warnings(caplog, monkeypatch, env) == []


def test_a_name_in_other_letter_case_is_not_reported(tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", "max_retries=0\nDetect_Ipv6_Addresses=false\n")
    yaml_file = _write(tmp_path, "config.yaml", "Max_Retries: 0\n")
    assert _warnings(caplog, monkeypatch, env, yaml_file) == []


def test_config_yaml_is_checked_the_same_way(tmp_path, caplog, monkeypatch):
    yaml_file = _write(tmp_path, "config.yaml", f"max_retries: 0\ndetect_ipv6_adresses: '{SECRET}'\nnewer_setting: 1\n")
    texts = _warnings(caplog, monkeypatch, yaml_file)
    assert len(texts) == 1
    assert "detect_ipv6_adresses" in texts[0] and "Did you mean DETECT_IPV6_ADDRESSES?" in texts[0]
    assert str(yaml_file) in texts[0] and SECRET not in texts[0]
    infos = _infos(caplog)
    assert len(infos) == 1 and "newer_setting" in infos[0] and SECRET not in infos[0]


def test_a_file_that_cannot_be_read_or_parsed_logs_nothing_and_does_not_raise(tmp_path, caplog, monkeypatch):
    broken = _write(tmp_path, "config.yaml", "key: [unclosed\n")
    missing = tmp_path / "gone" / ".env"
    assert _warnings(caplog, monkeypatch, broken, missing) == []


def test_a_failed_scan_never_raises(caplog, monkeypatch):
    _let_the_server_logger_reach_caplog(caplog, monkeypatch)
    startup_checks.report_unknown_setting_names(object(), logging.getLogger("uvicorn.error"))
    assert [r for r in caplog.records if r.levelno == logging.WARNING] == []


def test_an_unrelated_name_in_the_environment_is_not_reported(tmp_path, caplog, monkeypatch):
    monkeypatch.setenv("SOME_UNRELATED_TOOL_SETTING", SECRET)
    env = _write(tmp_path, ".env", "MAX_RETRIES=0\n")
    assert _warnings(caplog, monkeypatch, env) == []


def test_the_scan_is_part_of_check_before_serving():
    import inspect

    assert "report_unknown_setting_names(settings, server_log)" in inspect.getsource(
        startup_checks.check_before_serving
    )


def test_settings_still_ignores_the_unknown_name(tmp_path):
    env = _write(tmp_path, ".env", f"DETECT_IPV6_ADRESSES={SECRET}\n")
    assert not hasattr(Settings(_env_file=str(env)), "DETECT_IPV6_ADRESSES")


# --- the real command, under the default uvicorn log config ---------------------------------


def test_the_started_proxy_shows_the_warning_and_never_the_value(app_dir, stub):  # noqa: F811
    (app_dir / ".env").write_text(f"DETECT_IPV6_ADRESSES={SECRET}\nMAX_RETRIES=0\n", encoding="utf-8")
    output = _start_and_stop(app_dir, stub)
    lines = [ln for ln in output.splitlines() if "DETECT_IPV6_ADRESSES" in ln]
    assert len(lines) == 1 and "Did you mean DETECT_IPV6_ADDRESSES?" in lines[0], output[-2000:]
    assert SECRET not in output


def test_a_name_for_another_program_shows_as_one_info_line_in_the_started_proxy(app_dir, stub):  # noqa: F811
    (app_dir / ".env").write_text(f"SOME_APP_SETTING={SECRET}\nMAX_RETRIES=0\n", encoding="utf-8")
    output = _start_and_stop(app_dir, stub)
    lines = [ln for ln in output.splitlines() if "SOME_APP_SETTING" in ln]
    assert len(lines) == 1 and "also sets 1 names" in lines[0] and "Did you mean" not in lines[0], output[-2000:]
    assert SECRET not in output


@pytest.mark.parametrize("name", sorted(MISSPELT))
def test_each_likely_misspelling_gets_its_suggestion(name, tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", f"{name}={SECRET}\n")
    texts = _warnings(caplog, monkeypatch, env)
    assert len(texts) == 1 and f"Did you mean {MISSPELT[name]}?" in texts[0]
    assert _infos(caplog) == []


def test_names_of_other_programs_get_no_suggestion_and_no_warning(tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", "".join(f"{n}={SECRET}\n" for n in UNRELATED) + "PORT=1\nHOST=x\n")
    assert _warnings(caplog, monkeypatch, env) == []
    infos = _infos(caplog)
    assert len(infos) == 1 and f"also sets {len(UNRELATED)} names" in infos[0]
    assert all(n in infos[0] for n in UNRELATED[:8]) and SECRET not in infos[0]


def test_the_info_line_lists_at_most_eight_names_in_file_order(tmp_path, caplog, monkeypatch):
    names = [f"OTHER_TOOL_{i}" for i in range(40)]
    env = _write(tmp_path, ".env", "".join(f"{n}={SECRET}\n" for n in names))
    assert _warnings(caplog, monkeypatch, env) == []
    infos = _infos(caplog)
    assert len(infos) == 1
    assert "also sets 40 names that are not settings of this version and are ignored" in infos[0]
    assert ", ".join(names[:8]) in infos[0] and names[8] not in infos[0]
    assert infos[0].endswith("and 32 more.") and str(env) in infos[0] and SECRET not in infos[0]


def test_no_unknown_name_means_no_info_line(tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", "MAX_RETRIES=0\n")
    assert _warnings(caplog, monkeypatch, env) == [] and _infos(caplog) == []


def test_one_info_line_for_each_file(tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", "TZ=UTC\n")
    yaml_file = _write(tmp_path, "config.yaml", "newer_setting: 1\nother: 2\n")
    _warnings(caplog, monkeypatch, env, yaml_file)
    infos = _infos(caplog)
    assert len(infos) == 2 and "also sets 1 names" in infos[0] and "also sets 2 names" in infos[1]
