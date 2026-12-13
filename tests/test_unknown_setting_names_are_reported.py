"""A name in a .env file or config.yaml that is not a setting is reported at start-up, never its value.

Before, extra="ignore" dropped such a name without a word: a misspelt setting looked set and was not.
"""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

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


def test_a_name_only_a_newer_version_knows_is_reported_without_a_guess(tmp_path, caplog, monkeypatch):
    env = _write(tmp_path, ".env", f"A_SETTING_FROM_THE_FUTURE={SECRET}\n")
    texts = _warnings(caplog, monkeypatch, env)
    assert len(texts) == 1 and "A_SETTING_FROM_THE_FUTURE" in texts[0]
    assert "Did you mean" not in texts[0] and SECRET not in texts[0]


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
    assert len(texts) == 2
    assert any("detect_ipv6_adresses" in t and "Did you mean DETECT_IPV6_ADDRESSES?" in t for t in texts)
    assert any("newer_setting" in t and "Did you mean" not in t for t in texts)
    assert all(str(yaml_file) in t and SECRET not in t for t in texts)


def test_a_file_that_cannot_be_read_or_parsed_logs_nothing_and_does_not_raise(tmp_path, caplog, monkeypatch):
    broken = _write(tmp_path, "config.yaml", "key: [unclosed\n")
    missing = tmp_path / "gone" / ".env"
    assert _warnings(caplog, monkeypatch, broken, missing) == []


def test_a_failed_scan_never_raises(caplog, monkeypatch):
    _let_the_server_logger_reach_caplog(caplog, monkeypatch)
    startup_checks.report_unknown_setting_names(object(), logging.getLogger("uvicorn.error"))
    assert [r for r in caplog.records if r.levelno == logging.WARNING] == []


def test_the_process_environment_is_not_scanned(tmp_path, caplog, monkeypatch):
    monkeypatch.setenv("SOME_UNRELATED_TOOL_SETTING", SECRET)
    env = _write(tmp_path, ".env", "MAX_RETRIES=0\n")
    assert _warnings(caplog, monkeypatch, env) == []


def test_the_scan_is_part_of_check_before_serving():
    import inspect

    assert "report_unknown_setting_names(settings, server_log)" in inspect.getsource(startup_checks.check_before_serving)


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
