"""The policies file at start-up and on a hot reload.

* A policies file that cannot be put in force stops the start with one line naming the file
  and the reason. On a hot reload the policy in force stays and one ERROR is logged.
* A key that names a role the file does not define never gets wider permissions than a role.
* A policies file that defines nothing is reported at start-up.

No message carries a key: the tests put made-up keys in the files and look for them.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Dict

import httpx
import pytest

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.core.startup_checks import StartupRefusal, check_before_serving
from tests.fault_harness import free_port
from tests.test_first_hour_startup import (  # noqa: F401 (fixtures)
    _chat,
    _lines_naming,
    _refused,
    _serving,
    _start,
    _stop,
    app_dir,
    stub,
)

# Built at run time: made-up client keys that no message may show.
KEY_ONE = "pol-start-" + "key-one-7q"
KEY_TWO = "pol-start-" + "key-two-8r"
ROLES = "roles:\n  small:\n    MAX_PAYLOAD_SIZE_BYTES: 20\n  big: {}\n"
SOUND = f"{ROLES}virtual_keys:\n  {KEY_ONE}: small\n  {KEY_TWO}: big\n"
NOT_IN_FORCE = "per-key policy is not in force"


@pytest.fixture
def policies(tmp_path, monkeypatch) -> Path:
    """A policies path for the live settings, which are put back afterwards."""
    for name in ("_flattened_policies", "_policies_loaded", "_policies_mtime", "_policies_path", "_policies_digest"):
        monkeypatch.setattr(settings, name, getattr(settings, name))
    monkeypatch.setattr(settings, "_policies_problem", "")
    monkeypatch.setattr(settings, "_flattened_policies", {})
    monkeypatch.setattr(settings, "_policies_loaded", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", f"{KEY_ONE},{KEY_TWO}")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY_ONE, KEY_TWO}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "stub-key")
    path = tmp_path / "policies.yaml"
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(path))
    yield path
    request_policy_ctx.set({})


def _refusal() -> str:
    with pytest.raises(StartupRefusal) as refused:
        check_before_serving(settings)
    text = str(refused.value)
    assert "\n" not in text
    assert KEY_ONE not in text and KEY_TWO not in text
    return text


def _start_warnings(caplog, monkeypatch) -> list[str]:
    for name in ("uvicorn", "uvicorn.error"):
        monkeypatch.setattr(logging.getLogger(name), "propagate", True)
        monkeypatch.setattr(logging.getLogger(name), "disabled", False)
        caplog.set_level(logging.WARNING, logger=name)
    caplog.set_level(logging.WARNING)
    check_before_serving(settings)
    assert KEY_ONE not in caplog.text and KEY_TWO not in caplog.text
    seen = {id(r): r.getMessage() for r in caplog.records if r.levelno == logging.WARNING}
    return [m for m in seen.values() if m.startswith("Policies file")]


def _errors(caplog) -> list[str]:
    assert KEY_ONE not in caplog.text and KEY_TWO not in caplog.text
    return [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]


async def _status(key: str) -> int:
    """What a request with this key gets. `small` refuses its body (413); no provider is needed."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        response = await client.post(
            "/v1/chat/completions",
            headers={"authorization": f"Bearer {key}"},
            json={"model": "stub", "messages": [{"role": "user", "content": "hello"}]},
        )
    return response.status_code


# --- A file that cannot be put in force ------------------------------------------------------

UNUSABLE: Dict[str, tuple[str, str]] = {
    "not yaml": (f"roles: [\n{KEY_ONE}: x\n", "not valid YAML"),
    "a tag no loader knows": (f"virtual_keys: !{KEY_ONE} x\n", "not valid YAML"),
    "a list at the top": (f"- {KEY_ONE}\n", "top level is not a mapping"),
    "roles is a list": (f"roles: [small]\nvirtual_keys:\n  {KEY_ONE}: small\n", "'roles' is not a mapping"),
    "virtual_keys is a list": (f"{ROLES}virtual_keys: [{KEY_ONE}]\n", "'virtual_keys' is not a mapping"),
    "a role is a string": (f"roles:\n  big: {{}}\n  {KEY_ONE}: x\n", "entry 2 under 'roles' is not a mapping"),
}


@pytest.mark.parametrize("case", UNUSABLE)
def test_an_unusable_policies_file_stops_the_start_with_file_and_reason(policies, case):
    body, reason = UNUSABLE[case]
    policies.write_text(body, encoding="utf-8")
    text = _refusal()
    assert str(policies) in text and reason in text


def test_a_policies_path_that_cannot_be_read_stops_the_start(policies):
    policies.mkdir()
    text = _refusal()
    assert str(policies) in text and "could not be read" in text


def test_a_configured_policies_file_that_is_missing_stops_the_start(policies):
    text = _refusal()
    assert str(policies) in text and "does not exist" in text and "POLICIES_FILE_PATH" in text


def test_the_command_refuses_an_unusable_policies_file_in_one_line(app_dir):  # noqa: F811
    path = app_dir / "policies.yaml"
    path.write_text(UNUSABLE["not yaml"][0], encoding="utf-8")
    code, output = _refused(app_dir, VALID_VIRTUAL_KEYS=KEY_ONE)
    assert code == 2, output[-3000:]
    assert "Traceback" not in output and KEY_ONE not in output, output[-3000:]
    assert len(_lines_naming(output, str(path), "not valid YAML")) == 1, output[-3000:]


def test_several_workers_are_refused_before_they_start(app_dir):  # noqa: F811
    path = app_dir / "policies.yaml"
    path.write_text(UNUSABLE["not yaml"][0], encoding="utf-8")
    code, output = _refused(app_dir, VALID_VIRTUAL_KEYS=KEY_ONE, WORKERS="2")
    assert code == 2, output[-3000:]
    assert "Traceback" not in output and "Started parent process" not in output, output[-3000:]
    assert len(_lines_naming(output, str(path), "not valid YAML")) == 1, output[-3000:]


# --- What starts as before -------------------------------------------------------------------


def test_a_sound_policies_file_is_in_force_from_the_first_request(app_dir, stub):  # noqa: F811
    (app_dir / "policies.yaml").write_text(SOUND, encoding="utf-8")
    port = free_port()
    proc = _start(
        app_dir, port, UPSTREAM_BASE_URL=stub.url, UPSTREAM_API_KEY="stub-key", VALID_VIRTUAL_KEYS=f"{KEY_ONE},{KEY_TWO},other-key"
    )
    try:
        assert _serving(proc, port)
        assert [_chat(port, k) for k in (KEY_ONE, KEY_TWO, "other-key")] == [413, 200, 403]
    finally:
        output = _stop(proc)
    # Only the start-up summary names it: no warning.
    (line,) = _lines_naming(output, "Policies file", str(app_dir / "policies.yaml"))
    assert line.startswith("  Policies file: "), output[-3000:]


@pytest.mark.parametrize("path", ["policies.yaml", ""])
def test_no_policies_file_at_the_default_path_starts_without_a_word(policies, tmp_path, monkeypatch, caplog, path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", path)
    assert _start_warnings(caplog, monkeypatch) == []
    settings.reload_policies()
    assert _errors(caplog) == [] and settings._policies_loaded is False


def test_a_role_with_no_settings_and_a_default_role_alone_are_sound(policies, caplog, monkeypatch):
    policies.write_text("roles:\n  plain:\nvirtual_keys:\ndefault_role: plain\n", encoding="utf-8")
    assert _start_warnings(caplog, monkeypatch) == []
    assert dict(settings._flattened_policies) == {"default_role": None}


# --- Hot reload ------------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["not yaml", "roles is a list", "empty", "only comments", "deleted"])
async def test_a_reload_that_fails_keeps_the_policy_in_force_and_logs_one_error(policies, caplog, change):
    policies.write_text(SOUND, encoding="utf-8")
    check_before_serving(settings)
    before = dict(settings._flattened_policies)
    assert await _status(KEY_ONE) == 413

    if change == "deleted":
        os.remove(policies)
    else:
        body = {"empty": "", "only comments": "# later\n", **{k: v[0] for k, v in UNUSABLE.items()}}[change]
        policies.write_text(body, encoding="utf-8")
    for _ in range(3):  # three polls, one line
        settings.reload_policies()

    errors = _errors(caplog)
    assert len(errors) == 1 and str(policies) in errors[0] and "policy in force was not changed" in errors[0]
    assert dict(settings._flattened_policies) == before
    assert await _status(KEY_ONE) == 413

    # The repaired file is applied, and a later failure is reported again.
    policies.write_text(SOUND.replace(f"{KEY_ONE}: small", f"{KEY_ONE}: big"), encoding="utf-8")
    settings.reload_policies()
    assert settings._flattened_policies[KEY_ONE] == {}
    policies.write_text(UNUSABLE["not yaml"][0], encoding="utf-8")
    settings.reload_policies()
    assert len(_errors(caplog)) == 2


def _use_the_default_path(policies: Path, monkeypatch) -> None:
    monkeypatch.chdir(policies.parent)
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", "policies.yaml")


def test_a_file_deleted_at_the_default_path_keeps_the_policy_and_logs_one_error(policies, monkeypatch, caplog):
    _use_the_default_path(policies, monkeypatch)
    policies.write_text(SOUND, encoding="utf-8")
    check_before_serving(settings)
    before = dict(settings._flattened_policies)
    os.remove(policies)
    settings.reload_policies()
    settings.reload_policies()
    [error] = _errors(caplog)
    assert f"{policies} is gone. The policy in force was not changed." in error
    assert dict(settings._flattened_policies) == before


def test_a_path_emptied_while_a_policy_is_in_force_is_named_in_the_error(policies, monkeypatch, caplog):
    policies.write_text(SOUND, encoding="utf-8")
    check_before_serving(settings)
    before = dict(settings._flattened_policies)
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", "")
    settings.reload_policies()
    assert _errors(caplog) == ["POLICIES_FILE_PATH is empty. The policy in force was not changed."]
    assert dict(settings._flattened_policies) == before


def test_a_link_at_the_default_path_whose_target_is_gone_stops_the_start(policies, monkeypatch):
    _use_the_default_path(policies, monkeypatch)
    try:
        policies.symlink_to(policies.with_name("not-there.yaml"))
    except OSError:
        pytest.skip("this user may not make symbolic links")
    text = _refusal()
    assert str(policies) in text and "could not be read" in text


def test_a_configmap_update_is_applied(policies, monkeypatch):
    """Kubernetes writes each version of a mounted ConfigMap to a folder of its own and moves a link to it."""
    mount = policies.parent / "mount"
    mount.mkdir()

    def publish(version: str, text: str) -> None:
        (mount / version).mkdir()
        (mount / version / "policies.yaml").write_text(text, encoding="utf-8")
        (mount / "..data_tmp").symlink_to(version, target_is_directory=True)
        if os.name == "nt" and (mount / "..data").exists():
            (mount / "..data").rmdir()  # Windows does not replace a link to a folder
        os.replace(mount / "..data_tmp", mount / "..data")

    try:
        publish("..v1", SOUND)
        (mount / "policies.yaml").symlink_to(Path("..data") / "policies.yaml")
    except OSError:
        pytest.skip("this user may not make symbolic links")
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(mount / "policies.yaml"))
    check_before_serving(settings)
    assert settings._flattened_policies[KEY_ONE] == {"MAX_PAYLOAD_SIZE_BYTES": 20}

    publish("..v2", SOUND.replace("20", "30"))
    settings.reload_policies()
    assert settings._flattened_policies[KEY_ONE] == {"MAX_PAYLOAD_SIZE_BYTES": 30}


def test_an_unchanged_file_is_not_applied_or_reported_again(policies, monkeypatch, caplog):
    policies.write_text(f"{ROLES}virtual_keys:\n  {KEY_ONE}: smal\n  {KEY_TWO}: big\n", encoding="utf-8")
    assert len(_start_warnings(caplog, monkeypatch)) == 1
    in_force = settings._flattened_policies
    caplog.clear()
    caplog.set_level(logging.INFO)
    for _ in range(3):
        settings.reload_policies()
    assert settings._flattened_policies is in_force
    assert [r for r in caplog.records if r.name == "llm_shield_proxy.core.config"] == []


# --- Roles that are not defined --------------------------------------------------------------


@pytest.mark.parametrize("mode, default", [("FAIL_CLOSED", "default_role: big\n"), ("FAIL_OPEN", "")])
def test_a_key_with_an_undefined_role_stops_the_start_where_it_would_be_served(policies, monkeypatch, mode, default):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    policies.write_text(f"{ROLES}virtual_keys:\n  {KEY_TWO}: big\n  {KEY_ONE}: smal\n{default}", encoding="utf-8")
    text = _refusal()
    assert "entry 2 under 'virtual_keys' names a role that 'roles' does not define" in text and str(policies) in text


def test_an_undefined_default_role_stops_the_start_where_unmapped_keys_are_served(policies, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    policies.write_text(f"{ROLES}virtual_keys:\n  {KEY_ONE}: small\ndefault_role: smal\n", encoding="utf-8")
    assert "'default_role' names a role that 'roles' does not define" in _refusal()


@pytest.mark.parametrize("form", ["virtual_keys:\n  small: {}\n", "default_role: {}\n", "virtual_keys:\n  small: [{}]\n"])
def test_a_key_written_where_a_role_belongs_is_in_no_message(policies, monkeypatch, caplog, form):
    """Key and role swapped: the name of the undefined role is then the key."""
    value = "team-alpha-" + "7f3k9q2m"
    policies.write_text(ROLES + form.format(value), encoding="utf-8")
    [warning] = _start_warnings(caplog, monkeypatch)
    assert "a role that 'roles' does not define" in warning
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    assert value not in _refusal()
    settings.reload_policies(force=True)
    assert len(_errors(caplog)) == 1 and value not in caplog.text


def test_a_key_with_no_role_written_stops_the_start_where_it_would_be_served(policies):
    policies.write_text(f"{ROLES}virtual_keys:\n  {KEY_ONE}:\n  {KEY_TWO}: ''\ndefault_role: big\n", encoding="utf-8")
    text = _refusal()
    assert "entry 1 under 'virtual_keys' has no role; entry 2 under 'virtual_keys' has no role" in text


@pytest.mark.asyncio
async def test_an_undefined_role_is_a_warning_where_the_key_is_refused(policies, monkeypatch, caplog):
    """FAIL_CLOSED without a default_role: the key gets 403, so it gains nothing and the
    other keys are served."""
    policies.write_text(f"{ROLES}virtual_keys:\n  {KEY_ONE}: smal\n  {KEY_TWO}: small\ndefault_role: bigg\n", encoding="utf-8")
    warnings = _start_warnings(caplog, monkeypatch)
    assert len(warnings) == 1
    assert "'default_role' names a role" in warnings[0] and "entry 1 under 'virtual_keys' names a role" in warnings[0]
    assert "smal" not in warnings[0] and "bigg" not in warnings[0]
    assert "refused with HTTP 403" in warnings[0]
    assert [await _status(k) for k in (KEY_ONE, KEY_TWO)] == [403, 413]


@pytest.mark.asyncio
async def test_a_reload_with_an_undefined_role_keeps_the_policy_in_force(policies, caplog):
    policies.write_text(SOUND + "default_role: big\n", encoding="utf-8")
    check_before_serving(settings)
    policies.write_text((SOUND + "default_role: big\n").replace(f"{KEY_ONE}: small", f"{KEY_ONE}: smal"), encoding="utf-8")
    settings.reload_policies()
    settings.reload_policies()
    errors = _errors(caplog)
    assert len(errors) == 1 and "entry 1 under 'virtual_keys' names a role" in errors[0]
    assert await _status(KEY_ONE) == 413


@pytest.mark.asyncio
async def test_a_role_taken_out_on_reload_takes_effect_where_its_keys_are_refused(policies, caplog):
    """Deleting a role withdraws it: the key is refused at the next poll, not kept on the old role."""
    policies.write_text(SOUND, encoding="utf-8")
    check_before_serving(settings)
    policies.write_text(f"roles:\n  big: {{}}\nvirtual_keys:\n  {KEY_ONE}: small\n  {KEY_TWO}: big\n", encoding="utf-8")
    settings.reload_policies()
    assert await _status(KEY_ONE) == 403
    assert _errors(caplog) == [] and "entry 1 under 'virtual_keys' names a role" in caplog.text


# --- A file that defines nothing -------------------------------------------------------------


@pytest.mark.parametrize("body", ["", "# to be filled in\n"])
def test_an_empty_policies_file_at_a_configured_path_stops_the_start(policies, body):
    policies.write_text(body, encoding="utf-8")
    text = _refusal()
    assert str(policies) in text and "is empty. Put the policy in it, or unset POLICIES_FILE_PATH" in text


@pytest.mark.parametrize("body", ["", "# to be filled in\n"])
def test_an_empty_policies_file_at_the_default_path_is_one_warning(policies, monkeypatch, caplog, body):
    _use_the_default_path(policies, monkeypatch)
    policies.write_text(body, encoding="utf-8")
    warnings = _start_warnings(caplog, monkeypatch)
    assert len(warnings) == 1 and str(policies) in warnings[0]
    assert NOT_IN_FORCE in warnings[0] and "global settings" in warnings[0]
    # The first policy written to it later is applied by the poll.
    policies.write_text(SOUND, encoding="utf-8")
    settings.reload_policies()
    assert set(settings._flattened_policies) == {KEY_ONE, KEY_TWO}


@pytest.mark.asyncio
@pytest.mark.parametrize("body", ["{}\n", ROLES, "roles:\nvirtual_keys:\n"])
@pytest.mark.parametrize("mode, effect", [("FAIL_CLOSED", "HTTP 403"), ("FAIL_OPEN", "global settings")])
async def test_a_policies_file_that_gives_no_key_a_role_is_one_warning(policies, monkeypatch, caplog, body, mode, effect):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    policies.write_text(body, encoding="utf-8")
    warnings = _start_warnings(caplog, monkeypatch)
    assert len(warnings) == 1 and NOT_IN_FORCE in warnings[0] and effect in warnings[0]
    if mode == "FAIL_CLOSED":
        assert await _status(KEY_ONE) == 403
