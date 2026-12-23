"""HMAC masking keys its markers with SHIELD_WATERMARK_SECRET, so the proxy does not start without it.

It used to start and answer every request that held a value with HTTP 500.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.core.startup_checks import check_before_serving
from tests.test_first_hour_startup import _refused, _start_and_stop, app_dir, stub  # noqa: F401 (fixtures)
from tests.test_policy_file_at_start_up import KEY_ONE, KEY_TWO, _errors, _refusal, policies  # noqa: F401 (fixture)

SECRET = "watermark-" + "secret-for-tests"
NEEDS = "its masking mode is HMAC, which needs SHIELD_WATERMARK_SECRET to be set"


@pytest.fixture(autouse=True)
def no_secret(monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", None)


def _file(role: str) -> str:
    return f"roles:\n  plain: {{}}\n  marked:\n    {role}\nvirtual_keys:\n  {KEY_ONE}: marked\n  {KEY_TWO}: plain\n"


@pytest.mark.parametrize("mode", ["HMAC", "hmac"])
def test_the_default_mode_without_the_secret_stops_the_start(app_dir, mode):  # noqa: F811
    code, output = _refused(app_dir, VALID_VIRTUAL_KEYS="k-one", SHIELD_DEFAULT_MASKING_MODE=mode, SHIELD_WATERMARK_SECRET="")
    assert code == 2 and "Traceback" not in output, output[-2000:]
    assert "SHIELD_WATERMARK_SECRET must be set if SHIELD_DEFAULT_MASKING_MODE is HMAC" in output


def test_the_default_mode_with_the_secret_starts_and_answers(app_dir, stub):  # noqa: F811
    output = _start_and_stop(app_dir, stub, SHIELD_DEFAULT_MASKING_MODE="HMAC", SHIELD_WATERMARK_SECRET=SECRET)
    assert SECRET not in output


@pytest.mark.parametrize("role", ["enforced_masking_mode: HMAC", "SHIELD_DEFAULT_MASKING_MODE: hmac"])
def test_a_role_in_hmac_mode_without_the_secret_stops_the_start(policies, role):  # noqa: F811
    policies.write_text(_file(role), encoding="utf-8")
    assert f"entry 2 under 'roles': {NEEDS}" in _refusal()


@pytest.mark.parametrize(
    "role",
    [
        "{enforced_masking_mode: HMAC, SHIELD_WATERMARK_SECRET: " + SECRET + "}",
        "{enforced_masking_mode: SCRUB, SHIELD_DEFAULT_MASKING_MODE: HMAC}",  # the enforced mode is the one used
        "{allowed_masking_modes: [SCRUB, HMAC]}",
    ],
    ids=["secret-in-the-role", "another-mode-enforced", "only-allowed"],
)
def test_a_role_that_does_not_need_the_settings_secret_starts(policies, role):  # noqa: F811
    policies.write_text(f"roles:\n  marked: {role}\nvirtual_keys:\n  {KEY_ONE}: marked\n", encoding="utf-8")
    check_before_serving(settings)
    assert KEY_ONE in settings._flattened_policies


def test_a_role_in_hmac_mode_starts_with_the_secret(policies, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", SECRET)
    policies.write_text(_file("enforced_masking_mode: HMAC"), encoding="utf-8")
    check_before_serving(settings)
    assert settings._flattened_policies[KEY_ONE] == {"enforced_masking_mode": "HMAC"}


def test_on_a_reload_the_policy_in_force_stays(policies, caplog):  # noqa: F811
    policies.write_text(_file("enforced_masking_mode: SCRUB"), encoding="utf-8")
    check_before_serving(settings)
    before = dict(settings._flattened_policies)
    policies.write_text(_file("enforced_masking_mode: HMAC"), encoding="utf-8")
    settings.reload_policies()
    [error] = _errors(caplog)
    assert NEEDS in error and "The policy in force was not changed." in error
    assert dict(settings._flattened_policies) == before
