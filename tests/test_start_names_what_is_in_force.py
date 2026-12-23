"""The start says what is in force and what is wrong with the settings.

Each test starts the real command as its own process, with a localhost stub provider where a
provider is needed. No outside network.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.core.config import MASKING_MODES, Settings
from llm_shield_proxy.engines.masking import MaskingMode
from tests.test_first_hour_startup import MARKER, _refused, _start_and_stop, app_dir, stub  # noqa: F401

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
