"""Settings for the property and fuzz tests in this directory (Hypothesis).

Two profiles:

* ``ci`` (the default): a fixed number of examples per test and a fixed seed, so a pull
  request's checks do not fail on an input that only this run happened to draw. A failure
  here reproduces on every run.
* ``deep``: many more examples and a fresh seed each run, to look for new failures. Run it
  before a release or a pen test, and turn anything it finds into a fixed example::

      HYPOTHESIS_PROFILE=deep python -m pytest tests/fuzz -q

  ``HYPOTHESIS_EXAMPLES`` overrides the number of examples of either profile.
"""

from __future__ import annotations

import os

import pytest

hypothesis = pytest.importorskip("hypothesis")

from hypothesis import HealthCheck, settings  # noqa: E402

_SUPPRESSED = [HealthCheck.function_scoped_fixture, HealthCheck.too_slow, HealthCheck.data_too_large]


def _examples(default: int) -> int:
    return int(os.environ.get("HYPOTHESIS_EXAMPLES", default))


settings.register_profile(
    "ci",
    max_examples=_examples(60),
    derandomize=True,
    deadline=None,
    suppress_health_check=_SUPPRESSED,
    print_blob=True,
)
settings.register_profile(
    "deep",
    max_examples=_examples(3000),
    deadline=None,
    suppress_health_check=_SUPPRESSED,
    print_blob=True,
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))
