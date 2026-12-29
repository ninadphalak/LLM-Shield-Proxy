"""Says when the settings are the built-in defaults, with no look at the environment or a file.

A module of its own, without imports of the package: core/config.py reads the settings when it is
imported, so whoever wants the defaults must be able to say so before that.
"""

from __future__ import annotations

import contextvars

# True while python_call.py loads the engine or makes the settings of a Shield.
only_defaults: contextvars.ContextVar[bool] = contextvars.ContextVar("only_built_in_defaults", default=False)
