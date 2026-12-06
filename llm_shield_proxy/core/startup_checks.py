"""Settings checks run by the `llm-shield-proxy` command before the server starts.

A bad setting stops the command with one line per problem, naming the setting and the
fix, and exit status 2. The value itself is never printed: it may be a key.
"""

from __future__ import annotations

from typing import Any, List, Tuple
from urllib.parse import urlparse

EXIT_BAD_SETTING = 2

# Ends each line of a URL refusal: the setting that starts the proxy anyway, as 1.8.0 did.
URL_CHECK_WARN_HINT = "Or, if this URL is not used, set STARTUP_URL_CHECK=warn to start anyway."


def validation_error_lines(error: Any) -> List[str]:
    """One line per setting a pydantic ValidationError rejected, without the value."""
    lines: List[str] = []
    for item in error.errors():
        message = str(item.get("msg", "invalid value")).rstrip(".")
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
