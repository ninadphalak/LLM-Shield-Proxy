"""Reads a profile file: SHIELD_PROFILE set to a path instead of a built-in name.

The file starts from a built-in profile (its one SHIELD_PROFILE line) and changes some of the settings in
PROFILE_SETTINGS. It is meant to be shared, so it can hold no key, URL or port: any other name is an error.
A message names the file, the line and a setting. It never holds a value, or a name that is no setting.
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

# How much is scanned, and what happens when something is found or a scan fails. The list in
# website/docs/deployment.md ("A profile of your own") shows the same names.
PROFILE_SETTINGS: tuple[str, ...] = tuple(
    """
    SHIELD_FAILURE_MODE NER_PLUGIN_ON_ERROR ENABLE_RESPONSE_PII_REDACTION UNMAPPED_BLOB_POLICY
    DETECT_OTHER_EU_VAT_NUMBERS
    DOCUMENT_SCAN DOCUMENT_SCAN_UNREADABLE ENABLE_DEEP_PAYLOAD_REDACTION REFERENCE_FIELD_SCAN
    DETECT_NATIONAL_PHONES
    REQUEST_HEADER_PII_POLICY REQUEST_HEADER_FORWARD REQUEST_PATH_PII_POLICY QUERY_FORWARD
    DETECT_ID_DOCUMENTS
    MCP_KEY_PII_POLICY AUDIT_SESSION_ID RELAY_UPSTREAM_ERROR_MESSAGES
    DETECT_VAT_NUMBERS
    ENABLE_TIER2_ENTROPY SYNTAX_HASHES REDACT_LOOKALIKES DETECT_IPV6_ADDRESSES DETECT_PASSWORDS
    DETECT_EU_IDS
    DETECT_LABELED_SECRETS DETECT_DATES_OF_BIRTH DETECT_POSTAL_ADDRESSES REDACTION_DISABLED_TYPES
    SYSTEM_PROMPT_VALUES TOOL_DESCRIPTION_VALUES
    DETECT_EUROPEAN_ADDRESSES
    """.split()
)


class ProfileFile(str):
    """The path as the operator wrote it, with what the file holds."""

    base: str  # the built-in profile it starts from
    values: dict[str, Any]  # what the profile sets: the group of `base` with the file's lines on top
    lines: dict[str, int]  # the line of each setting in the file


class ProfileFileError(ValueError):
    """One line that says what is wrong."""


def is_path(value: str) -> bool:
    """No built-in name has a dot or a slash, so `team.env` is a file and a misspelt name is not."""
    return any(sign in value for sign in "./\\")


def _checked(name: str, value: str) -> Any:
    """The value as the setting reads it from the environment. Raises with the reason, without the value."""
    from llm_shield_proxy.core.policy_file import _read_value, _words

    words = _words(name)
    if words and value not in words:
        raise ProfileFileError(f"{name} must be exactly one of: {', '.join(words)}")
    read, problem = _read_value(name, value)
    if problem:
        raise ProfileFileError(problem)
    return read


def _name_problem(name: str) -> str:
    import difflib

    from llm_shield_proxy.core.config import _SUGGESTION_CUTOFF, Settings

    if name in Settings.model_fields:
        return f"{name} cannot be set in a profile file. Set it in the environment"
    close = difflib.get_close_matches(name, PROFILE_SETTINGS, n=1, cutoff=_SUGGESTION_CUTOFF)
    return "the name is not a setting that a profile file can hold" + (f" (did you mean {close[0]}?)" if close else "")


def read_profile(path: str) -> ProfileFile:
    """The profile in the file at `path`, or ProfileFileError."""
    from dotenv.parser import parse_stream

    from llm_shield_proxy.core.config import PROFILES

    where = f"the profile file {path}"
    try:
        text = Path(path).read_text(encoding="utf-8-sig")  # Windows PowerShell writes a byte order mark
    except (OSError, ValueError) as exc:
        raise ProfileFileError(f"{where} cannot be read ({type(exc).__name__})") from None
    base, changes, lines = "", {}, {}
    for binding in parse_stream(io.StringIO(text)):
        written = binding.original.string
        if binding.key is None and not binding.error:
            continue  # a comment or blank lines
        # The parser counts the blank lines before an entry as part of it.
        line = binding.original.line + written[: len(written) - len(written.lstrip())].count("\n")
        try:
            if binding.key is None or binding.value is None:
                raise ProfileFileError("not a NAME=value line")
            name = binding.key.upper()
            if name != "SHIELD_PROFILE" and name not in PROFILE_SETTINGS:
                raise ProfileFileError(_name_problem(name))
            if name in lines:
                raise ProfileFileError(f"{name} is already set in line {lines[name]}")
            lines[name] = line
            if name != "SHIELD_PROFILE":
                changes[name] = _checked(name, binding.value)
                continue
            base = binding.value.strip().lower()
            if base not in PROFILES:
                raise ProfileFileError("SHIELD_PROFILE must be 'strict', 'balanced' or 'permissive' here")
        except ProfileFileError as exc:
            raise ProfileFileError(f"{where}, line {line}: {exc}") from None
    if not base:
        raise ProfileFileError(f"{where} has no SHIELD_PROFILE line. Add one with the built-in profile to start from")
    profile = ProfileFile(path)
    profile.base, profile.values, profile.lines = base, {**PROFILES[base], **changes}, lines
    return profile
