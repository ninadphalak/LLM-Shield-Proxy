"""EXTRA_PROVIDERS: providers with a name, served under `/<name>/` next to the cloud ones.

`name=address`, then optionally a space and the NAME of the environment variable that holds the
provider's key. Entries are separated by commas. An entry without a key name needs no key.

A refusal names the entry and never quotes its address or an unknown key name: a person can put the
key itself in either place.
"""

from __future__ import annotations

import functools
import os
import re
from typing import Dict, FrozenSet, Iterator, NamedTuple, Optional
from urllib.parse import urlsplit

_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# First words of the cloud providers' paths, their names, and the proxy's own pages.
RESERVED_NAMES: FrozenSet[str] = frozenset(
    "v1 v1alpha v1beta api openai anthropic gemini upload ws model models "
    "health healthz livez readyz metrics docs redoc".split()
)


class ExtraProvider(NamedTuple):
    name: str
    address: str
    key_name: str = ""  # "": the provider needs no key


@functools.lru_cache(maxsize=8)
def parse(value: str, setting_names: FrozenSet[str] = frozenset()) -> Dict[str, ExtraProvider]:
    """The entries by name. Raises ValueError, whose text says which entry is wrong and what to write."""
    found: Dict[str, ExtraProvider] = {}
    for number, entry in enumerate(value.split(","), start=1):
        if not entry.strip():
            continue
        name, equals, rest = (part.strip() for part in entry.partition("="))
        if not equals or not _NAME.fullmatch(name):
            raise ValueError(
                f"entry number {number} does not start with a name and '='. Write name=address, with a name of "
                "lower-case letters, digits and '-', for example ollama=http://localhost:11434"
            )
        if name in RESERVED_NAMES:
            raise ValueError(f"the name '{name}' is reserved for the proxy's own and the cloud providers' paths. Use another name")
        if name in found:
            raise ValueError(f"the name '{name}' is there twice. Give each entry its own name")
        words = rest.split()
        if len(words) not in (1, 2):
            raise ValueError(
                f"entry '{name}' is not an address, then optionally a space and the name of the variable that holds "
                "the key. Separate entries with commas"
            )
        address, key_name = words[0], words[1] if len(words) == 2 else ""
        if not _is_plain_address(address):
            raise ValueError(
                f"the address of entry '{name}' is not usable. Give a full URL that starts with http:// or https://, "
                "without a user name, password, query or fragment"
            )
        if key_name and not _VARIABLE.fullmatch(key_name):
            raise ValueError(
                f"entry '{name}' has something else than a variable's name after its address. Put the key in an "
                "environment variable and write the variable's name there, not the key"
            )
        if key_name.upper() in setting_names:
            raise ValueError(
                f"entry '{name}' takes its key from {key_name.upper()}, which is a setting of the proxy itself. "
                f"Put the key of '{name}' in a variable of its own"
            )
        found[name] = ExtraProvider(name, address.rstrip("/"), key_name)
    return found


def _is_plain_address(address: str) -> bool:
    try:
        parsed = urlsplit(address)
        parsed.port  # raises ValueError for a port that is not a number
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.hostname) and not any(mark in address for mark in "@?#\\")


def key_names(value: str) -> Iterator[str]:
    """Every word that stands in the place of a key name, also in an entry that is not valid."""
    for entry in value.split(","):
        yield from entry.split()[1:]


def key_of(entry: ExtraProvider, vault_on: bool) -> Optional[str]:
    """The entry's key: from Vault when it is on, else from the process environment. No other key stands in."""
    from llm_shield_proxy.security.vault_client import vault_provider

    held = (vault_on and vault_provider.get_secret(entry.key_name)) or os.environ.get(entry.key_name) or ""
    return held.strip() or None


def missing_key_text(entry: ExtraProvider) -> str:
    return (
        f"The variable that entry '{entry.name}' of EXTRA_PROVIDERS names for its key is not set or empty. Set it in the "
        "proxy's process environment (it is not read from a .env file) or in Vault, or remove its name from the entry "
        "if the provider needs no key."
    )


def configured(settings: object) -> Dict[str, ExtraProvider]:
    """The entries in force. The setting was checked when it was read."""
    return parse(getattr(settings, "EXTRA_PROVIDERS", "") or "")
