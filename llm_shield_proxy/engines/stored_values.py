"""Encryption of the real values in Redis with the operator's own keys (STORED_VALUES_ENCRYPTION_KEYS).

The setting lists 256-bit keys, separated by commas. The first one encrypts. All of them decrypt, so a key
can be changed while sessions live. The word `none` in the first place stores new values in clear text and
still reads encrypted ones: for the first step with several replicas, and for the way back.

AES-256-GCM. Each Redis key has a cipher of its own, derived from the operator's key, and each value is bound
to its field. So a value that is copied to another session, field or reply cannot be decrypted there.

What a session's hash holds (see vault.REDIS_VAULT_KEY_PREFIX), in clear text and encrypted:

    t:<stand-in>  -> <r|w>:<type>:<value>      the same name, the content encrypted
    k:<value>     -> <digest>:<type>           k#<HMAC of the value>, both parts encrypted in the content
    j:<value>     -> 1                         j#<HMAC>, the same
    u:<url>       -> <time>                    u#<HMAC>, the same

A version that does not know the encrypted form passes these fields over and never gives their stand-ins to
another value. Counters, stand-ins, the session id and the lengths of the values are not encrypted.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import threading
import time
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security.stored_values_keys import NO_KEYS, Key, Keys, parse

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger(__name__)

SETTING = "STORED_VALUES_ENCRYPTION_KEYS"
# No clear content starts so: a claim starts "r:" or "w:", a kept turn "{".
_SEALED = "enc1:"
_NONCE_BYTES = 12
# The kinds of fields whose name holds a value of the caller.
_VALUE_IN_NAME = ("k:", "j:", "u:")


_lock = threading.Lock()
# Where a list came from (True: HashiCorp Vault), and its text.
Source = Tuple[bool, Optional[str]]
_in_force: Tuple[Source, Keys] = ((False, None), NO_KEYS)
_rejected: Optional[Source] = None


def _source() -> Source:
    """The setting's text: from HashiCorp Vault when that is on and holds it, else from the settings."""
    if settings.ENABLE_VAULT_SECRETS:
        from llm_shield_proxy.security.vault_client import vault_provider

        held = vault_provider.get_secret(SETTING)
        if held and held.strip():
            return True, held
    return False, settings.STORED_VALUES_ENCRYPTION_KEYS


def _parsed(source: Source) -> Keys:
    (from_vault, _), keys = _in_force
    if from_vault and keys.writes and settings.ENABLE_VAULT_SECRETS and not source[0]:
        # A write of another secret there can drop the entry. That is no decision to store values in clear text.
        raise ValueError("the entry is gone from HashiCorp Vault. To stop encrypting, put `none` in front of the keys")
    return parse(source[1])


def keys_in_force() -> Keys:
    """The keys to use now. When the list in HashiCorp Vault is gone or cannot be used, the last good one stays."""
    global _in_force, _rejected
    source = _source()
    if source == _in_force[0]:
        return _in_force[1]
    with _lock:
        try:
            _in_force = (source, _parsed(source))
            _rejected = None
        except ValueError as exc:
            if source != _rejected:
                _rejected = source
                logger.error("%s was not applied, the keys before it stay in force: %s", SETTING, exc)
        return _in_force[1]


def refusal() -> str:
    """Why the proxy must not start with the keys it was given, or ""."""
    try:
        parse(_source()[1])
    except ValueError as exc:
        return f"{SETTING}: {exc}."
    return ""


def describe() -> str:
    """For the start-up summary. No key and no part of one."""
    keys = keys_in_force()
    if keys.writes is None:
        return "values in clear text" + (" (encrypted ones are read)" if keys.by_id else "")
    more = len(keys.by_id) - 1
    return "values encrypted" + (f" ({more} older key{'s' * (more != 1)} for reading)" if more else "")


def digest_secret(purpose: str) -> Optional[bytes]:
    """A secret for digests in the same Redis, from the key that encrypts. None when nothing is encrypted."""
    writes = keys_in_force().writes
    return writes.secret_for(purpose) if writes else None


class Place:
    """Encrypts and decrypts what stands under one Redis key."""

    __slots__ = ("keys", "place", "_ciphers")

    def __init__(self, place: str, keys: Optional[Keys] = None) -> None:
        self.keys = keys_in_force() if keys is None else keys
        self.place = place
        self._ciphers: Dict[str, AESGCM] = {}

    def _cipher(self, key: Key) -> AESGCM:
        cipher = self._ciphers.get(key.id)
        if cipher is None:
            cipher = self._ciphers[key.id] = key.cipher(self.place)
        return cipher

    def seal(self, text: str, bound_to: str = "") -> str:
        """`text` as it is stored: encrypted, or as it is when values are stored in clear text."""
        key = self.keys.writes
        if key is None:
            return text
        nonce = os.urandom(_NONCE_BYTES)
        sealed = self._cipher(key).encrypt(nonce, text.encode("utf-8", "surrogatepass"), bound_to.encode("utf-8", "surrogatepass"))
        return f"{_SEALED}{key.id}:{base64.b64encode(nonce + sealed).decode('ascii')}"

    def open(self, stored: str, bound_to: str = "") -> Optional[str]:
        """The text that was stored, or None when none of the keys can decrypt it here."""
        if not stored.startswith(_SEALED):
            return stored
        key_id, _, content = stored[len(_SEALED) :].partition(":")
        key = self.keys.by_id.get(key_id)
        if key is None:
            return None
        from cryptography.exceptions import InvalidTag

        try:
            raw = base64.b64decode(content, validate=True)
            text = self._cipher(key).decrypt(raw[:_NONCE_BYTES], raw[_NONCE_BYTES:], bound_to.encode("utf-8", "surrogatepass"))
        except (InvalidTag, ValueError, binascii.Error):
            return None
        return text.decode("utf-8", "surrogatepass")

    def is_current(self, stored: str) -> bool:
        """Whether `stored` can stay as it is. In clear text on purpose: everything can."""
        return self.keys.writes is None or self.is_as_written_now(stored)

    def is_as_written_now(self, stored: str) -> bool:
        if self.keys.writes is None:
            return not stored.startswith(_SEALED)
        return stored.startswith(f"{_SEALED}{self.keys.writes.id}:")


class SessionFields(Place):
    """The fields of one session's hash, between their form in Redis and the clear form the vault reads."""

    __slots__ = ()

    def stored(self, name: str, content: str) -> Tuple[str, str]:
        """The field to write for the clear field `name`."""
        key = self.keys.writes
        if key is None:
            return name, content
        if name.startswith(_VALUE_IN_NAME):
            hidden = key.hidden_name(self.place, name)
            return hidden, self.seal(json.dumps([name, content]), hidden)
        return name, self.seal(content, name)

    def names(self, name: str) -> List[str]:
        """Every field name under which the clear field `name` can stand."""
        return [name, *(key.hidden_name(self.place, name) for key in self.keys.by_id.values())]

    def read(self, fields: Dict[Any, Any]) -> Tuple[Dict[Any, Any], Set[str], Dict[str, str]]:
        """(the clear fields, the stand-ins whose value cannot be decrypted, the fields to encrypt again as stored).

        The last are those in clear text or under an older key, when new values are encrypted.
        """
        clear: Dict[Any, Any] = {}
        unreadable: Set[str] = set()
        outdated: Dict[str, str] = {}
        lost = 0
        for name, content in fields.items():
            if not isinstance(name, str) or not isinstance(content, str):
                clear[name] = content
                continue
            hidden = name[1:2] == "#"
            if not (hidden or name.startswith("t:") or name.startswith(_VALUE_IN_NAME)):
                clear[name] = content  # a counter
                continue
            opened = self.open(content, name)
            if opened is None or (hidden and opened is content):
                lost += 1
                if not hidden:
                    unreadable.add(name[2:])
                continue
            if hidden:
                clear_name, opened = json.loads(opened)
            else:
                clear_name = name
            if self.is_as_written_now(content):
                clear[clear_name] = opened  # also over another form, which is older
            else:
                clear.setdefault(clear_name, opened)
            if not self.is_current(content):
                outdated[name] = content
        if lost:
            warn_unreadable()
        return clear, unreadable, outdated

    def renewed(self, outdated: Dict[str, str]) -> Tuple[Dict[str, str], List[str]]:
        """(the fields to write in place of `outdated`, the field names to delete)."""
        write: Dict[str, str] = {}
        for name, content in outdated.items():
            opened = self.open(content, name)
            if opened is not None:
                clear_name, opened = json.loads(opened) if name[1:2] == "#" else (name, opened)
                new_name, new_content = self.stored(clear_name, opened)
                write.setdefault(new_name, new_content)
        return write, [name for name in outdated if name not in write]


_WARN_EVERY_SECONDS = 60.0
_warned_at = -_WARN_EVERY_SECONDS


def warn_unreadable() -> None:
    """Says, at most once a minute, that stored values cannot be decrypted. No value, key or session id."""
    global _warned_at
    now = time.monotonic()
    if now - _warned_at < _WARN_EVERY_SECONDS:
        return
    _warned_at = now
    logger.warning(
        "Values in Redis cannot be decrypted with the keys in %s, so replies keep the stand-ins of these values. "
        "A key was removed too early, or this process has other keys than the one that stored them.",
        SETTING,
    )
