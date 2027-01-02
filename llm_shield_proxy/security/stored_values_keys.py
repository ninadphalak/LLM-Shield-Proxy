"""The keys of STORED_VALUES_ENCRYPTION_KEYS. No import of the settings, so config can check the setting with it.

What they encrypt, and how the list works, is in engines/stored_values.py.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import TYPE_CHECKING, Dict, List, NamedTuple, Optional

from llm_shield_proxy.security.key_strength import KEY_GENERATION_COMMAND, decode_key_material, encryption_key_problem

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# In the first place of the list: new values are stored in clear text.
IN_CLEAR = "none"


def _derived(key: bytes, purpose: str) -> bytes:
    return hmac.new(key, purpose.encode("utf-8", "surrogatepass"), hashlib.sha256).digest()


class Key:
    """One key of the operator. It is never used itself, so it can be the key of another setting too."""

    __slots__ = ("id", "_contents", "_names", "_material")

    def __init__(self, material: bytes) -> None:
        self._material = material
        self.id = _derived(material, "llm-shield/stored-values/v1/id").hex()[:8]
        self._contents = _derived(material, "llm-shield/stored-values/v1/contents")
        self._names = _derived(material, "llm-shield/stored-values/v1/names")

    def cipher(self, place: str) -> AESGCM:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return AESGCM(_derived(self._contents, place))

    def hidden_name(self, place: str, name: str) -> str:
        """The field name to write for `name` ("k:<value>"): its kind and a hash that needs the key."""
        return f"{name[0]}#{_derived(self._names, f'{place}{chr(0)}{name}').hex()[:32]}"

    def secret_for(self, purpose: str) -> bytes:
        return _derived(self._material, f"llm-shield/{purpose}")


class Keys(NamedTuple):
    writes: Optional[Key]  # None: new values are stored in clear text
    by_id: Dict[str, Key]


NO_KEYS = Keys(None, {})


def parse(value: Optional[str]) -> Keys:
    """The keys of the setting. Raises ValueError, whose text names an entry by its number and never quotes it."""
    entries = [entry.strip() for entry in (value or "").split(",") if entry.strip()]
    if not entries:
        if value and value.strip():
            raise ValueError("it has commas and no key. Remove it, or give a key")
        return NO_KEYS
    in_clear = entries[0].lower() == IN_CLEAR
    keys: List[Key] = []
    for number, entry in enumerate(entries, start=1):
        if number == 1 and in_clear:
            continue
        material = decode_key_material(entry)
        problem = encryption_key_problem(entry) or (None if material else "is not a 256-bit key in hex or base64")
        if problem or material is None:
            raise ValueError(
                f"entry number {number} {problem}. Give 256-bit keys separated by commas, the one that encrypts first. "
                f"Generate one with: {KEY_GENERATION_COMMAND}"
            )
        keys.append(Key(material))
    return Keys(None if in_clear else keys[0], {key.id: key for key in keys})
