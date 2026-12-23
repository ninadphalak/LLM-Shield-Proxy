"""Whether a SHIELD_ENCRYPTION_KEY is safe to use. No project imports, so config can use it."""

from __future__ import annotations

import base64
from typing import Optional

# The command every refusal and example points to. 32 random bytes, hex encoded.
KEY_GENERATION_COMMAND = 'python -c "import secrets; print(secrets.token_hex(32))"'

# Keys published in this repository, in examples, docs or test fixtures. Compared after
# decoding, so the same bytes in another encoding are caught too. Keys made of one
# repeated byte (the all-zero key `.env.example` shipped up to 1.7.3, `"00" * 32`, its
# base64 form) are refused by rule and need no entry here.
_PUBLISHED_EXAMPLE_KEYS = frozenset(
    {
        b"0123456789abcdef0123456789abcdef",
        b"abcdef0123456789abcdef0123456789",
    }
)

# Fewest bytes of key material accepted. A key that decodes to 32 bytes (hex or base64)
# is measured decoded; any other string is used as-is (HMAC key, synthetic seeds), so it
# is measured as UTF-8.
MIN_KEY_BYTES = 32


def decode_key_material(key_src: str) -> Optional[bytes]:
    """The 32 bytes a base64 or hex key decodes to, or None for any other string."""
    try:
        key_bytes = base64.b64decode(key_src)
        if len(key_bytes) == 32:
            return key_bytes
    except Exception:  # nosec B110 noqa: S110
        pass
    try:
        key_bytes = bytes.fromhex(key_src)
        if len(key_bytes) == 32:
            return key_bytes
    except Exception:  # nosec B110 noqa: S110
        pass
    return None


def encryption_key_problem(key_src: Optional[str]) -> Optional[str]:
    """Why `key_src` must never be used as SHIELD_ENCRYPTION_KEY, or None.

    Refused: one repeated byte, and keys published in this repository. A key that is only
    short is not refused here (see short_key_problem). The reason never contains the key.
    An unset key is not a problem: features that need a key refuse on their own.
    """
    if not key_src:
        return None
    decoded = decode_key_material(key_src)
    material = decoded if decoded is not None else key_src.encode("utf-8")
    if len(set(material)) <= 1:
        return "is one byte repeated"
    if material in _PUBLISHED_EXAMPLE_KEYS or key_src.strip().encode("utf-8") in _PUBLISHED_EXAMPLE_KEYS:
        return "is an example key published in the LLM-Shield-Proxy repository"
    return None


def short_key_problem(key_src: Optional[str]) -> Optional[str]:
    """The startup error line for a key shorter than MIN_KEY_BYTES, or None.

    Such a key starts the proxy, as it did in 1.7.3. It never worked for STATELESS_CRYPTO
    (that needs 32 bytes, hex or base64), and it is too weak for the uses it does serve.
    """
    if not key_src or encryption_key_problem(key_src):
        return None
    decoded = decode_key_material(key_src)
    material = decoded if decoded is not None else key_src.encode("utf-8")
    if len(material) >= MIN_KEY_BYTES:
        return None
    return (
        f"SHIELD_ENCRYPTION_KEY is shorter than {MIN_KEY_BYTES} bytes. It is too weak to sign "
        "stream digest receipts and to seed synthetic stand-ins and loop-breaker digests, "
        "and STATELESS_CRYPTO refuses it. Generate a key with: "
        f"{KEY_GENERATION_COMMAND} and set it on every replica."
    )


def weak_key_message(reason: str) -> str:
    """The text an operator sees when the configured key is refused."""
    return (
        f"SHIELD_ENCRYPTION_KEY {reason}, so anyone could read the values it protects. "
        f"Generate a key with: {KEY_GENERATION_COMMAND} and set SHIELD_ENCRYPTION_KEY to "
        "its output on every replica at once. Tokens made with the old key stop decrypting."
    )


def weak_key_refusal(key_src: Optional[str], leftovers: str) -> str:
    """The start-up refusal line for a key that must never be used, or "".

    ``leftovers`` names the removed settings that are still set."""
    reason = encryption_key_problem(key_src)
    return f"{weak_key_message(reason)} {leftovers}".rstrip() if reason else ""
