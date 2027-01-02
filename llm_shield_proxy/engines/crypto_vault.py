"""Stateless Syntheticgraphic Vault Module.

Provides AES-GCM authenticated envelope encryption for in-band masking.
"""

from __future__ import annotations

import base64
import copy
import json
import logging
import os
import re
from typing import Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.core.startup_checks import StartupRefusal
from llm_shield_proxy.engines.reply_urls import MAX_OWN_URL, OwnUrls, ReplyUrls, address_is_host
from llm_shield_proxy.engines.vault import note_value_seen
from llm_shield_proxy.security.key_strength import (
    decode_key_material,
    encryption_key_problem,
    short_key_problem,
    weak_key_refusal,
)

logger = logging.getLogger(__name__)

_DEK: Optional[bytes] = None

def configured_key_source() -> Optional[str]:
    """SHIELD_ENCRYPTION_KEY as the proxy uses it: from HashiCorp Vault when enabled, else settings."""
    key_src = None
    if settings.ENABLE_VAULT_SECRETS:
        from llm_shield_proxy.security.vault_client import vault_provider

        key_src = vault_provider.get_secret("SHIELD_ENCRYPTION_KEY")
    return key_src or settings.SHIELD_ENCRYPTION_KEY


def enforce_encryption_key_policy() -> None:
    """Startup check: refuse a published or one-byte key.

    A key that is only shorter than 32 bytes starts, with one ERROR line on every start.
    Raises StartupRefusal (a RuntimeError) with weak_key_message(). A removed setting still
    set (ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY until 1.9.0) is named in that refusal, or in one
    WARNING line when the key is fine.
    """
    key_src = configured_key_source()
    short = short_key_problem(key_src)
    if short:
        # Starts, as in 1.7.3; STATELESS_CRYPTO still refuses it at first use.
        logger.error(short)
    leftovers = settings.removed_settings_text()
    refusal = weak_key_refusal(key_src, leftovers)
    if refusal:
        raise StartupRefusal(refusal)
    if leftovers:
        logger.warning(leftovers)


def get_crypto_dek() -> bytes:
    """Retrieves or derives the 256-bit AES-GCM encryption key.

    Raises ValueError when no valid key is configured, or when the key is a published
    or trivial one (see encryption_key_problem).
    """
    global _DEK
    if _DEK is not None:
        return _DEK

    key_src = configured_key_source()
    if key_src:
        if encryption_key_problem(key_src):
            raise ValueError("SHIELD_ENCRYPTION_KEY is not usable (see the startup error).")
        key_bytes = decode_key_material(key_src)
        if key_bytes is not None:
            _DEK = key_bytes
            return _DEK

    raise ValueError("Valid 256-bit SHIELD_ENCRYPTION_KEY not found or invalid.")


_AESGCM_INSTANCE = None

def get_aesgcm() -> AESGCM:
    global _AESGCM_INSTANCE
    if _AESGCM_INSTANCE is not None:
        return _AESGCM_INSTANCE
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _AESGCM_INSTANCE = AESGCM(get_crypto_dek())
    return _AESGCM_INSTANCE


def zeroize_crypto_material() -> None:
    """Explicit memory zeroization for FIPS 140-3 KAT memory-dump protections."""
    global _AESGCM_INSTANCE, _DEK
    _AESGCM_INSTANCE = None
    _DEK = None


# Token format version. v2 tokens are bound to the minting principal through the
# AES-GCM associated data. v1 tokens carried no binding (any key holder could decrypt
# any tenant's token), so they no longer match TOKEN_REGEX and are never decrypted.
TOKEN_PREFIX = "[ENC_v2_"  # nosec B105 - token format marker, not a secret
_AAD_LABEL = b"llm-shield/enc_v2"


def token_context(virtual_key_id: str, session_id: Optional[str]) -> bytes:
    """The associated data a token is bound to: (virtual key id, session).

    Length-prefixed so no (vkid, session) pair can collide with another.
    """
    parts = [_AAD_LABEL, virtual_key_id.encode("utf-8"), (session_id or "").encode("utf-8")]
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)


def encrypt_to_token(raw_pii: str, context: bytes, cipher: Optional[AESGCM] = None) -> str:
    """Encrypts a string to a Base64URL token bound to `context` (see token_context).

    `cipher` replaces the one made from SHIELD_ENCRYPTION_KEY.

    WARNING: This uses a 96-bit random nonce (os.urandom(12)) under AES-GCM.
    To prevent birthday bound collisions, the SHIELD_ENCRYPTION_KEY MUST be
    rotated before 2^32 encryption operations.
    """
    nonce = os.urandom(12)
    aesgcm = cipher or get_aesgcm()
    ciphertext = aesgcm.encrypt(nonce, raw_pii.encode("utf-8"), context)
    # Payload is nonce + ciphertext (which includes the 16-byte tag at the end)
    payload = nonce + ciphertext
    b64_payload = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    return f"{TOKEN_PREFIX}{b64_payload}]"


def decrypt_from_token(token: str, context: bytes, cipher: Optional[AESGCM] = None) -> str:
    """Decrypts a token minted for `context`. Returns the token unchanged on any failure,
    including a token minted for a different virtual key or session."""
    if not token.startswith(TOKEN_PREFIX) or not token.endswith("]"):
        return token

    b64_payload = token[len(TOKEN_PREFIX):-1]
    # Re-pad base64
    padding_needed = len(b64_payload) % 4
    if padding_needed:
        b64_payload += "=" * (4 - padding_needed)

    try:
        payload = base64.urlsafe_b64decode(b64_payload)
        if len(payload) < 28:  # 12 byte nonce + 16 byte tag
            return token

        nonce = payload[:12]
        ciphertext = payload[12:]
        aesgcm = cipher or get_aesgcm()

        decrypted = aesgcm.decrypt(nonce, ciphertext, context)
        return decrypted.decode("utf-8")
    except Exception:
        # Invalid tag (tampered, or another principal's token), corrupted base64, etc.
        return token


class StatelessCryptoVault:
    """Duck-types Vault to provide stateless synthetic integration.

    Tokens are bound to (virtual_key_id, session_id): a token decrypts only for the
    principal and session that minted it. Without a virtual_key_id the vault gets a
    random context and a random key of its own, so its tokens decrypt only on this instance
    and need no SHIELD_ENCRYPTION_KEY (used by ext_proc, which has no principal: one vault
    per stream).
    """

    # Strict Base64URL extraction regex
    TOKEN_REGEX = re.compile(r"\[ENC_v2_[A-Za-z0-9\-_=]+\]")

    def __init__(self, virtual_key_id: Optional[str] = None, session_id: Optional[str] = None) -> None:
        self._cipher: Optional[AESGCM] = None  # None: from SHIELD_ENCRYPTION_KEY
        if virtual_key_id is None:
            self._cipher = AESGCM(AESGCM.generate_key(bit_length=256))
            self._context = token_context("ephemeral:" + os.urandom(16).hex(), None)
        else:
            self._context = token_context(virtual_key_id, session_id)
        # Provide type_counters attribute to satisfy AuditLogger
        self.type_counters: dict[str, int] = {}
        self._one_way: dict[str, str] = {}
        self.own_urls = OwnUrls()
        # Whether the text this restores is JSON text, as in a body Envoy hands over.
        self.json_text = False
        self.tool_input = False  # as `Vault.tool_input`
        self.sent_url = ""  # as `Vault.sent_url`
        # Set by the Envoy listener: tool-call arguments of a stream are restored too, with each
        # value escaped for the JSON string it stands in (see `for_json`).
        self.restores_arguments = False
        self._escapes = False

    def get_or_create_token(self, original_val: str, entity_type: str) -> str:
        """Encrypts the original value to a token."""
        self.type_counters[entity_type] = self.type_counters.get(entity_type, 0) + 1
        note_value_seen(original_val, entity_type)
        return encrypt_to_token(original_val, self._context, self._cipher)

    def get_or_create_one_way_token(self, original_val: str, entity_type: str) -> str:
        """A tag the reply cannot restore. An encrypted token would decrypt itself."""
        token = self._one_way.get(original_val)
        if token is None:
            self.type_counters[entity_type] = self.type_counters.get(entity_type, 0) + 1
            note_value_seen(original_val, entity_type)
            token = f"[{entity_type}_REDACTED_{len(self._one_way) + 1}]"
            self._one_way[original_val] = token
        return token

    def for_json(self, json_text: bool) -> "StatelessCryptoVault":
        """This vault for text inside a JSON string."""
        view = copy.copy(self)
        view.json_text, view._escapes = json_text, True
        return view

    def own_urls_changed(self, new: list[str], dropped: list[str]) -> None:
        """Nothing to store: this vault lives as long as its request."""

    def rehydrate(self, text: str, retention_length: int = 0) -> str:
        """Rehydrates by finding and decrypting tokens.

        Regex Safety: strictly matches r'\\[ENC_v2_[A-Za-z0-9\\-_=]+\\]'.
        Respects retention boundary if provided.
        """
        restored, consumed = self.restore_prefix(text, retention_length, preceding=self.sent_url)
        return restored + text[consumed:]

    def stand_ins_in(self, text: str) -> list[Tuple[int, int]]:
        """The (start, end) of each token in `text` that decrypts for this caller, in order."""
        return [
            token.span()
            for token in self.TOKEN_REGEX.finditer(text)
            if decrypt_from_token(token[0], self._context, self._cipher) != token[0]
        ]

    def restore_prefix(
        self,
        text: str,
        retention_length: int = 0,
        max_output_bytes: Optional[int] = None,
        preceding: str = "",
        more: bool = False,
    ) -> Tuple[str, int]:
        """As `Vault.restore_prefix`. No byte ceiling: a token is longer than its value."""
        text = preceding + text
        stop = max(len(text) - max(retention_length, 0), len(preceding))
        urls = ReplyUrls(text, self.json_text)
        pieces: list[str] = []
        last = len(preceding)
        for token in self.TOKEN_REGEX.finditer(text, last):
            url = urls.around(token.start())
            in_code = url and (self.json_text or self.tool_input) and self.own_urls.in_source_code(text, urls, url[0], *token.span())
            url = None if in_code else url
            value = decrypt_from_token(token[0], self._context, self._cipher)
            address, host = "", None
            if url:
                address = text[url[0] : min(url[1], url[0] + MAX_OWN_URL + 1)]
                host = address_is_host(text, url, token.span(), value)
            waits = url and more and url[1] == len(text) and (host is None or self.own_urls.may_hold(address, token.end() - url[0]))
            if token.end() > stop or waits or (in_code is None and url and more):
                stop = min(stop, token.start())
                break
            if not url or host is not False or self.own_urls.holds(address, token.end() - url[0]):
                pieces += text[last : token.start()], json.dumps(value, ensure_ascii=False)[1:-1] if self._escapes else value
                last = token.end()
        pieces.append(text[last:stop])
        return "".join(pieces), stop - len(preceding)
