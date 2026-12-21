"""Edge-Level Agent Identity Enforcer Middleware.

Extracts and cryptographically validates DPoP proofs and Workload Identity (JWT) tokens.
Maps identities in O(1) time and enforces per-tenant or global ingress barriers.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import threading
import time
from collections import defaultdict
from typing import Any, Dict, Optional

import jwt
from cachetools import TTLCache
from fastapi import HTTPException, Request
from jwt.utils import base64url_encode

from llm_shield_proxy.core.config import agent_identity_ctx, settings

logger = logging.getLogger(__name__)

# Global state for coalescing fetches
_jwks_clients: Dict[str, jwt.PyJWKClient] = {}
_jwks_locks: Dict[str, threading.Lock] = defaultdict(threading.Lock)

# DPoP freshness: a proof is accepted while iat is within [now - MAX_AGE - SKEW, now + SKEW].
_DPOP_MAX_AGE_SECONDS = 300
_DPOP_CLOCK_SKEW_SECONDS = 60

# RFC 9449 SS11.1 replay cache: each (jkt, jti) pair may be consumed exactly once
# within a DPoP proof's freshness window. An entry is inserted no earlier than
# iat - SKEW and the proof stays acceptable until iat + MAX_AGE + SKEW, so the TTL
# must cover MAX_AGE + 2*SKEW. A shorter TTL (it was 300s) let a consumed proof be
# replayed after the entry expired but before the proof went stale.
_DPOP_REPLAY_CACHE_TTL_SECONDS = _DPOP_MAX_AGE_SECONDS + 2 * _DPOP_CLOCK_SKEW_SECONDS
_dpop_replay_cache: TTLCache = TTLCache(maxsize=100_000, ttl=_DPOP_REPLAY_CACHE_TTL_SECONDS)
_dpop_replay_lock = asyncio.Lock()


class DPoPReplayError(Exception):
    """Raised when a DPoP proof's (jkt, jti) pair has already been consumed."""


class _Rejected(jwt.InvalidTokenError):
    """A rejection raised by this module. ``reason`` is a fixed string, safe to log."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# Known PyJWT exception classes mapped to fixed reasons, most specific first. The
# exception message is never logged: it can hold the JWKS URL, a token fragment or a
# claim value. The operator gets the stage, a fixed reason and the exception type.
_REASONS: tuple[tuple[type, str, str], ...] = (
    (jwt.ExpiredSignatureError, "access token expired", "DPoP proof expired"),
    (jwt.InvalidSignatureError, "access token signature invalid", "DPoP proof signature invalid"),
    (jwt.MissingRequiredClaimError, "required claim missing", "required claim missing"),
    (jwt.InvalidAudienceError, "audience not allowed", "audience not allowed"),
    (jwt.InvalidIssuerError, "issuer not allowed", "issuer not allowed"),
    (jwt.ImmatureSignatureError, "token not yet valid", "DPoP proof not yet valid"),
    (jwt.InvalidAlgorithmError, "algorithm not allowed", "algorithm not allowed"),
    (jwt.DecodeError, "token malformed", "DPoP proof malformed"),
    (jwt.PyJWKClientConnectionError, "JWKS fetch failed", "JWKS fetch failed"),
    (jwt.PyJWKSetError, "JWKS invalid", "JWKS invalid"),
    (jwt.InvalidKeyError, "signing key invalid", "DPoP key invalid"),
    (jwt.InvalidIssuedAtError, "issued-at invalid", "issued-at invalid"),
    (jwt.PyJWKClientError, "signing key lookup failed", "signing key lookup failed"),
    (jwt.PyJWKError, "DPoP key invalid", "DPoP key invalid"),
    (jwt.InvalidTokenError, "token invalid", "DPoP proof invalid"),
)


def _failure_reason(exc: BaseException, stage: str) -> str:
    """Return a fixed reason for ``exc``. Never includes the exception message."""
    if isinstance(exc, _Rejected):
        return exc.reason
    for cls, access_reason, dpop_reason in _REASONS:
        if isinstance(exc, cls):
            return dpop_reason if stage == "dpop" else access_reason
    return "unexpected error"




def _as_str_list(value: Any) -> list[str]:
    """Normalize an issuer or audience setting, or an ``aud`` claim, to a list of strings.

    One string is a list of one, so membership is always equality with a whole entry.
    """
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set, frozenset)):
        return [v for v in value if isinstance(v, str) and v]
    return []


# "off" asks for no token. "lenient" checks the token, the proof, the key binding and replay,
# and only logs a method (htm) or URL (htu) mismatch. "strict" refuses those too.
_ENFORCER_MODES = ("off", "lenient", "strict")

# (policy label, value) pairs already reported, so a bad mode is one line, not one per request.
_reported_modes: set[tuple[str, str]] = set()
_MAX_REPORTED_MODES = 1000


def _enforcer_mode(value: Any, policy_label: str) -> str:
    """The mode to enforce for a configured value. An unknown value gets the strictest mode."""
    # Old boolean form, also what YAML makes of an unquoted off or on.
    if value is True:
        return "strict"
    if value is False:
        return "off"
    if isinstance(value, str) and value in _ENFORCER_MODES:
        return value
    seen = (policy_label, repr(value)[:64])
    if seen not in _reported_modes and len(_reported_modes) < _MAX_REPORTED_MODES:
        _reported_modes.add(seen)
        logger.error(
            "agent_identity_enforcer is not one of off, lenient, strict (policy=%s). "
            "The strict checks apply. Fix the value in the policies file.",
            policy_label,
        )
    return "strict"


def _get_jwk_thumbprint(jwk_dict: dict) -> str:
    kty = jwk_dict.get("kty")
    if kty == "RSA":
        req = {"e": jwk_dict["e"], "kty": "RSA", "n": jwk_dict["n"]}
    elif kty == "EC":
        req = {"crv": jwk_dict["crv"], "kty": "EC", "x": jwk_dict["x"], "y": jwk_dict["y"]}
    elif kty == "oct":
        req = {"k": jwk_dict["k"], "kty": "oct"}
    else:
        req = {k: jwk_dict[k] for k in sorted(jwk_dict.keys()) if k not in ["use", "key_ops", "alg", "kid", "x5u", "x5c", "x5t", "x5t#S256"]}
    json_str = json.dumps(req, separators=(",", ":"), sort_keys=True)
    return base64url_encode(hashlib.sha256(json_str.encode("utf-8")).digest()).decode("utf-8")

async def _get_signing_key(issuer: str, token: str):
    def _fetch():
        with _jwks_locks[issuer]:
            if issuer not in _jwks_clients:
                jwks_url = f"{issuer.rstrip('/')}/.well-known/jwks.json"
                _jwks_clients[issuer] = jwt.PyJWKClient(jwks_url, cache_jwk_set=True, lifespan=3600)
            return _jwks_clients[issuer].get_signing_key_from_jwt(token)
    return await asyncio.to_thread(_fetch)

async def verify_agent_identity(request: Request, tenant_policy: Optional[Dict[str, Any]] = None) -> None:
    """FastAPI Dependency for Agent Identity Enforcement.

    1. Checks if enforcement is globally enabled or per-tenant enabled.
    2. Validates DPoP and Workload Identity JWTs.
    3. Drops connection (401) immediately if invalid.
    4. Injects agent_identity_claim into request.state.
    """
    # Check tenant policy first, fallback to global setting
    if tenant_policy and "agent_identity_enforcer" in tenant_policy:
        configured_mode = tenant_policy["agent_identity_enforcer"]
    else:
        configured_mode = settings.AGENT_IDENTITY_ENFORCER
    # The label is "default_role", "global_env" or the key's fingerprint, never the key.
    enforce_identity = _enforcer_mode(configured_mode, getattr(request.state, "applied_role_name", "unnamed"))

    if enforce_identity == "off":
        request.state.agent_identity_claim = None
        return

    # Extract Workload Identity Token
    auth_header = request.headers.get("Authorization")
    dpop_header = request.headers.get("DPoP")

    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid Authorization header. Agent Identity Enforcer active."
        )

    if not dpop_header:
        raise HTTPException(
            status_code=401,
            detail="Missing DPoP proof. Agent Identity Enforcer active."
        )

    token = auth_header[7:].strip()
    stage = "access_token"

    try:
        # Step 1: Decode unverified headers to find the issuer
        unverified_claims = jwt.decode(token, options={"verify_signature": False})

        issuer = unverified_claims.get("iss")
        if not issuer:
            raise _Rejected("issuer claim missing")

        # Strict Default-Closed Allowlist: the claim must equal a configured issuer. From
        # here on ``issuer`` is the configured entry, which also decides the JWKS URL.
        allowed_issuers = _as_str_list(
            tenant_policy.get("allowed_issuers") if tenant_policy else settings.ALLOWED_ISSUERS
        )
        issuer = next((entry for entry in allowed_issuers if entry == issuer), None)
        if issuer is None:
            raise _Rejected("issuer not allowed")

        # Audience binding is mandatory: a role without its own list inherits the global
        # ALLOWED_AUDIENCES, and an empty effective list fails closed like the issuer
        # allowlist. Otherwise a trusted issuer's token minted for another service passes.
        role_audiences = tenant_policy.get("allowed_audiences") if tenant_policy else None
        allowed_audiences = _as_str_list(role_audiences) or _as_str_list(settings.ALLOWED_AUDIENCES)
        if not allowed_audiences:
            raise _Rejected("no allowed audiences configured")

        # Finding 1: Check audience before fetching JWKS over network
        if not any(aud in allowed_audiences for aud in _as_str_list(unverified_claims.get("aud"))):
            raise _Rejected("audience not allowed")

        # Step 2: Fetch JWKS (cached) and get signing key non-blockingly
        signing_key = await _get_signing_key(issuer, token)

        # Step 3: Verify the token signature and claims
        options_dict = {
            "verify_exp": True,
            "verify_aud": True,
            "verify_iss": True,
            "require": ["exp", "iss", "aud"],
        }

        # Finding 2: Offload CPU-bound PyJWT signature verification to avoid loop starvation
        decoded_token = await asyncio.to_thread(
            jwt.decode,
            token,
            signing_key.key,
            algorithms=["RS256", "ES256", "PS256"],
            audience=allowed_audiences,
            issuer=issuer,
            options=options_dict  # type: ignore
        )

        # Step 4: Validate DPoP signature and claims (RFC 9449)
        stage = "dpop"
        dpop_unverified_header = jwt.get_unverified_header(dpop_header)
        jwk_dict = dpop_unverified_header.get("jwk")
        if not jwk_dict:
            raise _Rejected("DPoP header has no jwk")

        dpop_jwk = jwt.PyJWK(jwk_dict)
        actual_jkt = _get_jwk_thumbprint(jwk_dict)

        # Offload DPoP signature verification as well
        dpop_claims = await asyncio.to_thread(
            jwt.decode,
            dpop_header,
            dpop_jwk.key,
            algorithms=["RS256", "ES256", "PS256"],
            options={"verify_exp": True, "leeway": 60}  # type: ignore
        )

        # DPoP Expiry and Freshness with clock skew (60 seconds leeway)
        iat = dpop_claims.get("iat")
        if not iat:
            raise _Rejected("DPoP proof has no iat")

        now = time.time()
        if iat > now + _DPOP_CLOCK_SKEW_SECONDS:
            raise _Rejected("DPoP proof iat in the future")
        if now - iat > _DPOP_MAX_AGE_SECONDS + _DPOP_CLOCK_SKEW_SECONDS:
            raise _Rejected("DPoP proof expired")

        # RFC 9449 SS11.1: reject replayed proofs. A cryptographically valid, fresh
        # DPoP proof is still rejected if this exact (jkt, jti) pair was already
        # consumed -- this is what actually stops a captured proof from being reused
        # by an eavesdropper for the rest of its freshness window.
        jti = dpop_claims.get("jti")
        if not jti:
            raise _Rejected("DPoP proof has no jti")

        replay_key = f"{actual_jkt}:{jti}"
        async with _dpop_replay_lock:
            if replay_key in _dpop_replay_cache:
                raise DPoPReplayError(replay_key)
            _dpop_replay_cache[replay_key] = True

        # Finding 3: 3-Tier Replay validation (Strict vs Lenient vs None)
        # With PUBLIC_BASE_URL set, htu is bound to the operator's canonical origin
        # rather than to a URL whose host comes from the client's Host header.
        public_base_url = (settings.PUBLIC_BASE_URL or "").strip()
        if public_base_url:
            expected_htu = public_base_url.rstrip("/") + request.url.path
        else:
            expected_htu = str(request.url.replace(query=""))
        is_dpop_valid = True
        dpop_error_msg = ""

        if dpop_claims.get("htm") != request.method:
            is_dpop_valid = False
            dpop_error_msg = "DPoP htm mismatch"
        elif dpop_claims.get("htu") != expected_htu:
            is_dpop_valid = False
            dpop_error_msg = "DPoP htu mismatch"

        if not is_dpop_valid:
            if enforce_identity != "lenient":
                raise _Rejected(dpop_error_msg)
            logger.warning("DPoP Validation Warning (lenient mode): reason=%s", dpop_error_msg)
            # For prometheus metric and admin review telemetry (and tests)
            request.state.dpop_warning = dpop_error_msg

        # Ensure the DPoP token's thumbprint matches the access token's 'cnf' (Confirmation) claim
        cnf = decoded_token.get("cnf", {})
        expected_jkt = cnf.get("jkt")
        if not expected_jkt:
            raise _Rejected("access token has no cnf.jkt")

        if actual_jkt != expected_jkt:
            raise _Rejected("DPoP jkt thumbprint mismatch")

        # O(1) Identity Mapping and injection
        identity_claim = decoded_token.get("sub", "unknown_agent")
        request.state.agent_identity_claim = identity_claim
        agent_identity_ctx.set(identity_claim)

    except DPoPReplayError:
        logger.warning("Agent Identity Enforcer blocked request: DPoP proof replayed")
        raise HTTPException(status_code=401, detail="DPoP proof replayed")
    except Exception as e:
        # Type and a fixed reason only: str(e) can hold the JWKS URL, a token or a claim value.
        logger.warning(
            "Agent Identity Enforcer blocked request: stage=%s reason=%s error_type=%s",
            stage,
            _failure_reason(e, stage),
            type(e).__name__,
        )
        raise HTTPException(
            status_code=401,
            detail="Cryptographic verification failed. Invalid identity proof."
        )
