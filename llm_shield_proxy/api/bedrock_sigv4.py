"""AWS Signature Version 4 for Amazon Bedrock (BEDROCK_AUTH=sigv4).

With BEDROCK_AUTH=sigv4 the proxy signs a request bound for a Bedrock runtime host with the
AWS credentials it runs under, found the way the AWS SDKs find them: environment variables,
a shared profile, the ECS task role, the EKS pod role (IRSA or EKS Pod Identity), or the EC2
instance role. No long-lived provider key is configured, and none is added to the request.

The request is signed as it goes on the wire: after the scan and redaction, after the canary,
the adapter and the stream options have changed the body, and again on every retry, each with
a fresh date. Signing anything earlier would sign a body the provider never receives.

Only a request the proxy supplies the credential for is signed (a virtual key, or
OVERRIDE_CLIENT_AUTH), only over https, and only to a Bedrock runtime host the operator
configured (UPSTREAM_BASE_URL or FALLBACK_BASE_URL). A host a client picks with
X-Upstream-Base-Url or X-Shield-Fallback-Url is never signed for.

The signature covers `host`, `content-type`, `x-amz-date`, `x-amz-security-token` and the
other `x-amz-` and `x-amzn-` headers (such as Bedrock's guardrail headers), the method, the
path, the query and a SHA-256 of the body. Any key header and any `x-amz-date`,
`x-amz-security-token` or `x-amz-content-sha256` the client sent is removed first.

botocore does the credential lookup, the refresh before expiry and the signing. It is
imported only when signing is on, so a deployment that never signs does not need it.
botocore logs the canonical request at DEBUG, and that text holds the session token; its
`botocore.auth` records are dropped, as the hpack ones are (see hpack_log_guard).
"""

from __future__ import annotations

import asyncio
import collections
import logging
import re
import threading
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import quote, unquote, urlparse

import httpx

from llm_shield_proxy.core.config import settings

SERVICE = "bedrock"

# bedrock-runtime.<region>.amazonaws.com, its FIPS name, an interface VPC endpoint
# (vpce-<id>.bedrock-runtime.<region>.vpce.amazonaws.com) and the China partition (.cn).
_BEDROCK_RUNTIME_HOST = re.compile(
    r"^(?:vpce-[a-z0-9-]+\.)?bedrock-runtime(?:-fips)?\.([a-z0-9-]+)\.(?:vpce\.)?amazonaws\.com(?:\.cn)?$"
)

# Every header a credential can travel in: removed before signing, so neither the client's
# virtual key nor a client's own AWS signature parts reach Bedrock beside the proxy's.
_REMOVED_BEFORE_SIGNING = (
    "authorization",
    "x-api-key",
    "x-goog-api-key",
    "api-key",
    "x-amz-date",
    "x-amz-security-token",
    "x-amz-content-sha256",
)
# botocore leaves these out of the signature too; a hop may add or change them.
_NEVER_SIGNED = ("x-amzn-trace-id", "user-agent", "expect")

MISSING_BOTOCORE = (
    "BEDROCK_AUTH=sigv4 needs botocore, which is not installed. Install it with "
    "`pip install \"llm-shield-proxy[aws]\"` (the container image has it), or set BEDROCK_AUTH=api_key."
)
NO_CREDENTIALS = (
    "The proxy found no AWS credentials to sign the Bedrock request (BEDROCK_AUTH=sigv4). "
    "Give the proxy a role: the ECS task role, the EKS pod role, or the instance role."
)
REFRESH_FAILED = "The proxy could not refresh its AWS credentials to sign the Bedrock request (BEDROCK_AUTH=sigv4)."


class SigningUnavailable(httpx.RequestError):
    """The request could not be signed, so it was not sent.

    An httpx.RequestError, so the request path treats it as an attempt that got no reply:
    retried under MAX_RETRIES, failed over, and answered with HTTP 503. `client_message` is
    what the client is told; it never holds a credential.
    """

    def __init__(self, client_message: str, request: Optional[httpx.Request] = None) -> None:
        super().__init__(client_message, request=request)
        self.client_message = client_message


class _DropAll(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
        return False


_DROP_ALL = _DropAll()


def silence_signing_logs() -> None:
    """Drop the records of botocore's signer: its DEBUG canonical request holds the session token."""
    lg = logging.getLogger("botocore.auth")
    if _DROP_ALL not in lg.filters:
        lg.addFilter(_DROP_ALL)


silence_signing_logs()


def enabled() -> bool:
    return getattr(settings, "BEDROCK_AUTH", "api_key") == "sigv4"


def bedrock_region(host: Optional[str]) -> Optional[str]:
    """The region in a Bedrock runtime host name, or None when `host` is not one."""
    name = (host or "").strip().lower().rstrip(".")
    if ":" in name:
        name = name.rsplit(":", 1)[0]
    match = _BEDROCK_RUNTIME_HOST.match(name)
    return match.group(1) if match else None


def _bare(host: Optional[str]) -> str:
    return (host or "").strip().lower().rstrip(".")


def _operator_hosts() -> Tuple[str, ...]:
    hosts = [urlparse(settings.UPSTREAM_BASE_URL or "").hostname]
    if settings.FALLBACK_BASE_URL:
        hosts.append(urlparse(settings.FALLBACK_BASE_URL).hostname)
    return tuple(_bare(h) for h in hosts if h)


def signs_for(host: Optional[str], scheme: Optional[str]) -> bool:
    """True when a request to `host` over `scheme` is signed instead of carrying a key.

    BEDROCK_AUTH is sigv4, the scheme is https, the host is a Bedrock runtime host, and it is
    the host of UPSTREAM_BASE_URL or FALLBACK_BASE_URL.
    """
    if not enabled() or (scheme or "").lower() != "https":
        return False
    name = _bare(host)
    if ":" in name:
        name = name.rsplit(":", 1)[0]
    return bedrock_region(name) is not None and name in _operator_hosts()


def _request_host(request: httpx.Request) -> str:
    """The Host the request carries on the wire. An IP-pinned URL keeps the name in `host`."""
    return request.headers.get("host") or request.url.netloc.decode("ascii")


def should_sign(request: httpx.Request) -> bool:
    """`signs_for`, read from a built request (a failover may have changed its host)."""
    return signs_for(_request_host(request), request.url.scheme)


# --- Credentials ------------------------------------------------------------------------
#
# Resolved once, in a worker thread (the lookup can call the ECS or EKS credential endpoint,
# STS or the instance metadata service). After that a request reads the cached credentials
# without blocking; only when they are due for a refresh does it go to a thread again.

_lock = threading.Lock()
_credentials: Any = None
# After a lookup that found no credentials, the next one waits this long: the lookup can sit
# in the instance metadata and container endpoint timeouts, and every retry would repeat it.
_NO_CREDENTIALS_RETRY_SECONDS = 30.0
_no_credentials_until = 0.0
# The last sets handed out, newest last: read by secrets_in_use without touching botocore's
# properties, which would refresh (and so block) on the event loop. More than one, because a
# request signed just before a refresh can still be answered after it, with the older token.
_RECENT_SETS = 4
_recent_frozen: "collections.deque[Any]" = collections.deque(maxlen=_RECENT_SETS)


def _resolve() -> Any:
    global _credentials, _no_credentials_until
    with _lock:
        if _credentials is None:
            if time.monotonic() < _no_credentials_until:
                raise SigningUnavailable(NO_CREDENTIALS)
            try:
                import botocore.session
            except ImportError:
                raise SigningUnavailable(MISSING_BOTOCORE) from None
            found = botocore.session.get_session().get_credentials()
            if found is None:
                _no_credentials_until = time.monotonic() + _NO_CREDENTIALS_RETRY_SECONDS
                raise SigningUnavailable(NO_CREDENTIALS)
            _credentials = found
        try:
            frozen = _credentials.get_frozen_credentials()
        except SigningUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001  # botocore's refresh errors; never their text
            raise SigningUnavailable(REFRESH_FAILED) from exc
        if not frozen.access_key or not frozen.secret_key:
            raise SigningUnavailable(NO_CREDENTIALS)
        return frozen


def _due_for_refresh(credentials: Any) -> bool:
    check = getattr(credentials, "refresh_needed", None)
    return bool(check()) if callable(check) else False


async def frozen_credentials() -> Any:
    """The current access key, secret key and session token, as one consistent set."""
    credentials = _credentials
    if credentials is not None and not _due_for_refresh(credentials):
        frozen = credentials.get_frozen_credentials()
    else:
        frozen = await asyncio.to_thread(_resolve)
    if not any(_same_set(frozen, seen) for seen in _recent_frozen):
        _recent_frozen.append(frozen)
    return frozen


def _same_set(a: Any, b: Any) -> bool:
    return (getattr(a, "access_key", None), getattr(a, "token", None)) == (
        getattr(b, "access_key", None), getattr(b, "token", None))


def secrets_in_use() -> Tuple[str, ...]:
    """The session tokens and access keys of the last credential sets, to scrub from error text.

    Not only the newest: a request signed before a refresh can be answered after it, and its
    error text then holds the older token.
    """
    values = []
    for frozen in reversed(_recent_frozen):
        for value in (getattr(frozen, "token", None), getattr(frozen, "access_key", None)):
            if isinstance(value, str) and value and value not in values:
                values.append(value)
    return tuple(values)


def reset() -> None:
    """Forget the resolved credentials (tests, and a process that changed its role)."""
    global _credentials, _no_credentials_until
    with _lock:
        _credentials = None
        _recent_frozen.clear()
        _no_credentials_until = 0.0


# --- Signing ----------------------------------------------------------------------------


def wire_path(raw_path: str) -> str:
    """`raw_path` (path and query) with each path segment percent-encoded as the AWS SDKs send it.

    A Bedrock model ID holds a `:` (`...-v2:0`). The SDKs send it as `%3A`, and AWS signs the
    path with each segment encoded again (`%253A`). A request that sends a bare `:` and signs
    `%3A` fails with SignatureDoesNotMatch, so the path is rewritten before it is signed and sent.
    """
    path, sep, query = raw_path.partition("?")
    segments = (quote(unquote(segment), safe="-_.~") for segment in path.split("/"))
    return "/".join(segments) + sep + query


def _signed_headers(request: httpx.Request, host: str) -> Dict[str, str]:
    signed: Dict[str, str] = {"host": host}
    for name, value in request.headers.items():
        lname = name.lower()
        if lname in _NEVER_SIGNED or lname == "host":
            continue
        if lname == "content-type" or lname.startswith(("x-amz-", "x-amzn-")):
            signed[lname] = value
    return signed


def _body(request: httpx.Request) -> bytes:
    try:
        return request.content
    except httpx.RequestNotRead:
        return request.read()


async def sign(request: httpx.Request) -> None:
    """Signs `request` in place for Bedrock. Raises SigningUnavailable if it cannot."""
    host = _request_host(request)
    region = bedrock_region(host) or settings.AWS_REGION
    for name in _REMOVED_BEFORE_SIGNING:
        if name in request.headers:
            del request.headers[name]
    frozen = await frozen_credentials()
    try:
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
    except ImportError:
        raise SigningUnavailable(MISSING_BOTOCORE, request=request) from None

    # The path and query exactly as they go on the wire: the signature covers those bytes.
    raw_path = wire_path(request.url.raw_path.decode("ascii"))
    request.url = request.url.copy_with(raw_path=raw_path.encode("ascii"))
    url = f"https://{host}{raw_path}"
    aws_request = AWSRequest(method=request.method, url=url, data=_body(request), headers=_signed_headers(request, host))
    SigV4Auth(frozen, SERVICE, region).add_auth(aws_request)
    for name in ("Authorization", "X-Amz-Date", "X-Amz-Security-Token"):
        value = aws_request.headers.get(name)
        if value:
            request.headers[name.lower()] = value
