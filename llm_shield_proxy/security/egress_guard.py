"""SSRF / DNS-Rebinding Egress Firewall.

Evaluates URLs pulled out of outbound MCP `tools/call` arguments against a
per-virtual-key egress policy -- the same `dict` shape `BasePolicyResolver.resolve_policy()`
already returns for `allowed_tools`/`blocked_tools` (see `tool_rbac.py`), extended with
three optional keys:

    {
        "egress_mode": "DEFAULT_BLOCK" | "ALLOWLIST_ONLY",   # default: DEFAULT_BLOCK
        "allowed_domains": ["*.internal.corp", "api.github.com"],
        "additional_denied_cidrs": ["10.50.0.0/16"],
    }

DNS Rebinding Protection is two-part, and BOTH parts are required:

1. Every A/AAAA record returned for a hostname is checked, not just the first -- a resolver
   that answers with one public IP and one `169.254.169.254` is rejected on the strength of
   the second record alone.
2. The IP that cleared the check is PINNED into the request that follows. Checking records
   alone closes nothing on its own: the HTTP client would otherwise perform its own second
   DNS lookup at connect time, and a low-TTL attacker-controlled zone can answer public to
   the check and `169.254.169.254` to the connection. `resolve_pinned_target()` returns the
   validated IP already substituted into the URL, with the original hostname carried in the
   `Host` header and in the TLS `sni_hostname` extension so certificate verification still
   runs against the real name. Callers that dispatch a request MUST use it rather than
   calling `evaluate_url()` and then re-sending the original URL.

Fail-Closed: DNS resolution failures, timeouts, and empty answers are treated as
violations. There is no code path that lets an unresolved or ambiguous hostname
through.
"""

from __future__ import annotations

import asyncio
import fnmatch
import ipaddress
import logging
import re
import socket
import unicodedata
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Collection, Dict, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import unquote, urlsplit, urlunsplit

from llm_shield_proxy.security.role_lists import read_string_list, report_unusable

logger = logging.getLogger(__name__)

IPNetwork = Union["ipaddress.IPv4Network", "ipaddress.IPv6Network"]
IPAddress = Union["ipaddress.IPv4Address", "ipaddress.IPv6Address"]
AsyncResolver = Callable[[str], Awaitable[List[str]]]

# Baseline denylist: RFC 1918 private space, loopback, link-local / cloud metadata
# (169.254.169.254 lives here), CGNAT, IETF special-purpose/documentation ranges, and
# their IPv6 equivalents. Applied on every policy regardless of mode -- there is no
# override that re-opens these ranges, only `additional_denied_cidrs` to add more.
BASELINE_DENIED_CIDRS: Sequence[str] = (
    "0.0.0.0/8",  # "this" network
    "10.0.0.0/8",  # RFC 1918
    "100.64.0.0/10",  # carrier-grade NAT (RFC 6598)
    "127.0.0.0/8",  # loopback
    "169.254.0.0/16",  # link-local, incl. 169.254.169.254 cloud metadata
    "172.16.0.0/12",  # RFC 1918
    "192.0.0.0/24",  # IETF protocol assignments
    "192.0.2.0/24",  # TEST-NET-1
    "192.168.0.0/16",  # RFC 1918
    "198.18.0.0/15",  # benchmarking
    "198.51.100.0/24",  # TEST-NET-2
    "203.0.113.0/24",  # TEST-NET-3
    "224.0.0.0/4",  # multicast
    "240.0.0.0/4",  # reserved
    "255.255.255.255/32",  # limited broadcast
    "::/128",  # unspecified
    "::1/128",  # loopback
    "64:ff9b::/96",  # NAT64 well-known prefix (can tunnel an IPv4 target above)
    "100::/64",  # discard-only
    "100:0:0:1::/64",  # dummy prefix (RFC 9780)
    "2001:2::/48",  # benchmarking
    "2001:db8::/32",  # documentation
    "3fff::/20",  # documentation (RFC 9637)
    "5f00::/16",  # segment routing identifiers (RFC 9602)
    "fc00::/7",  # unique local
    "fe80::/10",  # link-local
    "fec0::/10",  # site-local, deprecated but still private (RFC 3879)
    "ff00::/8",  # multicast
)

DEFAULT_DNS_TIMEOUT_SECONDS = 2.0
MAX_WALK_DEPTH = 20

# Matches the scheme followed by ANY separator, not only `//`. WHATWG parsers (Node
# fetch/undici, browsers) read `http:/host`, `http:host` and `http:\\host` as
# `http://host`; requiring a literal `//` here let those forms skip the scan entirely.
# `extract_host` then rejects every non-canonical form, so they fail closed. Something
# that can start an authority must follow the separators (a letter or digit in any
# script, `[`, a percent escape, or userinfo's `@` / `:`), so prose such as `https:)`
# is not a URL. After a slash any other character may start a host too: `_x.example` is a
# name that resolvers and clients take (see `_check_url`).
_INVISIBLE = r"\u00ad\u034f\u200b-\u200f\u2060-\u206f\ufe00-\ufe0f\ufeff\U000e0100-\U000e01ef"
_HOST_START = rf"(?:[^\W_]|[\[%@:]|[{_INVISIBLE}]+[^\W_]|(?<=[\\/])[^\s\"'<>\\/?#])"
_URL_FINDER = re.compile(rf"https?:(?=[\\/]*{_HOST_START})[^\s\"'<>]+", re.IGNORECASE)
# A Markdown link whose text is a URL, and a URL without a path that ends with the bracket.
_LINK_TARGET = re.compile(r"\]\((?=https?:)", re.IGNORECASE)
_BRACKET_AFTER_HOST = re.compile(r"(https?://[^/?#\\()\[\]]+)[)\]][()\].,;:!?*_]*", re.IGNORECASE)
# The same matches, and a scheme that no host follows; group 1 ends where the host may start.
_URL_START = re.compile(rf"(https?:[\\/]*)(?:{_HOST_START}[^\s\"'<>]*)?", re.IGNORECASE)
# `https:443`, `https:8443.` in prose: a bare scheme-colon-digits token. WHATWG reads the
# digits as an IPv4 number; one in 1..2^24-1 without a leading zero is 0.x.y.z, which is
# unroutable, so the token is not treated as a URL. `http:0` (0.0.0.0) and larger values
# such as `http:2130706433` (127.0.0.1) still are.
_PROSE_PORT = re.compile(r"https?:([1-9][0-9]{0,7})[).,;:!?\]]*", re.IGNORECASE)
_WHATWG_ZERO_NET_LIMIT = 1 << 24
# The one separator both urlsplit and WHATWG agree on: exactly `//` then a host character.
_CANONICAL_PREFIX = re.compile(r"https?://[^/\\]", re.IGNORECASE)
# WHATWG deletes ASCII tab/LF/CR anywhere in a URL before parsing it.
_WHATWG_STRIPPED = re.compile(r"[\t\n\r]")
# WHATWG trims leading/trailing C0 control characters and space.
_C0_OR_SPACE = "".join(chr(c) for c in range(0x21))

# How far a client reads the authority. The finder above stops at white space, a quote, `<`
# or `>`; clients read those as part of the user name and call the host after the last `@`.
_AUTHORITY_END = re.compile(r"[/?#]")
_SPACE = re.compile(r"\s")
_LINE_END = re.compile(r"[\r\n]")
_BACKSLASH = re.compile(r"\\")  # ends the authority for WHATWG and urllib3, not for httpx
_LEADING_BLANKS = re.compile(r"\A[\s\x00-\x1f\ufeff]+")  # what a caller or client trims
# A whole value that is a URL and holds a quote, `<` or `>` right after its host, with no white
# space from there to the end of the authority: a client reads one unbroken host through it.
_SIGN_AFTER_HOST = re.compile(r"[\s\x00-\x1f\ufeff]*https?:[\\/]*[^\s\"'<>\\/?#]+[\"'<>][^\s\\/?#]*(?:[\\/?#]|\s*\Z)", re.IGNORECASE)
# What closes a URL that starts right after this character: a quoted string, a tag.
_CLOSERS = {opener: re.compile(closer) for opener, closer in ('""', "''", "<>", "><")}
# A host some client dials: an address in brackets, or a name whose last label is a plain
# one (no ASCII sign, no typographic quote). Other signs may stand in the labels before it.
_NOT_IN_LABEL = r"\s\x00-,/:-@\[-^`{-\xbf\u2010-\u206f\u3001-\u303f"
_DIALLED_HOST = re.compile(rf"(\[[^\[\]\s]*\]|(?:[^\s:]*\.)?[^.{_NOT_IN_LABEL}]+\.?)(?::[0-9]*)?")
_PLAIN_HOST = re.compile(rf"\[[^\[\]\s]*\]|[^{_NOT_IN_LABEL}]+")
# Refused by name where a name is not looked up.
_LOCAL_NAMES = frozenset({"localhost", "metadata.google.internal", "metadata.goog"})
# An `@` that an address or one of these names may follow, whatever its spelling.
_LOCAL_TARGET = re.compile(r"@[\s\x00-\x1f]*(?=[0-9\[%lm]|[^\x00-\x7f])", re.IGNORECASE)
_IPV4_NUMBER = re.compile(r"0x0*([0-9a-f]{0,8})|0+([0-7]{0,11})|([1-9][0-9]{0,9})", re.ASCII | re.IGNORECASE)


class EgressPolicyViolationError(Exception):
    """Raised when a URL argument names or resolves to a forbidden egress destination."""

    def __init__(self, url: str, host: str, reason: str, matched_ip: Optional[str] = None, matched_rule: Optional[str] = None):
        self.url = url
        self.host = host
        self.reason = reason
        self.matched_ip = matched_ip
        self.matched_rule = matched_rule
        super().__init__(f"Egress blocked for host {host!r} ({reason})")


@dataclass(frozen=True)
class CompiledEgressPolicy:
    mode: str
    denied_networks: tuple
    allowed_domains: tuple


def compile_policy(policy: Optional[dict]) -> CompiledEgressPolicy:
    """Compiles a raw policy dict (from `resolve_policy()`) into checkable form.

    Missing/absent keys fall back to safe defaults: DEFAULT_BLOCK mode (any host
    permitted unless its resolved IP lands in a denied CIDR) with just the baseline
    denylist -- i.e. a caller that supplies no egress policy still gets SSRF/metadata
    protection for free. Raises `EgressPolicyViolationError` when `additional_denied_cidrs`
    cannot be read.
    """
    policy = policy or {}
    # An absent key is not a misconfiguration: the documented default applies. A key
    # that is PRESENT but unrecognised is, and it used to become DEFAULT_BLOCK, the
    # permissive mode. Writing `allowlist_only` in lower case therefore produced the
    # opposite of what it says, silently, and allowed every public host.
    raw_mode = policy.get("egress_mode")
    if raw_mode is None:
        mode = "DEFAULT_BLOCK"
    else:
        mode = str(raw_mode).strip().upper()
        if mode not in ("DEFAULT_BLOCK", "ALLOWLIST_ONLY"):
            logger.critical(
                "Unrecognised egress_mode %r. Falling back to ALLOWLIST_ONLY, which denies "
                "every host not named in allowed_domains. Fix the policy: a gate denies on "
                "bad configuration rather than choosing the open option.",
                raw_mode,
            )
            mode = "ALLOWLIST_ONLY"

    # Null is the same as an absent key for both lists. An `additional_denied_cidrs` that
    # cannot be read refuses the URL: which ranges it meant to deny is not known.
    raw_cidrs = policy.get("additional_denied_cidrs")
    extra_cidrs = read_string_list(raw_cidrs, "additional_denied_cidrs") if raw_cidrs is not None else []
    if extra_cidrs is None:
        raise EgressPolicyViolationError(url="", host="", reason="unusable_additional_denied_cidrs")
    try:
        extra_networks = [ipaddress.ip_network(cidr, strict=False) for cidr in extra_cidrs]
    except ValueError:
        report_unusable("additional_denied_cidrs", raw_cidrs, "a list of IP address ranges in CIDR form")
        raise EgressPolicyViolationError(url="", host="", reason="unusable_additional_denied_cidrs") from None
    raw_domains = policy.get("allowed_domains")
    domains = read_string_list(raw_domains, "allowed_domains") if raw_domains is not None else []
    return CompiledEgressPolicy(
        mode=mode,
        denied_networks=(*BASELINE_DENIED_NETWORKS, *extra_networks),
        allowed_domains=tuple(domain.lower() for domain in domains or []),
    )


def _domain_allowed(host: str, allowed_domains: Sequence[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(fnmatch.fnmatchcase(host, pattern) for pattern in allowed_domains)


def _literal_ip(host: str) -> Optional[IPAddress]:
    """Parses `host` as an IP literal (bracketed IPv6 included), or returns None."""
    candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _normalize(ip: IPAddress) -> IPAddress:
    """Unwraps an IPv4-mapped IPv6 address (::ffff:a.b.c.d) to its embedded IPv4 form
    so CIDR matching can't be bypassed by asking the target to answer in that shape."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


_IPV4_COMPATIBLE = ipaddress.IPv6Network("::/96")
_IPV4_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")  # RFC 2765
_NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")  # RFC 8215
_THIS_NETWORK = ipaddress.IPv4Network("0.0.0.0/8")


def _embedded_ipv4(ip: IPAddress) -> List[ipaddress.IPv4Address]:
    """The IPv4 addresses an IPv6 transition address carries; each is judged by the IPv4 rules.

    6to4, Teredo (server and client), IPv4-compatible, IPv4-translated and the local-use
    NAT64 prefix. The mapped form is unwrapped by `_normalize`, and the well-known NAT64
    prefix is in the denylist as a whole. A local-use NAT64 address does not say which
    prefix length its network uses, so every RFC 6052 position is read. A position that was
    not used mostly reads as 0.x.y.z; it is left out unless nothing else was found.
    """
    if not isinstance(ip, ipaddress.IPv6Address):
        return []
    if ip.sixtofour is not None:
        return [ip.sixtofour]
    if ip.teredo is not None:
        return list(ip.teredo)
    raw = ip.packed
    if ip in _IPV4_COMPATIBLE or ip in _IPV4_TRANSLATED:
        return [ipaddress.IPv4Address(raw[12:])]
    if ip in _NAT64_LOCAL_USE:
        # Prefix lengths 48, 56, 64 and 96; octet 8 is never part of the address.
        parts = (raw[6:8] + raw[9:11], raw[7:8] + raw[9:12], raw[9:13], raw[12:])
        positions = [ipaddress.IPv4Address(part) for part in parts]
        return [found for found in positions if found not in _THIS_NETWORK] or positions
    return []


def _blocking_network(ip_str: str, denied_networks: Sequence[IPNetwork]) -> Optional[IPNetwork]:
    try:
        ip = _normalize(ipaddress.ip_address(ip_str))
    except ValueError:
        return None
    for candidate in (ip, *_embedded_ipv4(ip)):
        for net in denied_networks:
            if candidate.version == net.version and candidate in net:
                return net
    return None


BASELINE_DENIED_NETWORKS: tuple = tuple(
    ipaddress.ip_network(cidr, strict=False) for cidr in BASELINE_DENIED_CIDRS
)


def is_public_ip(ip_str: str) -> bool:
    """True when `ip_str` parses and falls outside every baseline-denied range.

    Single source of truth for "is this resolved address safe to egress to", shared by
    the MCP egress gate and the proxy's upstream-override SSRF check.
    """
    try:
        ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return _blocking_network(ip_str, BASELINE_DENIED_NETWORKS) is None


def extract_host(url: str) -> str:
    # Fail closed on forms where Python's urlsplit and the WHATWG URL Standard disagree
    # about the host. A backslash ends the authority for WHATWG but not for urlsplit
    # (`http://internal\@public/` is `internal` to Node, `public` here), and a scheme
    # followed by one slash, no slash or a backslash still names a host to WHATWG.
    if "\\" in url:
        raise EgressPolicyViolationError(url=url, host="", reason="ambiguous_url_backslash")
    if not _CANONICAL_PREFIX.match(url):
        if re.match(r"https?:", url, re.IGNORECASE):
            raise EgressPolicyViolationError(url=url, host="", reason="non_canonical_url_form")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
    except ValueError:
        raise EgressPolicyViolationError(url=url, host="", reason="malformed_url") from None
    if parsed.scheme.lower() not in ("http", "https"):
        raise EgressPolicyViolationError(url=url, host="", reason="unsupported_scheme")
    if not host:
        raise EgressPolicyViolationError(url=url, host="", reason="missing_host")
    return host


async def _default_resolve(host: str) -> List[str]:
    """Resolves every A/AAAA record for `host` via the stdlib async resolver.

    `getaddrinfo` is blocking C code, so it runs on the default executor. The caller
    (`evaluate_url`) wraps this in `wait_for` -- timeout enforcement lives in one
    place so it applies uniformly to the default resolver and any injected one.
    """
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos})


async def evaluate_url(
    url: str,
    policy: Optional[dict] = None,
    *,
    resolver: Optional[AsyncResolver] = None,
    timeout: float = DEFAULT_DNS_TIMEOUT_SECONDS,
) -> List[str]:
    """Fail-closed egress check for a single URL. Raises `EgressPolicyViolationError` on any violation.

    Returns the validated IPs on success. Callers that go on to make a request must pin one of
    them (see `resolve_pinned_target`) instead of handing the original hostname to an HTTP
    client, which would re-resolve it and reopen the rebinding window this check just closed.

    `resolver` is injectable (async `host -> [ip, ...]`) so tests -- and DNS-rebinding
    simulations in particular -- can control exactly what a hostname "resolves" to
    without touching a real network.
    """
    compiled = compile_policy(policy)
    return await _check_host(url, extract_host(url), compiled, resolver, timeout)


async def _check_host(
    url: str, host: str, compiled: CompiledEgressPolicy, resolver: Optional[AsyncResolver], timeout: float
) -> List[str]:
    if compiled.mode == "ALLOWLIST_ONLY" and not _domain_allowed(host, compiled.allowed_domains):
        raise EgressPolicyViolationError(url=url, host=host, reason="allowlist_only_denied")

    literal_ip = _literal_ip(host)
    if literal_ip is not None:
        candidate_ips = [str(literal_ip)]
    else:
        resolve = resolver or _default_resolve
        try:
            candidate_ips = await asyncio.wait_for(resolve(host), timeout=timeout)
        except EgressPolicyViolationError:
            raise
        except Exception as exc:
            # Fail-closed: DNS timeout, NXDOMAIN, or any resolver error (default or
            # injected) blocks the request rather than letting an unresolved host through.
            # The reason goes into the audit record: the error's type, never its text.
            raise EgressPolicyViolationError(
                url=url, host=host, reason=f"dns_resolution_failed: {type(exc).__name__}"
            ) from exc
        if not candidate_ips:
            raise EgressPolicyViolationError(url=url, host=host, reason="dns_resolution_empty")

    # DNS Rebinding Protection: inspect every resolved IP, not just the first -- a
    # rebinding attacker only needs one record to point at a blocked target.
    for ip_str in candidate_ips:
        blocked_net = _blocking_network(ip_str, compiled.denied_networks)
        if blocked_net is not None:
            raise EgressPolicyViolationError(
                url=url,
                host=host,
                reason="ip_in_denied_cidr",
                matched_ip=ip_str,
                matched_rule=str(blocked_net),
            )

    return candidate_ips


@dataclass(frozen=True)
class PinnedTarget:
    """An egress destination whose IP was fixed at validation time.

    `url` has the validated IP substituted for the hostname, so the HTTP client connects to
    the address that actually cleared the policy instead of resolving the name a second time.
    `headers` carries the original `host:port` so upstream virtual-host routing still works,
    and `extensions` carries `sni_hostname` so TLS SNI *and* certificate hostname verification
    still run against the real hostname (httpcore passes it to `start_tls(server_hostname=...)`).

    Spread both into the request::

        target = await resolve_pinned_target(url, policy)
        await client.post(target.url, headers={**headers, **target.headers},
                          extensions=target.extensions, ...)
    """

    url: str
    headers: dict
    extensions: dict
    host: str
    ip: str


def pin_url_to_ip(url: str, ip: str) -> PinnedTarget:
    """Rewrites `url` to connect to `ip` while preserving the original hostname semantics.

    A URL whose host is already an IP literal is returned unchanged with empty overrides --
    there is no name to re-resolve, so there is nothing to pin.
    """
    parsed = urlsplit(url)
    host = extract_host(url)

    if _literal_ip(host) is not None:
        return PinnedTarget(url=url, headers={}, extensions={}, host=host, ip=host)

    # `netloc.rpartition("@")` yields ("", "", netloc) when there is no userinfo, so the
    # no-credentials case needs no branch of its own.
    userinfo, at_sep, hostport = parsed.netloc.rpartition("@")
    if not at_sep:
        hostport = parsed.netloc

    try:
        port = parsed.port
    except ValueError as exc:
        raise EgressPolicyViolationError(url=url, host=host, reason="invalid_port") from exc

    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise EgressPolicyViolationError(url=url, host=host, reason="invalid_pinned_ip") from exc

    ip_host = f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
    new_hostport = f"{ip_host}:{port}" if port is not None else ip_host
    new_netloc = f"{userinfo}@{new_hostport}" if at_sep else new_hostport
    pinned_url = urlunsplit((parsed.scheme, new_netloc, parsed.path, parsed.query, parsed.fragment))

    # `hostport` is the host:port exactly as the caller wrote it, which is precisely what the
    # Host header should say -- reconstructing it from `host` would drop a non-default port.
    headers = {"host": hostport}
    extensions = {"sni_hostname": host} if parsed.scheme.lower() == "https" else {}
    return PinnedTarget(url=pinned_url, headers=headers, extensions=extensions, host=host, ip=str(ip_obj))


async def resolve_pinned_target(
    url: str,
    policy: Optional[dict] = None,
    *,
    resolver: Optional[AsyncResolver] = None,
    timeout: float = DEFAULT_DNS_TIMEOUT_SECONDS,
) -> PinnedTarget:
    """`evaluate_url` + `pin_url_to_ip`: the check and the pin as one indivisible step.

    This is the entry point for any caller that is about to dispatch a request. Calling
    `evaluate_url` and then requesting the original URL leaves the check-to-connect window
    open, which is the whole vulnerability the pin exists to close.
    """
    candidate_ips = await evaluate_url(url, policy, resolver=resolver, timeout=timeout)
    if not candidate_ips:
        raise EgressPolicyViolationError(url=url, host=extract_host(url), reason="dns_resolution_empty")
    return pin_url_to_ip(url, candidate_ips[0])


def _is_prose_port(candidate: str) -> bool:
    match = _PROSE_PORT.fullmatch(candidate)
    return match is not None and int(match.group(1)) < _WHATWG_ZERO_NET_LIMIT


def _loose_ipv4(host: str) -> Optional[ipaddress.IPv4Address]:
    """The IPv4 address WHATWG and inet_aton read in `host` (`127.1`, `0x7f000001`), or None."""
    parts = host.removesuffix(".").split(".", 4)
    if len(parts) > 4:
        return None
    numbers = []
    for part in parts:
        match = _IPV4_NUMBER.fullmatch(part)
        if match is None:
            return None
        hexadecimal, octal, decimal = match.groups()
        if hexadecimal is not None:
            numbers.append(int(hexadecimal or "0", 16))
        else:
            numbers.append(int(decimal) if decimal else int(octal or "0", 8))
    *leading, last = numbers
    if any(number > 255 for number in leading) or last >= 256 ** (5 - len(numbers)):
        return None
    return ipaddress.IPv4Address(sum(n << (8 * (3 - i)) for i, n in enumerate(leading)) + last)


def _as_client_reads(host: str) -> str:
    """`host` percent-decoded, in lower case and compatibility form, without invisible characters."""
    host = unquote(host)
    if not host.isascii():
        host = unicodedata.normalize("NFKC", host).replace("\u3002", ".")
        host = re.sub(f"[{_INVISIBLE}]", "", host)
    return host.strip().strip(_C0_OR_SPACE).lower()


def _client_hosts(text: str) -> List[Tuple[str, bool]]:
    """Hosts after an `@` that a client would call for a URL in `text` where `_URL_FINDER` reads another.

    Each comes with True when a client may be handed this URL: `text` as a whole is the URL, or
    no white space stands before the `@`. False means the stretch reads like a sentence, and
    then only an address written in full or a local name is returned.

    Linear in the length of `text`: a position is searched for again only once a URL starts
    after it, and the last `@` before a position is looked up once.
    """
    first = len(text) - len(_LEADING_BLANKS.sub("", text, count=1))
    ahead: Dict[re.Pattern, int] = {}
    last_at: Dict[int, int] = {}
    seen: Set[Tuple[int, int, bool]] = set()
    hosts: Dict[Tuple[str, bool], None] = {}
    next_at = end = -1

    def upcoming(pattern: re.Pattern, begin: int) -> int:
        if ahead.get(pattern, -1) < begin:
            match = pattern.search(text, begin)
            ahead[pattern] = match.start() if match else len(text)
        return min(end, ahead[pattern])

    for url in _URL_START.finditer(text):
        begin = url.end(1)
        if next_at < begin:
            next_at = text.find("@", begin)
            if next_at < 0:
                break
        if end < begin:
            match = _AUTHORITY_END.search(text, begin)
            end = match.start() if match else len(text)
        if next_at > end:
            continue
        whole = url.start() == first
        blank = upcoming(_SPACE, begin)
        if not whole and next_at > blank and upcoming(_LOCAL_TARGET, begin) == end:
            continue  # a sentence with an e-mail address or a handle
        found_end = url.end()
        backslash = upcoming(_BACKSLASH, begin)
        closer = _CLOSERS.get(text[url.start() - 1]) if url.start() else None
        cuts = (blank, backslash, upcoming(_LINE_END, begin), end, upcoming(closer, begin) if closer else end)
        for cut in dict.fromkeys(cuts):
            if cut not in last_at:
                last_at[cut] = text.rfind("@", begin, cut)
            at = last_at[cut]
            certain = cut <= blank or (whole and cut in (backslash, end))
            if at < begin or (at, cut, certain) in seen:
                continue
            seen.add((at, cut, certain))
            raw = text[at + 1 : cut].strip()
            if not raw or (at < found_end and raw == text[at + 1 : min(cut, found_end)]):
                continue  # `evaluate_url` reads the same host
            host = _as_client_reads(raw)
            dialled = _DIALLED_HOST.fullmatch(host) if certain else None
            if dialled:
                hosts[(dialled.group(1), True)] = None
            elif (plain := _PLAIN_HOST.match(host)) and at >= found_end:
                name = plain.group().strip("._-")
                if name[:1] == "[" or name.count(".") == 3 or name in _LOCAL_NAMES:
                    hosts[(name, False)] = None
    return list(hosts)


def _no_such_name(exc: Optional[BaseException]) -> bool:
    absent = (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME))
    return isinstance(exc, UnicodeError) or (isinstance(exc, socket.gaierror) and exc.errno in absent)


async def _check_client_host(
    host: str, certain: bool, compiled: CompiledEgressPolicy, resolver: Optional[AsyncResolver], timeout: float
) -> None:
    """Checks one host from `_client_hosts`.

    A certain one follows every rule, as a URL's own host does. The other kind is never looked
    up and not held against the allowlist: the "host" is usually the end of an e-mail address.
    The refusal does not quote a name, which may be a person's.
    """
    literal = _literal_ip(host) or _loose_ipv4(host)
    if literal is None and host.startswith("[") and host.endswith("]"):
        return  # not an address, so no client calls it
    if not certain:
        if literal is None:
            if host in _LOCAL_NAMES:
                raise EgressPolicyViolationError(url="", host=host, reason="local_name")
            return
        compiled = CompiledEgressPolicy("DEFAULT_BLOCK", compiled.denied_networks, ())
    elif literal is not None and literal in _THIS_NETWORK and int(literal) and host.count(".") < 3:
        return  # `node@20`, `left-pad@0.5.1`: unroutable, as for `_PROSE_PORT`
    try:
        await _check_host("", str(literal) if literal is not None else host, compiled, resolver, timeout)
    except EgressPolicyViolationError as exc:
        if _no_such_name(exc.__cause__) and not (host[0].isalnum() and _PLAIN_HOST.fullmatch(host)):
            return  # `https://$HOST.example`, `http://-flag`: a template, not a name
        raise EgressPolicyViolationError(
            url="", host=str(literal) if literal is not None else "", reason=exc.reason,
            matched_ip=exc.matched_ip, matched_rule=exc.matched_rule,
        ) from None


async def _check_url(
    url: str, policy: Optional[dict], resolver: Optional[AsyncResolver], timeout: float
) -> None:
    """`evaluate_url` for a URL found in text. One whose host starts with a sign is often a
    template or a pattern. A last label with a sign in it (`${HOST}`, `(.*)`) names nothing, so
    that URL is left alone; elsewhere "no such name" does not refuse the call."""
    authority = _AUTHORITY_END.split(url[url.find("//") + 2 :], maxsplit=1)[0]
    if not authority[:1].isalnum() and authority[:1] not in ("[", "%", "@", ":") and _CANONICAL_PREFIX.match(url):
        readings = (_as_client_reads(a.rpartition("@")[2]) for a in (authority, authority.partition("\\")[0]))
        if not any(host[:1] == "[" or _DIALLED_HOST.fullmatch(host.partition(":")[0]) for host in readings):
            return
        host = extract_host(url)
        if not host[0].isalnum() and ":" not in host:
            return await _check_client_host(_as_client_reads(host), True, compile_policy(policy), resolver, timeout)
    await evaluate_url(url, policy, resolver=resolver, timeout=timeout)


def find_urls(value: Any, *, max_depth: int = MAX_WALK_DEPTH) -> List[str]:
    """Recursively AST-walks arbitrary JSON-RPC arguments, collecting http(s) URL substrings
    from every string value and every object key.

    Fails closed past `max_depth`: raises `EgressPolicyViolationError` rather than
    silently skipping, because an unscanned value is still forwarded upstream.
    """
    return _find_destinations(value, max_depth)[0]


def _find_destinations(value: Any, max_depth: int = MAX_WALK_DEPTH) -> Tuple[List[str], List[Tuple[str, bool]]]:
    """`find_urls`, and the hosts from `_client_hosts` for the same strings."""
    found: List[str] = []
    seen: set = set()
    hosts: Dict[Tuple[str, bool], None] = {}

    def _add(candidate: str) -> None:
        if candidate not in seen:
            seen.add(candidate)
            found.append(candidate)

    def _walk(v: Any, depth: int) -> None:
        if depth > max_depth:
            raise EgressPolicyViolationError(url="", host="", reason="max_depth_exceeded")
        if isinstance(v, str):
            # JSON-escaped text (`https:\/\/host\/x`) is un-escaped rather than refused for
            # its backslash. WHATWG treats `\` as `/` in http(s) URLs, so the host is the
            # same either way; any other backslash is still refused by extract_host.
            v = v.replace("\\/", "/")
            if _SIGN_AFTER_HOST.match(v):
                raise EgressPolicyViolationError(url="", host="", reason="ambiguous_host")
            if "](" in v:
                v = _LINK_TARGET.sub("]( ", v)  # two URLs, not one
            for match in _URL_FINDER.findall(v):
                if _is_prose_port(match):
                    continue
                bracket = _BRACKET_AFTER_HOST.fullmatch(match)
                _add(bracket.group(1) if bracket else match)
            if "@" in v:
                hosts.update(dict.fromkeys(_client_hosts(v)))
            # A whole value that WHATWG would read as one URL once tab/LF/CR are deleted
            # (`http://public.example\n@169.254.169.254/`) is evaluated in that form too.
            trimmed = _LEADING_BLANKS.sub("", v).strip(_C0_OR_SPACE)
            if _WHATWG_STRIPPED.search(trimmed):
                collapsed = _WHATWG_STRIPPED.sub("", trimmed)
                if re.match(r"https?:", collapsed, re.IGNORECASE):
                    _add(collapsed)
        elif isinstance(v, dict):
            for key, item in v.items():
                _walk(key, depth + 1)  # forwarded like a value, so checked like one
                _walk(item, depth + 1)
        elif isinstance(v, (list, tuple)):
            for item in v:
                _walk(item, depth + 1)

    _walk(value, 0)
    return found, list(hosts)


async def scan_arguments(
    arguments: Any,
    policy: Optional[dict] = None,
    *,
    resolver: Optional[AsyncResolver] = None,
    timeout: float = DEFAULT_DNS_TIMEOUT_SECONDS,
    checked: Collection[Any] = (),
) -> Set[Any]:
    """Finds every http(s) URL anywhere inside `arguments` and evaluates each one.

    Raises `EgressPolicyViolationError` on the first violation found. Intended as the
    single entry point the MCP router calls before proxying a `tools/call` request. Returns
    what it checked; given back as `checked`, those destinations are not looked up again.
    """
    urls, hosts = _find_destinations(arguments)
    for url in urls:
        if url not in checked:
            await _check_url(url, policy, resolver, timeout)
    compiled = compile_policy(policy) if hosts else None
    for host, certain in hosts:
        if compiled and (host, certain) not in checked:
            await _check_client_host(host, certain, compiled, resolver, timeout)
    return {*urls, *hosts}
