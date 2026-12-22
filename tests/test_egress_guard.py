"""Tests for the SSRF / DNS-rebinding egress firewall (llm_shield_proxy.security.egress_guard)."""

import ipaddress

import pytest

from llm_shield_proxy.security.egress_guard import (
    EgressPolicyViolationError,
    compile_policy,
    evaluate_url,
    find_urls,
    is_public_ip,
    pin_url_to_ip,
    resolve_pinned_target,
    scan_arguments,
)


def _resolver(mapping: dict):
    """Builds an async resolver stub: host -> list[ip]. Missing hosts raise (NXDOMAIN)."""

    async def _resolve(host: str):
        if host not in mapping:
            raise OSError(f"simulated NXDOMAIN for {host}")
        return mapping[host]

    return _resolve


# ---------------------------------------------------------------------------
# Literal IPs / baseline CIDR matching
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_public_literal_ip_passes():
    await evaluate_url("http://93.184.216.34/", policy=None)


@pytest.mark.asyncio
async def test_loopback_literal_ip_blocked():
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://127.0.0.1/", policy=None)
    assert exc_info.value.reason == "ip_in_denied_cidr"
    assert exc_info.value.matched_ip == "127.0.0.1"


@pytest.mark.asyncio
async def test_cloud_metadata_ip_blocked():
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://169.254.169.254/latest/meta-data/", policy=None)
    assert exc_info.value.matched_ip == "169.254.169.254"


@pytest.mark.asyncio
async def test_rfc1918_literal_ip_blocked():
    for ip in ("10.0.0.5", "172.16.5.5", "192.168.1.1"):
        with pytest.raises(EgressPolicyViolationError):
            await evaluate_url(f"http://{ip}/", policy=None)


# ---------------------------------------------------------------------------
# DNS resolution: public hosts pass, malicious/rebound hosts fail
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_public_hostname_resolves_and_passes():
    resolver = _resolver({"api.example.com": ["93.184.216.34"]})
    await evaluate_url("https://api.example.com/v1/data", policy=None, resolver=resolver)


@pytest.mark.asyncio
async def test_hostname_resolving_to_loopback_blocked():
    resolver = _resolver({"attacker.example.com": ["127.0.0.1"]})
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://attacker.example.com/", policy=None, resolver=resolver)
    assert exc_info.value.matched_ip == "127.0.0.1"


@pytest.mark.asyncio
async def test_hostname_resolving_to_metadata_ip_blocked():
    resolver = _resolver({"attacker.example.com": ["169.254.169.254"]})
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://attacker.example.com/", policy=None, resolver=resolver)
    assert exc_info.value.matched_ip == "169.254.169.254"


@pytest.mark.asyncio
async def test_dns_rebinding_second_record_blocked():
    """A hostname that answers with one public IP AND one metadata IP must still be blocked --
    the classic DNS-rebinding shape (TOCTOU against a naive first-record-only check)."""
    resolver = _resolver({"rebind.example.com": ["93.184.216.34", "169.254.169.254"]})
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://rebind.example.com/", policy=None, resolver=resolver)
    assert exc_info.value.matched_ip == "169.254.169.254"


@pytest.mark.asyncio
async def test_dns_resolution_failure_fails_closed():
    resolver = _resolver({})
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://nxdomain.example.com/", policy=None, resolver=resolver)
    assert "dns_resolution_failed" in exc_info.value.reason


@pytest.mark.asyncio
async def test_dns_timeout_fails_closed():
    async def _hang(host: str):
        import asyncio

        await asyncio.sleep(10)
        return ["93.184.216.34"]  # pragma: no cover

    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://slow.example.com/", policy=None, resolver=_hang, timeout=0.05)
    assert "dns_resolution_failed" in exc_info.value.reason


@pytest.mark.asyncio
async def test_empty_dns_answer_fails_closed():
    resolver = _resolver({"empty.example.com": []})
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://empty.example.com/", policy=None, resolver=resolver)
    assert exc_info.value.reason == "dns_resolution_empty"


# ---------------------------------------------------------------------------
# Enterprise CIDR overrides
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_additional_denied_cidr_blocks_custom_enterprise_subnet():
    # 34.200.0.0/16 is globally routable (not in the RFC1918/loopback/metadata baseline),
    # so this only gets blocked if the enterprise override is actually applied.
    policy = {"additional_denied_cidrs": ["34.200.0.0/16"]}
    resolver = _resolver({"vendor.example.com": ["34.200.5.7"]})
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://vendor.example.com/", policy=policy, resolver=resolver)
    assert exc_info.value.matched_rule == "34.200.0.0/16"


@pytest.mark.asyncio
async def test_additional_denied_cidr_does_not_affect_other_public_ips():
    policy = {"additional_denied_cidrs": ["34.200.0.0/16"]}
    resolver = _resolver({"api.example.com": ["93.184.216.34"]})
    await evaluate_url("http://api.example.com/", policy=policy, resolver=resolver)


# ---------------------------------------------------------------------------
# Domain wildcard filtering / ALLOWLIST_ONLY mode
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_allowlist_only_mode_blocks_domain_not_in_allowlist():
    policy = {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": ["api.github.com"]}
    resolver = _resolver({"internal.corp": ["93.184.216.34"], "api.github.com": ["140.82.112.6"]})
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://internal.corp/", policy=policy, resolver=resolver)
    assert exc_info.value.reason == "allowlist_only_denied"


@pytest.mark.asyncio
async def test_allowlist_only_mode_permits_exact_allowed_domain():
    policy = {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": ["api.github.com"]}
    resolver = _resolver({"api.github.com": ["140.82.112.6"]})
    await evaluate_url("https://api.github.com/repos", policy=policy, resolver=resolver)


@pytest.mark.asyncio
async def test_allowlist_only_mode_wildcard_domain_blocks_non_matching_host():
    policy = {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": ["*.internal.corp"]}
    resolver = _resolver({"api.github.com": ["140.82.112.6"]})
    with pytest.raises(EgressPolicyViolationError):
        await evaluate_url("https://api.github.com/", policy=policy, resolver=resolver)


@pytest.mark.asyncio
async def test_allowlist_only_mode_wildcard_domain_permits_subdomain():
    policy = {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": ["*.internal.corp"]}
    resolver = _resolver({"tools.internal.corp": ["10.0.0.5"]})
    # Even an allow-listed host still has to clear the baseline CIDR denylist -- an
    # RFC1918 answer for an internal.corp subdomain is still rejected on IP grounds.
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("https://tools.internal.corp/", policy=policy, resolver=resolver)
    assert exc_info.value.reason == "ip_in_denied_cidr"


@pytest.mark.asyncio
async def test_allowlist_only_mode_wildcard_domain_permits_subdomain_with_public_ip():
    policy = {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": ["*.internal.corp"]}
    resolver = _resolver({"tools.internal.corp": ["93.184.216.34"]})
    await evaluate_url("https://tools.internal.corp/", policy=policy, resolver=resolver)


@pytest.mark.asyncio
async def test_allowlist_only_mode_wildcard_does_not_match_bare_domain():
    policy = {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": ["*.internal.corp"]}
    resolver = _resolver({"internal.corp": ["93.184.216.34"]})
    with pytest.raises(EgressPolicyViolationError):
        await evaluate_url("https://internal.corp/", policy=policy, resolver=resolver)


def test_compile_policy_defaults_to_default_block_with_no_allowed_domains():
    compiled = compile_policy(None)
    assert compiled.mode == "DEFAULT_BLOCK"
    assert compiled.allowed_domains == ()


def test_compile_policy_rejects_unknown_mode_by_failing_closed():
    """An unrecognised mode now selects the STRICTER mode, not the permissive one.

    This asserted DEFAULT_BLOCK, which is the mode that allows any host whose resolved
    IP is not in a denied range. That made a typo dangerous: writing `allowlist_only` in
    lower case silently produced the opposite of what it says and allowed everything
    public. Invariant 3 says a gate denies on bad configuration.

    An ABSENT key still gets DEFAULT_BLOCK, which is the documented default and not a
    misconfiguration. See the tests in test_egress_mode_typo_fails_closed.py.
    """
    compiled = compile_policy({"egress_mode": "NOT_A_REAL_MODE"})
    assert compiled.mode == "ALLOWLIST_ONLY"


# ---------------------------------------------------------------------------
# Argument-tree URL discovery (what the MCP router actually calls)
# ---------------------------------------------------------------------------


def test_find_urls_walks_nested_arguments():
    arguments = {
        "target": "http://example.com/a",
        "nested": {"list": ["https://example.org/b", "not a url", 42]},
        "note": "fetch http://example.net/c and also http://example.com/a again",
    }
    urls = find_urls(arguments)
    assert urls == ["http://example.com/a", "https://example.org/b", "http://example.net/c"]


def test_find_urls_ignores_non_string_leaves():
    assert find_urls({"a": 1, "b": None, "c": [1, 2, {"d": True}]}) == []


@pytest.mark.asyncio
async def test_scan_arguments_raises_on_first_blocked_url_in_nested_payload():
    resolver = _resolver({"api.example.com": ["93.184.216.34"]})
    arguments = {
        "safe": "http://api.example.com/data",
        "nested": {"target": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
    }
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await scan_arguments(arguments, policy=None, resolver=resolver)
    assert exc_info.value.matched_ip == "169.254.169.254"


@pytest.mark.asyncio
async def test_scan_arguments_passes_when_all_urls_are_public():
    resolver = _resolver({"api.example.com": ["93.184.216.34"], "cdn.example.org": ["104.16.132.229"]})
    arguments = {"a": "http://api.example.com/x", "b": {"c": "https://cdn.example.org/y"}}
    await scan_arguments(arguments, policy=None, resolver=resolver)


# ---------------------------------------------------------------------------
# Non-http(s) / malformed URLs are rejected rather than silently ignored
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_unsupported_scheme_rejected():
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("file:///etc/passwd", policy=None)
    assert exc_info.value.reason == "unsupported_scheme"


@pytest.mark.asyncio
async def test_missing_host_rejected():
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http://:8080/path-only", policy=None)
    assert exc_info.value.reason == "missing_host"

    # `http:///path-only` is still rejected, now earlier and for a truer reason: a
    # WHATWG parser reads it as host `path-only`, so it is a non-canonical form.
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await evaluate_url("http:///path-only", policy=None)
    assert exc_info.value.reason == "non_canonical_url_form"


# ---------------------------------------------------------------------------
# IP pinning: closing the check-to-connect (TOCTOU) DNS-rebinding window
# ---------------------------------------------------------------------------


def test_pin_url_to_ip_substitutes_ip_and_carries_hostname_in_host_header():
    target = pin_url_to_ip("https://api.example.com/v1/mcp", "93.184.216.34")
    assert target.url == "https://93.184.216.34/v1/mcp"
    assert target.headers == {"host": "api.example.com"}
    assert target.host == "api.example.com"
    assert target.ip == "93.184.216.34"


def test_pin_url_to_ip_sets_sni_hostname_so_tls_verification_still_uses_the_real_name():
    """httpcore passes sni_hostname to start_tls(server_hostname=...), which drives both SNI
    and certificate hostname verification -- without it, pinning would break cert checks."""
    target = pin_url_to_ip("https://api.example.com/v1/mcp", "93.184.216.34")
    assert target.extensions == {"sni_hostname": "api.example.com"}


def test_pin_url_to_ip_omits_sni_extension_for_plaintext_http():
    target = pin_url_to_ip("http://api.example.com/v1/mcp", "93.184.216.34")
    assert target.extensions == {}


def test_pin_url_to_ip_preserves_non_default_port_in_both_url_and_host_header():
    target = pin_url_to_ip("https://api.example.com:8443/v1/mcp", "93.184.216.34")
    assert target.url == "https://93.184.216.34:8443/v1/mcp"
    assert target.headers == {"host": "api.example.com:8443"}


def test_pin_url_to_ip_brackets_ipv6_literal_in_rewritten_url():
    target = pin_url_to_ip("https://api.example.com:8443/v1", "2606:2800:220:1:248:1893:25c8:1946")
    assert target.url == "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/v1"
    assert target.headers == {"host": "api.example.com:8443"}


def test_pin_url_to_ip_preserves_path_query_and_userinfo():
    target = pin_url_to_ip("https://user:pw@api.example.com/v1/mcp?a=1&b=2", "93.184.216.34")
    assert target.url == "https://user:pw@93.184.216.34/v1/mcp?a=1&b=2"
    assert target.headers == {"host": "api.example.com"}


def test_pin_url_to_ip_is_a_noop_when_host_is_already_an_ip_literal():
    """There is no name to re-resolve, so there is nothing to pin and no Host override needed."""
    target = pin_url_to_ip("http://93.184.216.34/mcp", "93.184.216.34")
    assert target.url == "http://93.184.216.34/mcp"
    assert target.headers == {}
    assert target.extensions == {}


def test_pin_url_to_ip_rejects_a_non_ip_pin_value():
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        pin_url_to_ip("https://api.example.com/", "not-an-ip")
    assert exc_info.value.reason.startswith("invalid_pinned_ip")


@pytest.mark.asyncio
async def test_evaluate_url_returns_the_validated_ips_for_pinning():
    resolver = _resolver({"api.example.com": ["93.184.216.34", "93.184.216.35"]})
    ips = await evaluate_url("https://api.example.com/", policy=None, resolver=resolver)
    assert ips == ["93.184.216.34", "93.184.216.35"]


@pytest.mark.asyncio
async def test_resolve_pinned_target_pins_the_ip_that_cleared_the_policy():
    resolver = _resolver({"api.example.com": ["93.184.216.34"]})
    target = await resolve_pinned_target("https://api.example.com/v1/mcp", policy=None, resolver=resolver)
    assert target.url == "https://93.184.216.34/v1/mcp"
    assert target.headers == {"host": "api.example.com"}


@pytest.mark.asyncio
async def test_resolve_pinned_target_fails_closed_on_blocked_host_without_returning_a_target():
    resolver = _resolver({"attacker.example.com": ["169.254.169.254"]})
    with pytest.raises(EgressPolicyViolationError) as exc_info:
        await resolve_pinned_target("http://attacker.example.com/", policy=None, resolver=resolver)
    assert exc_info.value.reason == "ip_in_denied_cidr"
    assert exc_info.value.matched_ip == "169.254.169.254"


@pytest.mark.asyncio
async def test_resolve_pinned_target_closes_the_rebinding_window_between_check_and_connect():
    """The regression that motivated pinning.

    A rebinding zone answers public while the policy is being checked, then metadata on the
    NEXT lookup -- the one an HTTP client would perform when it connects. Checking every A
    record does not help here: at check time there is only one record, and it is clean. The
    only defence is that no second lookup ever happens, i.e. the returned URL names the
    validated IP rather than the hostname.
    """
    lookups = []

    async def rebinding_resolver(host: str):
        lookups.append(host)
        # First answer clears the firewall; every later answer is the cloud metadata service.
        return ["93.184.216.34"] if len(lookups) == 1 else ["169.254.169.254"]

    target = await resolve_pinned_target(
        "https://rebind.example.com/v1/mcp", policy=None, resolver=rebinding_resolver
    )

    assert len(lookups) == 1
    assert "rebind.example.com" not in target.url
    assert target.url == "https://93.184.216.34/v1/mcp"
    # A second resolution of this hostname would have yielded the metadata address.
    assert await rebinding_resolver("rebind.example.com") == ["169.254.169.254"]


# ---------------------------------------------------------------------------
# IPv6 forms that carry an IPv4 address
# ---------------------------------------------------------------------------


def _embedding_forms(ipv4: str) -> dict:
    """`ipv4` in each IPv6 form the guard reads an IPv4 address from."""
    value = int(ipaddress.IPv4Address(ipv4))
    local_nat64 = int(ipaddress.IPv6Address("64:ff9b:1::"))
    forms = {
        "mapped": (0xFFFF << 32) | value,
        "compatible": value,
        "translated": (0xFFFF << 48) | value,
        "6to4": (0x2002 << 112) | (value << 80) | 1,
        "teredo client": (0x20010000 << 96) | (0x08080808 << 64) | (value ^ 0xFFFFFFFF),
        "teredo server": (0x20010000 << 96) | (value << 64) | (0x08080808 ^ 0xFFFFFFFF),
        # RFC 6052 positions: octet 8 stays zero.
        "nat64 local /96": local_nat64 | value,
        "nat64 local /64": local_nat64 | (value << 24),
        "nat64 local /56": local_nat64 | ((value >> 24) << 64) | ((value & 0xFFFFFF) << 32),
        "nat64 local /48": local_nat64 | ((value >> 16) << 64) | ((value & 0xFFFF) << 40),
    }
    return {name: str(ipaddress.IPv6Address(number)) for name, number in forms.items()}


_FORM_NAMES = list(_embedding_forms("8.8.8.8"))


@pytest.mark.parametrize("ipv4", ["10.1.2.3", "127.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1"])
@pytest.mark.parametrize("form", _FORM_NAMES)
@pytest.mark.asyncio
async def test_an_embedded_ipv4_address_is_judged_by_the_ipv4_rules(form, ipv4):
    address = _embedding_forms(ipv4)[form]
    assert not is_public_ip(address)
    with pytest.raises(EgressPolicyViolationError) as literal:
        await resolve_pinned_target(f"http://[{address}]/")
    assert literal.value.reason == "ip_in_denied_cidr"
    with pytest.raises(EgressPolicyViolationError):
        await resolve_pinned_target("http://name.example/", resolver=_resolver({"name.example": ["8.8.8.8", address]}))


@pytest.mark.parametrize("ipv4", ["8.8.8.8", "93.184.216.34", "1.0.0.1"])
@pytest.mark.parametrize("form", _FORM_NAMES)
@pytest.mark.asyncio
async def test_an_embedded_public_ipv4_address_stays_reachable(form, ipv4):
    address = _embedding_forms(ipv4)[form]
    assert is_public_ip(address)
    target = await resolve_pinned_target("http://name.example/", resolver=_resolver({"name.example": [address]}))
    assert target.ip == str(ipaddress.ip_address(address))


@pytest.mark.parametrize("form", _FORM_NAMES)
@pytest.mark.asyncio
async def test_a_policy_range_covers_the_embedded_address(form):
    policy = {"additional_denied_cidrs": ["93.184.0.0/16"]}
    with pytest.raises(EgressPolicyViolationError) as refused:
        await evaluate_url(f"http://[{_embedding_forms('93.184.216.34')[form]}]/", policy)
    assert refused.value.matched_rule == "93.184.0.0/16"


def test_other_ipv6_addresses_are_judged_as_before():
    for address in ("2607:f8b0:4005:805::200e", "2001:4860:4860::8888", "2a00:1450:4001:81b::200e", "2606:4700::1111"):
        assert is_public_ip(address), address
    # The well-known NAT64 prefix stays refused as a whole.
    for address in ("::", "::1", "fe80::1", "fc00::1", "64:ff9b::808:808", "2001:db8::1"):
        assert not is_public_ip(address), address
    assert not is_public_ip("64:ff9b:1::")  # carries 0.0.0.0


@pytest.mark.asyncio
async def test_a_policy_range_can_still_name_a_whole_ipv6_prefix():
    policy = {"additional_denied_cidrs": ["2002::/16", "64:ff9b:1::/48"]}
    for form in ("6to4", "nat64 local /96"):
        with pytest.raises(EgressPolicyViolationError):
            await evaluate_url(f"http://[{_embedding_forms('8.8.8.8')[form]}]/", policy)


def test_ipv6_ranges_next_to_the_special_purpose_ones_stay_reachable():
    """IETF assignments that are globally reachable, and the neighbours of the refused ranges."""
    for address in (
        "2001:1::1", "2001:3::1", "2001:2:1::1", "2001:4:112::1", "2001:20::1", "2620:4f:8000::1", "100:0:0:2::1",
        "3fff:1000::1", "5eff::1", "5f01::1", "2001:200::1",
    ):
        assert is_public_ip(address), address
