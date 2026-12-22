# SSRF & DNS-Rebinding Egress Firewall

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **SSRF & DNS-Rebinding Egress Firewall** scans `tools/call` arguments on the `/v1/mcp` route for HTTP/HTTPS URLs. It protects internal networks by resolving the hostnames and blocking the tool execution if any resolved IP address belongs to a restricted internal subnet.

## How It Works
If a language model hallucinates or is prompted to use a "fetch" tool against an internal IP (like `169.254.169.254` or `10.0.0.1`), this constitutes Server-Side Request Forgery (SSRF). The egress firewall blocks this.

1. **AST-Walk Discovery:** The proxy recursively scans the raw `tools/call` arguments (string values and object keys, at every depth) for `http(s)://` strings *before* any other sanitization occurs.
2. **Comprehensive DNS Resolution:** The proxy resolves the hostname to *all* associated A/AAAA records. If an attacker's DNS server returns one public IP and one private IP (a rebinding attack technique), the firewall evaluates all of them and blocks the request if *any* record is in a denied CIDR block.
3. **Pinning the IP:** To prevent Time-To-Live (TTL) DNS rebinding attacks, the proxy connects directly to the validated IP address rather than re-resolving the hostname. The original hostname is passed in the `Host` header and TLS SNI extension to maintain virtual-host routing.
4. **Baseline Denylist:** By default, RFC 1918 (10.x, 172.16.x, 192.168.x), loopback (127.x), and cloud metadata (169.254.x) ranges are unconditionally blocked.

```mermaid
sequenceDiagram
    participant Agent as AI Agent
    participant Shield as Proxy (/v1/mcp)
    participant DNS as Resolver
    
    Agent->>Shield: tools/call {url: "http://rebind.example.com/"}
    Shield->>DNS: resolve ALL records
    DNS-->>Shield: [93.184.216.34, 169.254.169.254]
    Note over Shield: One record is in a denied CIDR
    Shield-->>Agent: JSON-RPC error -32003 (SSRF Violation)
```

## Performance Profile
- **Overhead:** DNS resolution happens asynchronously. A slow DNS server will add latency to the request. The firewall uses a strict `wait_for` timeout to prevent hanging the event loop.

## Configuration Flags
Per-tenant tuning is managed via `policies.yaml`, not environment variables.

```yaml
roles:
  data_analyst:
    allowed_tools: [fetch_url]
    egress_mode: ALLOWLIST_ONLY
    allowed_domains: ["*.internal.corp", "api.github.com"]
    additional_denied_cidrs: ["10.50.0.0/16"] 
```
* `egress_mode`: `DEFAULT_BLOCK` (blocks internal CIDRs) or `ALLOWLIST_ONLY` (requires domain match first).

## Implementation Details & Edge Cases
* **Fail-Closed Semantics:** If DNS resolution times out, errors (NXDOMAIN), or returns zero records, the proxy blocks the request.
* **IPv4-Mapped IPv6 Bypass:** The firewall automatically unwraps addresses like `::ffff:169.254.169.254` to their IPv4 equivalent before checking the CIDR ranges, closing a common bypass technique.
* **Other IPv6 Forms That Carry an IPv4 Address:** For 6to4 (`2002::/16`), Teredo (`2001::/32`, server and client address), IPv4-compatible (`::/96`), IPv4-translated (`::ffff:0:0:0/96`) and local-use NAT64 (`64:ff9b:1::/48`) addresses, the firewall also reads the IPv4 address inside and checks it against the same ranges, `additional_denied_cidrs` included. An address that carries a public IPv4 address passes. A local-use NAT64 address does not state its prefix length, so the lengths 48, 56, 64 and 96 are all read, and one denied reading is enough to refuse it. The well-known NAT64 prefix `64:ff9b::/96` is refused as a whole. On the provider routes, `X-Upstream-Base-Url` is checked the same way against the baseline ranges only: `additional_denied_cidrs` applies on `/v1/mcp` only.
* **Special-Purpose IPv6 Ranges:** Besides loopback, link-local, unique-local, multicast and documentation addresses, the firewall refuses site-local (`fec0::/10`), benchmarking (`2001:2::/48`), the dummy prefix (`100:0:0:1::/64`), the second documentation range (`3fff::/20`) and segment routing identifiers (`5f00::/16`). This holds for a URL in a call, for the MCP server address (`X-Shield-Upstream-URL` and `UPSTREAM_MCP_BASE_URL`), and for `X-Upstream-Base-Url` and `X-Shield-Fallback-Url`.
* **The Host a Client Would Call:** HTTP clients accept white space, quotes, `<` and `>` in the user name of a URL and call the host after the last `@`. The firewall checks that host too.
  * When the whole value is the URL, every rule applies to that host: a denied address, a name that does not resolve, and `ALLOWLIST_ONLY`.
  * When the URL stands in longer text and no white space comes between it and the `@`, every rule applies as well.
  * When the URL stands in longer text and white space comes before the `@`, as in `see http://example.com and mail bob@example.org`, the part after the `@` is usually an e-mail address. It is not looked up and not held against the allowlist. The call is refused only when an address on the deny list is written there in full (four parts, or IPv6 in brackets), or the name is `localhost`, `metadata.google.internal` or `metadata.goog`.
* **Signs in a Host Name:** A URL whose host starts with a sign, such as `http://_x.example.com/`, is checked like any other URL. A host whose last label holds a sign such as `$`, `{` or `(` is treated as a template and is not looked up. This is a limit: a tool that expands such text itself can reach the host inside. A template such as `https://$NAME.example.com/` passes when there is no such name; under `ALLOWLIST_ONLY` it has to match the list. When the whole value is a URL, a quote, `<` or `>` follows its host directly and no white space comes before the next `/`, `?`, `#` or `\` or the end of the value, the call is refused. With white space there (`http://example.com's page`), and in longer text, such a sign ends the URL.
* **Markdown Links:** Both URLs of `[https://example.com](https://example.com)` are checked, and a bracket after the host is not read as part of it. A URL that cannot be parsed refuses the call.

## Practical Effect
This firewall ensures that tools executed via the proxy cannot be weaponized by the LLM to scan or exfiltrate data from your internal, private networks or cloud metadata endpoints.

## Worked Example
[MCP Egress Screening: A Worked Example](/docs/guides/mcp-egress-screening) goes through the ten properties this firewall holds, each with the test that holds it, and names what it does not do.

## Related Tests
Tests: 
- `tests/test_egress_guard.py`
- `tests/test_mcp_routing.py`
