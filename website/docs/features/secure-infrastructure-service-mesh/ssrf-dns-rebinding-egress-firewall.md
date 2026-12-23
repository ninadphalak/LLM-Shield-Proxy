# SSRF & DNS-Rebinding Egress Firewall

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **SSRF & DNS-Rebinding Egress Firewall** scans `tools/call` arguments on the `/v1/mcp` route for HTTP/HTTPS URLs. It protects internal networks by resolving the hostnames and blocking the tool execution if any resolved IP address belongs to a restricted internal subnet.

## How It Works
If a language model hallucinates or is prompted to use a "fetch" tool against an internal IP (like `169.254.169.254` or `10.0.0.1`), this constitutes Server-Side Request Forgery (SSRF). The egress firewall blocks this.

1. **AST-Walk Discovery:** The proxy recursively scans the raw `tools/call` arguments (string values and object keys, at every depth) for `http(s)://` strings *before* any other sanitization occurs.
2. **Comprehensive DNS Resolution:** The proxy resolves the hostname to *all* associated A/AAAA records. If an attacker's DNS server returns one public IP and one private IP (a rebinding attack technique), the firewall evaluates all of them and blocks the request if *any* record is in a denied CIDR block.
3. **Pinning the IP:** To prevent Time-To-Live (TTL) DNS rebinding attacks, the proxy connects directly to the validated IP address rather than re-resolving the hostname. The original hostname is passed in the `Host` header and TLS SNI extension to maintain virtual-host routing.
4. **Baseline Denylist:** By default, RFC 1918 (10.x, 172.16.x, 192.168.x), loopback (127.x), and cloud metadata (169.254.x) ranges are blocked for every URL a client sends. No role setting opens them. `UPSTREAM_MCP_BASE_URL`, the MCP server the operator configures, may be in `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8`, `::1` or `fc00::/7`. These known metadata addresses inside those ranges are refused for it too: `100.100.100.200`, `fd00:ec2::/32`, `fd20:ce::254`, `fd00:c1::a9fe:a9fe`, `fd00:42::42`, `fd00:a9fe:a9fe::1`. So are the names `metadata.google.internal` and `metadata.goog`, and all other denied ranges. An address inside the open ranges that is not in this list is treated as an ordinary private address.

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
Per-tenant tuning is managed via `policies.yaml`, not environment variables. The file is enough: the role of the caller's key applies to its `/v1/mcp` calls. When OPA, Vault, the key's own policy in Redis or a resolver of your own supplies the tool policy, put these keys there instead. See [which source answers](/docs/pluggable-rbac-engine#which-source-answers).

```yaml
roles:
  data_analyst:
    allowed_tools: [fetch_url]
    egress_mode: ALLOWLIST_ONLY
    allowed_domains: ["*.internal.corp", "api.github.com"]
    additional_denied_cidrs: ["10.50.0.0/16"] 
```
* `egress_mode`: `DEFAULT_BLOCK` (blocks internal CIDRs) or `ALLOWLIST_ONLY` (requires domain match first). With `ALLOWLIST_ONLY`, `allowed_domains` must also name the host of the MCP server itself.

## Implementation Details & Edge Cases
* **Fail-Closed Semantics:** If DNS resolution times out, errors (NXDOMAIN), or returns zero records, the proxy blocks the request. For the host in `UPSTREAM_MCP_BASE_URL` the answer is then HTTP 503.
* **IPv4-Mapped IPv6 Bypass:** The firewall automatically unwraps addresses like `::ffff:169.254.169.254` to their IPv4 equivalent before checking the CIDR ranges, closing a common bypass technique.
* **Other IPv6 Forms That Carry an IPv4 Address:** For 6to4 (`2002::/16`), Teredo (`2001::/32`, server and client address), IPv4-compatible (`::/96`), IPv4-translated (`::ffff:0:0:0/96`) and local-use NAT64 (`64:ff9b:1::/48`) addresses, the firewall also reads the IPv4 address inside and checks it against the same ranges, `additional_denied_cidrs` included. An address that carries a public IPv4 address passes. A local-use NAT64 address does not state its prefix length, so the lengths 48, 56, 64 and 96 are all read, and one denied reading is enough to refuse it. The well-known NAT64 prefix `64:ff9b::/96` is refused as a whole. On the provider routes, `X-Upstream-Base-Url` is checked the same way against the baseline ranges only: `additional_denied_cidrs` applies on `/v1/mcp` only.
* **Special-Purpose IPv6 Ranges:** Besides loopback, link-local, unique-local, multicast and documentation addresses, the firewall refuses site-local (`fec0::/10`), benchmarking (`2001:2::/48`), the dummy prefix (`100:0:0:1::/64`), the second documentation range (`3fff::/20`) and segment routing identifiers (`5f00::/16`). This holds for a URL in a call, for the MCP server address (`X-Shield-Upstream-URL` and `UPSTREAM_MCP_BASE_URL`), and for `X-Upstream-Base-Url` and `X-Shield-Fallback-Url`.
* **The Host a Client Would Call:** HTTP clients accept white space, quotes, `<` and `>` in the user name of a URL and call the host after the last `@`. When a whole value or key starts with `http:` or `https:` and an `@` comes before the first `/`, `?` or `#` behind the scheme, the firewall reads that host too. Every rule applies to it: a denied address, a name that does not resolve, and `ALLOWLIST_ONLY`. The call is refused when that host is neither a plain name nor an address, as in the template `https://${USER}:${PASS}@${HOST}/db`. When white space follows the last `@` there, as in `https://example.com ask bob@example.org please`, the value is a sentence and is read as longer text. A URL inside longer text is read up to white space, a quote, `<` or `>`, and a host after a later `@` is not read there.
* **Signs After a Host Name:** When the whole value is a URL, a quote, `<` or `>` follows its host directly and no white space comes before the next `/`, `?`, `#` or `\` or the end of the value, the call is refused. With white space there (`http://example.com's page`), and in longer text, such a sign ends the URL.
* **Hosts That Only Some Clients Read:** The firewall also checks these hosts. They only add to the check.
  * *Looked up in DNS:* a name with a dot that starts with `_` or `-` (`http://_x.example.com/`), and a name with a dot that a browser or Node calls after it drops or maps characters outside ASCII (UTS 46). A denied address, or a lookup that fails or times out, refuses the call. A name that does not exist passes. With `ALLOWLIST_ONLY`, a name that is not on the list is refused without a lookup. The mapping follows the Unicode tables of the installed `idna` package, so a character newer than those tables is not mapped.
  * *Checked without a lookup:* what curl calls for `{a,b}` and `[1-9]` in a host that starts with a brace or a sign, and names without a dot. A denied address, `localhost` or a name that ends in `.localhost`, `metadata.google.internal` or `metadata.goog` refuses the call. With `ALLOWLIST_ONLY`, an address, or a name with a dot from a list or a range, that is not on the list refuses the call. All other names pass, so the templates `https://__HOST__/` and `https://{self.host}/` are forwarded, with an allowlist too.
  * *Three limits:* one curl pattern may stand for 100 hosts and be 253 characters long when it holds a list or a range, all different patterns in a call, a single word in braces included, may stand for 1000 hosts, and 32 different added names in a call may need a lookup. A call that exceeds one of them is refused.
* **Markdown Links:** Both URLs of `[https://example.com](https://example.com)` are checked, and a bracket after the host is not read as part of it. A URL that cannot be parsed refuses the call.

## Practical Effect
This firewall ensures that tools executed via the proxy cannot be weaponized by the LLM to scan or exfiltrate data from your internal, private networks or cloud metadata endpoints.

## Worked Example
[MCP Egress Screening: A Worked Example](/docs/guides/mcp-egress-screening) goes through the ten properties this firewall holds, each with the test that holds it, and names what it does not do.

## Related Tests
Tests: 
- `tests/test_egress_guard.py`
- `tests/test_mcp_routing.py`
