# Agent Identity Enforcer

The Agent Identity Enforcer validates configured workload-identity and proof-of-possession inputs before supported agent operations. Its assurance depends on issuer trust, key custody, audience and claim validation, replay storage, clock handling, and deployment configuration.

## Architectural Overview

By default, LLM-Shield-Proxy authenticates clients with virtual API keys. When enabled, the
Agent Identity Enforcer also requires a signed workload JWT and a Demonstrating Proof-of-Possession
(DPoP) proof for supported agent operations.

This middleware validates proofs using cached JSON Web Key Sets (JWKS), enforces per-tenant policies, and records validated identity metadata in a signed sequential SHA-256 audit chain.

### Request Flow Diagram

```mermaid
sequenceDiagram
    participant Agent as Autonomous Agent
    participant Enforcer as Agent Identity Enforcer
    participant Audit as Signed AuditLogger
    participant LLM as Upstream LLM

    Agent->>Enforcer: HTTP Request (DPoP + JWT)

    alt Missing/Invalid Proofs
        Enforcer-->>Agent: HTTP 401 Unauthorized (Connection Dropped)
    else Proofs Validated
        Enforcer->>Enforcer: Cryptographically verify JWT via cached JWKS
        Enforcer->>Enforcer: Resolve tenant policy
        Enforcer->>Audit: Record agent_identity_claim in signed chain
        Enforcer->>LLM: Forward sanitized request
        LLM-->>Agent: HTTP Response
    end
```

## Configuration

To globally configure the Enforcer, set the environment variable to one of the following 3 states:
```env
AGENT_IDENTITY_ENFORCER="off"
```
* `"off"`: The identity-enforcement middleware does not require these proofs (default); other authentication layers may still apply.
* `"lenient"`: Verifies the base JWT/Identity and signature, but skips the strict DPoP URI (htu) and Method (htm) validations.
* `"strict"`: Validates the configured JWT and DPoP checks, including `cnf.jkt`, method, URI, freshness, and replay state. It protects that authentication path only; issuer/audience policy, key discovery, cache behavior, proxies, and authorization remain separate boundaries.

Write the three words in lower case. The setting also takes the usual boolean words, in any
case: `true`, `on`, `yes`, `t`, `y` and `1` mean `"strict"`, and `false`, `off`, `no`, `f`, `n`
and `0` mean `"off"`.
A value that is none of these, such as `STRICT` or an empty environment variable, stops the start
with an error that names the setting. In `config.yaml`, a key with no value counts as not set, and
`STARTUP_SETTINGS_FILE_CHECK=warn` starts the proxy without a file that holds such a value.

In a role, only the three lower-case words and YAML booleans count (`true`, `false`, and an
unquoted `on`, `off`, `yes` or `no`). Any other value, `"OFF"`, `0` and no value included, stops the
start. On a reload the policy in force stays and one error is logged.

When the Enforcer is on (`"lenient"` or `"strict"`), it also needs:

```env
ALLOWED_ISSUERS=["https://issuer.example.com"]
ALLOWED_AUDIENCES=["https://shield.example.com"]
# Optional: the proxy's canonical external origin (plus any path prefix).
PUBLIC_BASE_URL=https://shield.example.com
```

* **Issuer allowlist:** a token whose `iss` is not in `ALLOWED_ISSUERS` (or the role's
  `allowed_issuers`) is rejected. The `iss` must equal a configured issuer, character for
  character, trailing slash included. In a role, one string is read as a list with one entry;
  write several issuers as a YAML list, not as one comma-separated string. The signing keys come
  from `/.well-known/jwks.json` under the configured issuer.
* **Audience is mandatory:** the token's `aud` must match the role's `allowed_audiences`, or
  the global `ALLOWED_AUDIENCES` when the role has none. If neither is set, every token is
  rejected with `401`, so a token a trusted issuer minted for another service cannot be
  replayed here.
* **`PUBLIC_BASE_URL` (optional):** when set, the DPoP `htu` claim is checked against this
  origin plus the request path. Without it, `htu` is compared with the request URL, whose host
  comes from the client's `Host` header. Set it when the proxy runs behind a load balancer or
  ingress, so the binding uses the URL clients actually call.

For per-tenant enforcement, configure your `policies.yaml`:
```yaml
virtual_keys:
  vk_tenant_alpha: "strict_agent_role"

roles:
  strict_agent_role:
    agent_identity_enforcer: "strict"
    allowed_issuers: ["https://issuer.example.com"]
    allowed_audiences: ["https://shield.example.com"]
```

The key must also be in `VALID_VIRTUAL_KEYS`, here `VALID_VIRTUAL_KEYS=vk_tenant_alpha`. The role's
`agent_identity_enforcer` is applied on the provider routes (chat, messages, responses, embeddings
and every other path the proxy forwards), on the `/v1/guard/*` API and on `/v1/mcp`.

Send three headers on each request: the proxy key in `X-Shield-Virtual-Key`, the agent's token in
`Authorization: Bearer`, and a new proof in `DPoP`:

```bash
curl https://shield.example.com/v1/chat/completions \
  -H "X-Shield-Virtual-Key: vk_tenant_alpha" \
  -H "Authorization: Bearer $AGENT_TOKEN" \
  -H "DPoP: $DPOP_PROOF" \
  -H "Content-Type: application/json" \
  -d '{"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Hello"}]}'
```

The proof's `htm` is `POST` and its `htu` is `https://shield.example.com/v1/chat/completions`. The
proxy puts the provider's key in place of the agent's token and removes `X-Shield-Virtual-Key`, so
neither reaches the provider.

On every route, when `X-Shield-Virtual-Key` has a value, the proxy reads the key from there and from
no other header. The role, the limits and the provider key all come from that one key. A value that
is not in `VALID_VIRTUAL_KEYS` is refused with `401`, whatever the other headers hold. An empty value
counts as not sent. With `OVERRIDE_CLIENT_AUTH=true` a wrong value is not refused: the caller is
served as `anonymous`, and its `Authorization`, `x-api-key`, `x-goog-api-key` and `api-key` headers
are not passed on. Without `UPSTREAM_API_KEY` the provider then answers `401`.

## DPoP Replay Protection (RFC 9449 §11.1)

Signature and freshness checks alone don't stop an eavesdropper from capturing a valid
`(Workload JWT, DPoP proof)` pair off the wire and replaying it verbatim for the rest of
the proof's freshness window -- the proof is still cryptographically valid, so signature
verification wouldn't catch it. The Enforcer closes that gap with a server-side replay
cache:

* Every DPoP proof should carry a `jti` claim. A proof with no `jti` is rejected outright,
  because the verifier cannot check that proof for reuse.
* On each request, the proxy computes `f"{jkt}:{jti}"` (the JWK thumbprint bound to the
  proof, plus its unique ID) and checks it against an in-memory `TTLCache` with a 420s TTL.
  A proof is fresh while its `iat` is at most 300s old, with 60s of clock skew allowed on
  each side, so a proof stays acceptable for up to 300 + 2 x 60 = 420s after the earliest
  moment it can be recorded. The TTL covers that whole window. A cache hit means this exact proof
  was already consumed -- the request is dropped with `HTTP 401 "DPoP proof replayed"`,
  even though the JWT, DPoP signature, `htm`/`htu` binding, and `cnf.jkt` thumbprint all
  check out.
* The check runs *after* signature and freshness validation but *before* the `cnf.jkt`
  binding check, so an unauthenticated caller can't cheaply flood the replay cache with
  garbage `jti` values before the proof has been verified at all.
* This is enforced regardless of `"lenient"` vs `"strict"` mode -- replay protection isn't
  part of the `htm`/`htu` tier that lenient mode relaxes.

Replay protection is per process. A proof can be replayed against another replica during the
TTL window because the cache is not shared through Redis. Use a single replica or sticky routing
if that limitation is acceptable. Multi-replica deployments that require cross-pod replay
detection need a shared store, such as Redis `SETNX` with the same 420-second TTL.

## In plain English

Shared API keys identify a tenant, not an individual agent process. The optional identity enforcer
requires each supported operation to carry a signed workload identity and a proof bound to the
request. The proxy validates both, applies policy, and records the decision metadata for later
review.

This improves attribution within the configured trust model. It does not prove who controlled the
agent, protect a stolen signing key, or replace authorization policy.
