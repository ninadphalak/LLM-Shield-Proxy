# Pluggable RBAC Engine

LLM-Shield-Proxy separates MCP tool policy storage from request-time enforcement. A resolver interface determines the allowed and blocked tools for a given virtual key, and the router applies that decision before forwarding the tool call upstream.

## Resolver Interface

All resolvers implement the `BasePolicyResolver` asynchronous interface:

```python
from abc import ABC, abstractmethod

class BasePolicyResolver(ABC):
    @abstractmethod
    async def resolve_policy(self, virtual_key: str) -> dict:
        """Return allowed and blocked tool scopes for this key."""
        pass
```

## Available Resolvers

- **Policies file (default):** Uses the caller's role in [`policies.yaml`](/docs/policies). The file is enough: no Python code is needed. A saved change applies to tool rules at the next reload check.
- **Redis:** Reads the key's own policy from `shield:rbac:<key>`. A key without one gets its role in the policies file.
- **OPA:** Requests a decision from an Open Policy Agent (OPA) endpoint, and keeps it in memory for `RBAC_CACHE_TTL_SECONDS`.
- **Vault:** Reads policies from HashiCorp Vault, and keeps them in memory for `RBAC_CACHE_TTL_SECONDS`.
- **Custom:** You can implement and inject your own `BasePolicyResolver`.

## Which Source Answers

The first line that applies decides the whole tool policy of a call. Two sources are never combined.

1. A resolver you wire in Python answers for every key.
2. OPA, when `OPA_URL` is set, answers for every key.
3. Vault, when `ENABLE_VAULT_SECRETS`, `VAULT_ADDR` and `VAULT_TOKEN` are set, answers for every key.
4. The key's own policy in Redis, when `REDIS_URL` is set and `shield:rbac:<key>` exists. `{}` is a policy with empty lists.
5. The caller's role in the policies file: the role of its key, otherwise `default_role`.
6. None of these: a policy with empty lists.

`REDIS_URL` set for sessions and rate limits only does not hide the policies file. With OPA or Vault, the tool rules in the file are not used, and the proxy logs a warning at start-up when the file has some. The role's other settings, such as `RATE_LIMIT_RPM`, always come from the file.

## Request Behavior

The router resolves the policy per request.
- **Allowlist defined:** Any unlisted tool is denied.
- **Empty allowlist:** All tools are denied by default (`DENY_ALL`).
- **Blocklist-only mode:** Setting `MCP_EMPTY_ALLOWLIST_MODE=BLOCKLIST_ONLY` allows any tool not explicitly blocked. *Note: This emits a critical startup warning as it violates secure-by-default principles.*
