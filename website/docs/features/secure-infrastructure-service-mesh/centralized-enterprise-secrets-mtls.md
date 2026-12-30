# Vault Secrets and mTLS

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The proxy can retrieve its provider keys and its encryption key from HashiCorp Vault at startup. Separately, it can present a client certificate (mTLS) to the LLM provider or gateway. This centralizes secret management but does not eliminate all secret-exposure risks in the deployment environment.

## How It Works
Rather than mounting static, plaintext credentials (like Kubernetes ConfigMaps) that can be easily copied, the proxy fetches secrets dynamically.

1. **Vault Authentication:** At startup, the proxy authenticates to HashiCorp Vault using a Kubernetes Service Account Token or Vault AppRole.
2. **In-Memory Hydration:** Retrieved secrets are kept in process memory and used as the provider keys (such as `OPENAI_API_KEY` or `UPSTREAM_API_KEY`) and as `SHIELD_ENCRYPTION_KEY` and, from 1.18.0, `STORED_VALUES_ENCRYPTION_KEYS`. Other settings, `REDIS_URL` included, are not read from Vault. They are not intentionally written to disk.
3. **mTLS Transport:** With `OUTBOUND_CLIENT_CERT` and `OUTBOUND_CLIENT_KEY`, the proxy presents a client certificate on its calls to the LLM provider. The two files come from disk, not from Vault. There is no setting for a client certificate to Redis. See [TLS and mTLS](tls-mtls-support.md).

```mermaid
flowchart TD
    A[Proxy Startup] -->|Authenticate (K8s Token)| B(HashiCorp Vault)
    B -->|Return Secrets| C[Keys in Memory]
    C --> D(Call the LLM Provider)
    F[Client certificate files] -->|mTLS, if set| D
```

## Performance Profile
- **Overhead:** Vault authentication and fetching secrets add latency to the startup sequence. The periodic refresh consumes minor asynchronous CPU cycles.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ENABLE_VAULT_SECRETS` | Turns the Vault integration on (default `false`). | [View in deployment.md](/docs/deployment) |
| `VAULT_ADDR` | The URL of the HashiCorp Vault cluster. | [View in deployment.md](/docs/deployment) |
| `VAULT_SECRET_PATH` | The path of the key-value secret to read, for example `secret/data/llm-shield/keys`. Without it nothing is fetched. | [View in deployment.md](/docs/deployment) |
| `VAULT_AUTH_METHOD` | The authentication mechanism (`KUBERNETES`, `APPROLE` or `TOKEN`, in capital letters; the default is `TOKEN`). | [View in deployment.md](/docs/deployment) |
| `OUTBOUND_CLIENT_CERT`, `OUTBOUND_CLIENT_KEY` | The client certificate and key files for calls to the LLM provider. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Periodic Refresh:** A background task reads the secret again every `VAULT_REFRESH_INTERVAL_SECONDS` (default 300). If a read fails, the proxy keeps the secrets it already loaded. It does not renew Vault leases.
* **Startup Failure:** If Vault is unreachable or authentication fails, the proxy will fail to start. Test your deployment's behavior during Vault outages.
* **Memory Exposure:** Secrets are not written to disk by the application, but they reside in memory. Core dumps, swap space, hypervisor snapshots, or compromised host OS access can still expose them.

## FAQ

**Q: Does it support AWS Secrets Manager or Azure Key Vault natively?**
A: No. HashiCorp Vault is the only one supported natively. To use AWS/Azure, you must use standard Kubernetes Secrets integrations (like External Secrets Operator) to mount them into the environment, bypassing the native Vault integration.

## Practical Effect
This feature shifts credential management out of static files and into a centralized, auditable Vault instance. You must still secure the proxy's runtime memory and execution environment.

## Related Tests
Tests: [`tests/test_vault_mtls.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_vault_mtls.py).
