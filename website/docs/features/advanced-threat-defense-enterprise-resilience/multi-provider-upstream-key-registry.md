# Multi-Provider Upstream Key Registry

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Multi-Provider Upstream Key Registry** manages provider API keys centrally within the proxy. Instead of distributing physical OpenAI or Anthropic API keys to developers, client applications authenticate to the proxy using a Virtual Key, and the proxy injects the correct provider key based on the target hostname.

## How It Works
Centralizing keys reduces the risk of key leakage in client code repositories, environments, and CI/CD pipelines.

1. **Client Virtualization:** Developers authenticate to the proxy using an internally managed `virtual_key_id` (e.g., an internal service token).
2. **Registry Mapping:** The proxy holds actual provider API keys in process memory, mapped to specific upstream hostnames.
3. **Header Injection:** Before sending the request upstream, the proxy strips any client-provided credential headers and injects the correct provider key for the destination hostname.

```mermaid
flowchart TD
    A[Client Request w/ Virtual Key] --> B(Proxy Router)
    B --> C(Target Hostname)
    C -->|api.openai.com| D[Inject OPENAI_API_KEY]
    C -->|api.anthropic.com| E[Inject ANTHROPIC_API_KEY]
    D --> F[Egress Request]
    E --> F
```

## Performance Profile
- **Overhead:** Key lookup occurs entirely in-process against loaded memory dictionaries, adding negligible latency to the request path.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `OPENAI_API_KEY` | Key selected for the exact `api.openai.com` hostname. | [View in deployment.md](/docs/deployment) |
| `ANTHROPIC_API_KEY` | Key selected for Anthropic destinations. | [View in deployment.md](/docs/deployment) |
| `GEMINI_API_KEY` | Key selected for Google Gemini destinations. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Credential Stripping:** The proxy removes or overwrites existing authorization headers on supported paths to prevent developers from bypassing the registry or accidentally leaking keys.
* **HashiCorp Vault Integration:** Keys can be loaded from Vault directly into memory rather than via `.env` files, keeping physical keys entirely out of local disk storage.

## FAQ

**Q: Can I use different OpenAI keys for different departments?**
A: Yes. While the global environment variables set a baseline, you can define `upstream_api_key` overrides directly inside specific roles in `policies.yaml`. When a user authenticates, the proxy will resolve and inject the role-specific key instead of the global one.

**Q: How does this work with Azure OpenAI and the Gemini API?**
A: The proxy puts the key in the header each one reads (`UPSTREAM_KEY_HEADER=auto`, the default):

- **Azure OpenAI** (`UPSTREAM_BASE_URL=https://<resource>.openai.azure.com`): set the Azure key as `UPSTREAM_API_KEY`. It is sent in `api-key`. Clients send their virtual key the way their SDK does: `AzureOpenAI(api_key=<virtual key>, azure_endpoint=<proxy URL>)` sends it in `api-key`, which the proxy accepts like a Bearer key. A client's own Azure key in `api-key` passes through under `ENABLE_OPEN_BYOK_PASSTHROUGH` when it starts with a prefix in `BYOK_KEY_PREFIXES`, or under `OVERRIDE_CLIENT_AUTH` when `UPSTREAM_API_KEY` is unset. On an Azure AI Foundry resource (`https://<resource>.services.ai.azure.com`), the key goes in `api-key` on the Azure OpenAI paths (`/openai/...`); its other paths get `Authorization: Bearer`, except a path with `/openai/deployments/`, which gets `api-key`.
- **Gemini API** (`UPSTREAM_BASE_URL=https://generativelanguage.googleapis.com`): set `GEMINI_API_KEY`. It is sent in `x-goog-api-key`. `genai.Client(api_key=<virtual key>, http_options=HttpOptions(base_url=<proxy URL>))` sends the virtual key in `x-goog-api-key`. Its default `api_version` (`v1`) and `api_version="v1beta"` both work: a Gemini API call keeps the version the client sent. A client's own `AIza...` key passes through in `x-goog-api-key` under `ENABLE_OPEN_BYOK_PASSTHROUGH`. A key sent as `?key=` is not used: send it in the `x-goog-api-key` header, as google-genai and Google's other SDKs do by default.

Google's OpenAI-compatible endpoint (`.../v1beta/openai`) gets `Authorization: Bearer`. So does every other request, except a Gemini generate path (`:generateContent`, `:streamGenerateContent`) on any host but Vertex AI, which gets `x-goog-api-key`, and a path with `/openai/deployments/` on any host, which gets `api-key`. This holds when `UPSTREAM_BASE_URL` is your own gateway too. To send `Authorization: Bearer` everywhere, as 1.9.x did (for example an access token set as `UPSTREAM_API_KEY`), set `UPSTREAM_KEY_HEADER=authorization`. The exact rule is in [deployment.md](/docs/deployment).

## Practical Effect
This feature eliminates the need for developers to manage external provider keys. The proxy acts as a secure credential broker, allowing operators to rotate, revoke, and manage keys centrally without requiring changes to downstream client applications.

## Related Tests
Tests: [`tests/test_multi_tenant.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_multi_tenant.py).
