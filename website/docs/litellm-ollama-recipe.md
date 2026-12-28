# LiteLLM and Ollama Recipe

This recipe puts the Shield in front of LiteLLM. To keep LiteLLM in front and call the Shield from its guardrail instead, see [Running behind LiteLLM](./features/litellm-integration.md).

You can route an OpenAI-compatible client through LLM-Shield-Proxy to [LiteLLM](https://github.com/BerriAI/litellm). LiteLLM can then route the request to a cloud provider or a local Ollama backend based on the model alias.

The example's Compose file is for a local trial and turns client keys off, so any caller that reaches the proxy can spend the provider key. The [quick start](proxy.md) shows the normal way, with client keys.

**Data Flow:**
```text
client -> LLM-Shield-Proxy (:8000) -> LiteLLM (:4000) -> configured model backend
```

## Integration Steps

1. Review the [LiteLLM integration example](https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/examples/integrations/litellm) in the repository. It has a Docker Compose file and a LiteLLM `config.yaml`. This project's CI does not run that Compose file.
2. Configure your upstream API keys *only* on the LiteLLM service.
3. Configure the client to authenticate with LLM-Shield-Proxy using a distinct client credential, separating client authentication from upstream provider authentication.
4. Replace the evaluation-only `OVERRIDE_CLIENT_AUTH` proxy setting with your production authentication policy.

## What the Shield does on this route

- **Path and query.** Since 1.9.0 the Shield scans the URL path and query of each request. `REQUEST_PATH_PII_POLICY` sets what happens (`redact` by default, `block` or `pass`). A URL with more than 128 pieces or 8,192 characters is answered `414`. See [Deployment Configuration](deployment.md).
- **429 from LiteLLM.** The Shield passes a `429` from LiteLLM back to the client as it is. It does not retry. Retries stay in the client or in LiteLLM.

## Validation Checklist
Before moving to production, verify the following using synthetic test data:
- Model alias routing (`/v1/models`)
- Chat streaming and tool calls
- Structured output
- Retry and cancellation behavior
- Confirm the final Ollama/provider endpoint receives redacted data.
