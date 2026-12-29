# Privacy

This plugin sends data only to the LLM-Shield-Proxy address that you enter in the model settings. It has no server of its
own, no analytics and no telemetry. It stores nothing and logs nothing.

## What is sent

- When you save a model: a request to `/healthz` without a key, then the message `ping` to the model.
- For each reply: the model name, the messages of the conversation, images if you turned them on, tool definitions, tool
  results and the model parameters. These can hold personal data that your users write.
- The proxy key, if you entered one, in the `Authorization` header.

The plugin does not send Dify's user id, app id or conversation id.

## Where it goes

You run the proxy. It replaces the personal data and secrets that it detects and sends the rest to the model provider that
you configured on the proxy. Values that it does not detect reach that provider as written. The provider's own privacy
policy applies to what it receives.

The proxy keeps the real values of a request to put them back in the reply. How long, and what it writes to its audit
log, is described in the [proxy's documentation](https://llmshieldproxy.com/docs/deployment).
