---
slug: /guides/claude-desktop
title: Claude Desktop through the proxy
sidebar_label: Claude Desktop
description: Point the Claude Desktop app at LLM-Shield-Proxy, so that Claude gets made-up values in place of emails, phone numbers, card numbers and keys.
---

# Claude Desktop through the proxy

Claude Desktop has a setting for a gateway of your own. With LLM-Shield-Proxy as that gateway, Claude gets
made-up values in place of personal data, and the app shows the real ones.

## Before you start

- **You need an Anthropic API key.** In this mode you pay for each use through the API. A Claude Pro or Max plan is
  not used.
- **Your chats in this mode are kept on your computer.** You do not see the chats of your Claude account, and
  the other way round. You can [switch back](#switch-back) at any time.
- It does not work for claude.ai in the browser, the phone apps, or Claude Desktop signed in with a Claude
  account. Those have no setting for the address.

## 1. Start the proxy

```bash
pip install llm-shield-proxy
export VALID_VIRTUAL_KEYS=sk-my-desktop-key
export ANTHROPIC_API_KEY=your-anthropic-key
export SHIELD_ENCRYPTION_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
llm-shield-proxy --host 127.0.0.1 --port 8000
```

In PowerShell:

```powershell
pip install llm-shield-proxy
$env:VALID_VIRTUAL_KEYS = "sk-my-desktop-key"
$env:ANTHROPIC_API_KEY = "your-anthropic-key"
$env:SHIELD_ENCRYPTION_KEY = python -c "import secrets; print(secrets.token_hex(32))"
llm-shield-proxy --host 127.0.0.1 --port 8000
```

Keep the value of `SHIELD_ENCRYPTION_KEY` and use the same one at the next start. Otherwise the made-up values of
an older chat change. Choose your own text for `sk-my-desktop-key`. It is the key that the app gives to the proxy.

## 2. Point the app at it

These steps follow [Anthropic's page on gateways](https://claude.com/docs/third-party/claude-desktop/gateway).

1. Open the app's menu and choose **Help > Troubleshooting > Enable Developer Mode**.
2. Choose **Developer > Configure Third-Party Inference**.
3. Set **Inference provider** to **Gateway**.
4. Set **Gateway base URL** to `http://127.0.0.1:8000`, without `/v1` at the end.
5. Choose **Static API key**, and enter `sk-my-desktop-key`. Leave the auth scheme on **Bearer**.
6. Click **Test connection**, then **Apply Changes** and **Save & Restart**.

The list of models comes from the proxy, which asks Anthropic for it.

## 3. Check it

Send `Repeat this address: sarah@example.com`. The answer shows that address. The proxy's output has a line with
`PII_REDACTION_EVENT`. If it has none, the app is not going through the proxy.

## What does not go through the proxy

- **The app's own telemetry.** It goes to Anthropic.
  [Anthropic's page on telemetry](https://claude.com/docs/third-party/claude-desktop/telemetry) says what it holds
  and which settings turn it off.
- **MCP servers and connectors.** The app calls them itself, with the real values.

Names of people pass unless you turn on a name model. See [the limitations](../limitations.md).

## Switch back

On the app's sign-in screen, choose to sign in with Claude.ai.

## What was tested

On 2 January 2027 the requests that Anthropic's page asks a gateway to support were sent through the proxy to the
real Claude API: the list of models, a streamed chat, and a streamed tool call, with both auth schemes. Claude got
made-up values, and the replies held the real ones. The desktop app itself has not been run through the proxy yet. If a
step differs in your version, please [open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose).
