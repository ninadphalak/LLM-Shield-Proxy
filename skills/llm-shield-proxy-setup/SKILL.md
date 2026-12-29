---
name: llm-shield-proxy-setup
description: Set up LLM-Shield-Proxy, the self-hosted proxy that replaces personal data and secrets before a request reaches an LLM provider and restores them in the reply. Finds out how the project calls the model, asks a few questions, shows a plan, then runs the proxy with pip, Docker, Docker Compose or Kubernetes (Helm chart or sidecar), points the client at it and checks it with invented data. Can also set it up for an audit or a customer's security review (SOC 2, HIPAA, ISO 27001), with a signed audit log, rate limits and evidence files. Use when someone wants to install, configure, deploy or wire up LLM-Shield-Proxy, choose its settings, serve it over HTTPS, decide which MCP tools an agent may use, get a compliance audit log for LLM traffic, tune what it replaces (own ids and project names, a value replaced by mistake, a made-up value in a reply), or keep personal data (PII) out of OpenAI, Anthropic or other LLM API requests.
license: Apache-2.0
---

# Set up LLM-Shield-Proxy

LLM-Shield-Proxy sits between an application and an LLM provider. The application sends a client
key to the proxy. The proxy replaces the personal data and secrets it detects, sends the request on
with the provider key, and puts the real values back in the reply.

Work through the six steps in order. Read a reference file when a step names it. Step 3 names
the ones that the plan needs.

## Rules for the whole job

- **Keys are named, never shown.** Do not print a key, copy it into the chat or write its value
  into a file. Do not open a `.env` file or a Kubernetes Secret to look. List the names only:
  `grep -oE '^(export )?[A-Za-z_][A-Za-z0-9_]*=' .env`, or in PowerShell
  `Select-String '^(export )?\w+=' .env | ForEach-Object { $_.Matches.Value }`. Where a command needs a key's value, give
  the person the command to run.
- **Ask before you change.** Show each change to an application file, a Compose file or a cluster,
  and wait for a yes. A yes to the plan covers what the plan shows and nothing more.
- **Keep the safe defaults.** `SHIELD_FAILURE_MODE` stays `FAIL_CLOSED`. `VALID_VIRTUAL_KEYS` is
  always set. The one exception is a proxy that only Envoy uses ([envoy.md](references/envoy.md)): with no keys it
  refuses every direct call. The proxy listens on `127.0.0.1` unless other machines must reach it.
  `TELEMETRY_ENABLED` stays off. Never choose the profile `permissive` unless the person asks for it
  and you have told them that personal data can then reach the provider when a scan fails.
- **Sign nobody up.** Do not subscribe the person to anything, or add them to a list of users. Open
  no issue and no pull request for them.
- **Use invented data only.** Never test with a real person's data or a real key in a message.
- **Do not guess a setting.** [all-features.md](references/all-features.md) lists every feature with its
  settings. If a setting is not in this skill, look it up in the
  [deployment guide](https://llmshieldproxy.com/docs/deployment).

## Step 1: find out

Read the project before you ask anything. Find:

| What | Where to look |
| :--- | :--- |
| What calls the model | Dependencies and imports: OpenAI SDK, Anthropic SDK, LangChain, LlamaIndex, Haystack, Vercel AI SDK. Services: LiteLLM, Open WebUI, n8n, Dify. Or plain HTTP to a provider's URL. |
| Which provider | Base URLs, model names, and the names of key variables. |
| Every place that calls it | Search for provider host names, client constructors and base URL settings. One missed place goes past the proxy. |
| How the project runs | A local process, a `Dockerfile`, a Compose file, Kubernetes manifests or a Helm chart. |
| Where the provider key is set | The file or secret store, and the variable's name. Never its value. |
| Whether Redis is there | A Compose service, a dependency, a `REDIS_URL` name. |
| Whether a proxy is there already | The name `llm-shield-proxy` in Compose files, manifests or requirements, or a base URL that is not the provider's. |

If LLM-Shield-Proxy is there already, change that set-up. Do not add a second one. A base URL that is not
the provider's can also be a company gateway. Then the gateway is the provider of question 3, with its own
base URL. If you cannot tell which one it is, ask.

If the person only wants a coding agent (Claude Code, Codex CLI or Gemini CLI) to go through the proxy, one
command does it, with no server to set up. See [wire-clients.md](references/wire-clients.md).

If the person only wants to redact plain text in a Python script or notebook, `Shield` does it with no server either. See
[Python call](https://llmshieldproxy.com/docs/guides/python-call). For chat requests with tools or files, go on with the proxy.

## Step 2: ask what is left

Say in two or three lines what you found. Then ask only what you could not find. Ask all of it in one
message, with the options and your recommendation. Skip each question the project already answers.

1. **What is this for, and which private things are in your text?** More than one answer is fine:
   - *Keep customer or patient data from the provider:* read
     [Customer or patient data](references/choose-settings.md#customer-or-patient-data).
   - *Keep secrets out of a coding agent's requests:* read
     [Coding agents](references/wire-clients.md#coding-agents).
   - *An audit, a compliance deadline or a customer's security review*, such as SOC 2, HIPAA, ISO 27001 or a
     vendor questionnaire: read [audit-ready.md](references/audit-ready.md). It adds a durable signed audit log, a
     token on the metrics and rate limits. Leave it out if none is coming.
   - *Different rules for each team or application:* read
     [Different rules](references/choose-settings.md#different-rules-for-each-team-or-application).
   - *Decide which tools an agent may use (MCP):* read [tool-rules.md](references/tool-rules.md).
   - *Just trying it:* [run-local.md](references/run-local.md) and the default settings are enough.

   Ask also whether the text holds names of people, ids of their own, or names of projects or clients. The
   default settings do not find these. For names of people read [names.md](references/names.md). For the others read
   [tune-detection.md](references/tune-detection.md). *Recommended: keep personal data and secrets from the
   provider, with the default settings.*
2. **Where should the proxy run?** Next to the application, in the way the project already runs: a
   local process, one Docker container, Docker Compose or Kubernetes. *Recommended: the same way
   as the application.* In Kubernetes there are two ways: one shared Deployment from the Helm chart, or a
   sidecar, which is a second container in the application's own pod.
   [When it fits](references/run-sidecar.md#when-it-fits) compares them. *Recommended: the shared Deployment,
   or a sidecar if one application calls the model.* If it must stay up in production, read also
   [kubernetes-production.md](references/kubernetes-production.md). If all model calls go through their own Envoy, read
   [envoy.md](references/envoy.md), which is experimental.
3. **Which provider?** OpenAI, Anthropic, or another one with its base URL. *Recommended: the one the
   project uses now.* If the project calls more than one, or a local model
   too, one proxy serves them all: see [choose-settings.md](references/choose-settings.md#provider). If its certificate comes from the company's own authority, read
   [https.md](references/https.md#a-provider-or-gateway-with-a-private-certificate). If they want a second provider
   for when the first is down, or answers take minutes, read [failover.md](references/failover.md).
4. **Who calls the proxy?** Only this machine, or other machines too. *Recommended: only this
   machine.* For Kubernetes ask instead: only applications in this cluster, or callers outside it too.
   *Recommended: only this cluster.* For others, read [https.md](references/https.md). A sidecar answers this question: only its own pod.
5. **How strict?** `strict`: when in doubt, refuse the request or remove the value; it also removes
   personal data the model writes itself. `balanced`: a request that cannot be scanned is refused.
   `permissive`: when a scan fails, keep the traffic flowing, so personal data can reach the
   provider. *Recommended: `balanced`, the default.*

   **Check the version before you write `SHIELD_PROFILE`.** It needs 1.16.0 or later. First find the
   version you are about to run: the pinned package, image tag or chart version, or
   `pip show llm-shield-proxy` for an installed one. Older versions ignore the profile without a
   message, and replies are then not scanned. On an older version leave it out and set the single
   settings. For `strict`: `ENABLE_RESPONSE_PII_REDACTION=true` and `UNMAPPED_BLOB_POLICY=block`. For
   `permissive`: `SHIELD_FAILURE_MODE=FAIL_OPEN` and `NER_PLUGIN_ON_ERROR=warn`. For `balanced`, set
   nothing. After the start, look for the line `Profile:` with the chosen name in the start-up log. If
   the line is not there, the profile is not active: set the single settings instead.
6. **Must a conversation survive a restart of the proxy, or will more than one copy run?** Either one
   needs Redis. *Recommended: no, one copy.*

If the person asks for something these questions do not cover, look for it in
[all-features.md](references/all-features.md) before you say that the proxy cannot do it.

If the person has no preference, take the recommended answers and say so in the plan.

## Step 3: show the plan and wait

Read [choose-settings.md](references/choose-settings.md) to turn the answers into settings. Read the one
file for the way of running, [run-local.md](references/run-local.md),
[run-compose.md](references/run-compose.md), [run-kubernetes.md](references/run-kubernetes.md) or
[run-sidecar.md](references/run-sidecar.md), and the client's part of
[wire-clients.md](references/wire-clients.md). Read also each reference that the answers to the questions named.
Change nothing yet. Then show a plan with these parts:

```text
Way of running:   <pip | Docker | Docker Compose | Kubernetes, shared or sidecar>, version <X.Y.Z>
Listens on:       <address and port>, reached by <who>
Settings:         <NAME=value>: <one-line reason>   (one line each; key names without values)
Files to change:  <path>: <what changes>
You run yourself: <each command that needs a key's value>
Not covered:      <what goes past the proxy, and what it does not detect>
To undo it:       <put the old base URL and key back, stop the proxy>
```

Under "Not covered", always say that names of people are not detected with the default settings, or that some are
missed if the plan has [names.md](references/names.md), and that detection is not complete. Add the points of the
[limitations page](https://llmshieldproxy.com/docs/limitations) that matter for this project, such as
images or PDF files if it sends them. For an audit, also say that the proxy does not make anybody compliant,
and what stays the person's job.

Do not change anything before the person says yes.

## Step 4: apply it

First start the proxy. Follow the file for the way of running that you read in step 3:

- pip or one Docker container: [run-local.md](references/run-local.md)
- Docker Compose: [run-compose.md](references/run-compose.md)
- Kubernetes, shared Deployment: [run-kubernetes.md](references/run-kubernetes.md)
- Kubernetes, sidecar: [run-sidecar.md](references/run-sidecar.md). It has its own commands for the checks and
  for the application's address.

For an audit, add the settings of [audit-ready.md](references/audit-ready.md) before the first start. Do the same with
the other references that the plan names.

If you set a profile, check now that the start-up log has the `Profile:` line with its name. Without
that line the profile is not active. Then set the single settings of question 5 and start again.

Then do parts 1 to 3 of [check-it-works.md](references/check-it-works.md), while the application still calls
its provider as before. If one fails, stop there. When they pass, point each client at the proxy:
[wire-clients.md](references/wire-clients.md).

If a step fails, stop and show the message. Do not switch a safe default off to get past an error.

## Step 5: prove it works

Follow part 4 of [check-it-works.md](references/check-it-works.md). For an audit, also do
[Check the records](references/audit-ready.md#check-the-records). Report results as they are. Do not say it works if a
check failed or could not run.

## Step 6: close

Tell the person, in a few lines:

- What runs now, where it listens, which files changed, and what each check showed.
- What the proxy does not catch, with the link to the
  [limitations page](https://llmshieldproxy.com/docs/limitations).
- How to upgrade: read the [upgrade notes](https://llmshieldproxy.com/docs/upgrading), change the
  pinned version, restart. The proxy never checks for updates by itself.
- That they can hear about security fixes on the
  [security announcements page](https://llmshieldproxy.com/docs/security-announcements). They decide
  whether to subscribe, and they do it themselves.
- How to see that it is up: `/readyz` for a health check, `/metrics` for alerts. See
  [operations](https://llmshieldproxy.com/docs/operations).
- What to do when a value is replaced by mistake or a reply shows a made-up one:
  [tune-detection.md](references/tune-detection.md).
- What else it can do, in one line, such as backup providers, tool rules for agents or traces. Offer to look up
  more in [all-features.md](references/all-features.md). Turn nothing on now.
- How to undo the set-up.
- For an audit: where the audit files are, who copies them to storage that cannot be changed, and what stays
  the person's job.

## Report what this skill did not cover

This is for a gap only: the person needed something that this skill and the linked docs had no answer for, or
a step here was wrong or out of date. If nothing was missing, skip this section.

Say it once, at the end of the job. Do not bring it up during the job. If the person says no or says nothing,
drop it.

1. **Name the gap in one general line,** in this skill's own words. For example: "The skill has no step for
   <a feature or provider, by its public name>."
2. **Give the link** to the [form](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=skill-gap.yml).
   Say that the issue is public and shows their GitHub name. If they want to report the gap, they write the
   report and send it themselves.

**Leave these out of that line, always:** a key, a real value, a host name, an internal URL, the name of a
company or a person, the contents of a file, and a log line.

Do not write the report, not even a draft. Do not fill in the form. Do not post anything, do not run `gh`, and
do not open an issue or a pull request.

If data or a key got past the proxy, do not give the form. Give the person the
[security policy](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/SECURITY.md), which has the private
way. That must not go in a public issue.

A person who has a fix of their own can read
[CONTRIBUTING.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/CONTRIBUTING.md#changes-to-the-setup-skill)
and open the pull request themselves.
