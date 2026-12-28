# Rules for tools (MCP)

Read this when an agent uses tools of an MCP server, and the person wants to decide which tools each caller may
use. It adds to the file for the way of running. Use version 1.14.0 or later.

## Tell the person first

- **The rules hold for calls to `/v1/mcp` of the proxy.** They do not look at the tool calls in a model's reply.
  They do not see tools that the agent runs itself, or an MCP server that it calls at another address.
- **So nobody should reach the MCP server past the proxy.** The person closes that way in their network. Without
  that, an agent can go around the rules.
- **The agent does not get personal data back from a tool.** Values in a call are replaced by made-up ones, and the
  tool gets those. Values in the tool's answer become `[REDACTED]`, and nothing puts them back. A tool that needs a
  customer's real e-mail address to find something does not work through this route.
- The MCP server must speak HTTP. One that the agent starts as a program on the same machine cannot be used as it
  is.
- The proxy does not send the caller's `Authorization` header on. A server that wants a token of each user cannot
  be used.

What clients can use is in [the guide](https://llmshieldproxy.com/docs/guides/mcp-tool-governance#what-a-client-can-use).

## 1. Find out

- The address of the MCP server, as the proxy will see it. It may be private. In a container, `127.0.0.1` is the
  container itself.
- The names of its tools. Look in its code or its docs, or ask the person.
- Who calls: one client key for each agent or application. The keys are also in `VALID_VIRTUAL_KEYS`.
- Which tools each of them needs. Propose the shortest list. Tools that delete, pay, send or run commands go in only
  if the person names them.

## 2. Write the rules

Save this as `policies.yaml`, with the person's own roles and tools. If there is a policies file already, add the
lists to its roles.

```yaml
roles:
  support_agent:
    allowed_tools: [search_tickets, read_ticket]
  build_agent:
    allowed_tools: [run_tests, read_logs]
    blocked_tools: [deploy]
virtual_keys:
  "<client key or key id of the support agent>": "support_agent"
  "<client key or key id of the build agent>": "build_agent"
```

- With names in `allowed_tools`, the role may use these tools and no others. `blocked_tools` always wins.
- **An empty or missing `allowed_tools` refuses every tool,** also the list of tools. This is the default.
- `MCP_EMPTY_ALLOWLIST_MODE` set to `BLOCKLIST_ONLY` turns that around: a role without `allowed_tools` may use every
  tool that `blocked_tools` does not name, also tools that the server gets later. This is the person's decision. Set
  it in the one role that needs it, not for all.
- `resources/read` is refused until the role has `allowed_resources`, a list of patterns such as `file:///docs/*`.
- A client key that has no role gets HTTP 403 on every route of the proxy, also for calls to the model. Give each
  key a role, or set a `default_role`.
- The person puts the keys in. To keep keys out of the file, use the key's id, the `virtual_key_id` in the audit
  records in the log. More in
  [different rules](choose-settings.md#different-rules-for-each-team-or-application).

Check the file. This starts nothing and sends nothing:

```bash
llm-shield-proxy check-policies policies.yaml
```

Expect `OK:` and exit status 0. With exit status 2 the start would refuse the file, and the message names the entry.
The check knows no tool names. Compare them with step 1 yourself.

## 3. Set it

`UPSTREAM_MCP_BASE_URL` is the full address of the MCP server, with its path. **Set it as an environment variable.**
The proxy does not read it from its `.env` file or from `config.yaml`.

**pip:** in the shell that starts the proxy.

```bash
export UPSTREAM_MCP_BASE_URL=http://127.0.0.1:9100/mcp
export POLICIES_FILE_PATH=/srv/llm-shield/policies.yaml
```

**Docker Compose:** add this to the `llm-shield` service. For one Docker container, use the same as `-e` and `-v`
options. User 10001 must be able to read the file.

```yaml
services:
  llm-shield:
    environment:
      UPSTREAM_MCP_BASE_URL: http://tickets-mcp:9100/mcp
      POLICIES_FILE_PATH: /etc/llm-shield/policies.yaml
    volumes:
      - ./policies.yaml:/etc/llm-shield/policies.yaml:ro
```

**Kubernetes:** the person puts the file in a Secret with
`kubectl -n <namespace> create secret generic llm-shield-policies --from-file=policies.yaml`. Add this to the values
file. If it has one of these lists already, add the entry to that list:

```yaml
extraEnv:
  - name: UPSTREAM_MCP_BASE_URL
    value: http://tickets-mcp.<namespace>.svc:9100/mcp
  - name: POLICIES_FILE_PATH
    value: /etc/llm-shield-policies/policies.yaml
extraVolumes:
  - name: policies
    secret:
      secretName: llm-shield-policies
extraVolumeMounts:
  - name: policies
    mountPath: /etc/llm-shield-policies
    readOnly: true
```

With `networkPolicy.enabled`, also allow the server's port in `networkPolicy.extraEgress`.

One proxy has one `UPSTREAM_MCP_BASE_URL`. For a second MCP server, run a second copy of the proxy. A client can also
name a server with the header `X-Shield-Upstream-URL`, but only one with a public address.

After the start, the log must show the server on the line `MCP:`, and the number of roles and keys on the line
`Policies file:`. A line that says that roles have no `allowed_tools` entries names a role that can use no tool, or,
with `BLOCKLIST_ONLY`, nearly every tool. A later change to the file applies within a few seconds, without a restart.

## 4. Check it

Do this before the agent uses the route. The second command makes one real call to a tool, so choose one that only
reads, and tell the person first. The commands run in a shell that has the client key of one role in
`SHIELD_CLIENT_KEY`.

```bash
curl -s http://127.0.0.1:8000/v1/mcp -H "X-Shield-Virtual-Key: $SHIELD_CLIENT_KEY" \
  -H "Content-Type: application/json" -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}'

curl -s http://127.0.0.1:8000/v1/mcp -H "X-Shield-Virtual-Key: $SHIELD_CLIENT_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_tickets", "arguments": {"query": "sarah@example.com"}}}'

curl -s http://127.0.0.1:8000/v1/mcp -H "X-Shield-Virtual-Key: $SHIELD_CLIENT_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "deploy", "arguments": {}}}'
```

1. The list shows only the tools of the role.
2. The allowed call has a `result`.
3. The refused call has the error `-32003`, `Tool forbidden for active role`. The MCP server never gets it, so this
   is safe to try. Use a tool that the role may not call.

Some MCP servers answer the first two only after a handshake, and the proxy then says
`Upstream MCP server unreachable`. If so, check them with the real client.

The log has a record of each decision, with the tool and the id of the key:

```bash
docker logs shield 2>&1 | grep -E 'mcp_tool_(allowed|forbidden)'
```

| What you see | What to do |
| :--- | :--- |
| `-32003`, `Forbidden for active role` for the list | The role has no `allowed_tools`. |
| `-32003`, `Unauthorized virtual key`, HTTP 403 | The key has no role in the policies file. |
| `-32001`, HTTP 401 | The key is not in `VALID_VIRTUAL_KEYS`. |
| `-32000`, `No upstream MCP server configured` | `UPSTREAM_MCP_BASE_URL` is not in the proxy's environment. |
| `-32000`, `Upstream MCP server unreachable` | The proxy cannot reach the address, or the server wants a handshake or refused the call. For a private certificate see [https.md](https.md#a-provider-or-gateway-with-a-private-certificate). |
| `-32003`, `SSRF Policy Violation` | An address in the call is private or not allowed. See [tool URLs](https://llmshieldproxy.com/docs/features/secure-infrastructure-service-mesh/ssrf-dns-rebinding-egress-firewall). |

## 5. Point the agent at it

In the agent's MCP settings, the address of the server becomes `http://127.0.0.1:8000/v1/mcp`, or the proxy's address
in Compose or the cluster. It sends the client key in the header `X-Shield-Virtual-Key`. The person puts the key in.
The guide has examples for [Claude Desktop and Cursor](https://llmshieldproxy.com/docs/guides/mcp-tool-governance#4-calling-the-route).
Remove the old entry with the server's own address, or the agent still has the way past the rules.

If the rules are in OPA, Vault or Redis, read
[which source answers](https://llmshieldproxy.com/docs/pluggable-rbac-engine#which-source-answers).
