# SOC 2 control support and evidence

A SOC 2 examination evaluates an organization's controls and, for Type II, their operation over
a period of time. LLM-Shield-Proxy can provide technical controls and evidence for an auditor to
evaluate. It does not make a service SOC 2 compliant.

This page says what the proxy does, what stays your job, and how to set it up so that it
can support your SOC 2 controls.

## Logical access (CC6.1)

The proxy can map a virtual key to a configured role and apply that role on supported request
paths. OPA, Vault, and local policy resolvers have different cache and failure behavior. Operators
should test unknown identities, resolver outages, stale policy, revocation, and routing bypasses.

The `/v1/mcp` route applies policy to a limited JSON-RPC method set. It is not a complete MCP
transport. Empty allowlists deny all tools by default; blocklist-only behavior requires an
explicit setting and permits every tool not listed.

## Boundary protection (CC6.6)

The proxy can transform detected values before the configured upstream request is built. Note that name (PERSON) redaction needs a name model: a local ONNX model, or a name service you run and set in `NER_PLUGIN_URL` (1.13.0 or later). With neither, it is inactive. The HTTP conformance profile checks its own declared fixtures at that boundary. A pass is not a claim about all data, detector recall, other destinations, or network isolation.

Supported outbound URL paths can also apply SSRF and DNS-rebinding checks. The protection depends
on routing every relevant request through those paths and on the configured allow and deny rules.

## Monitoring and evidence (CC7.2)

- Audit records can use SHA-256 predecessor links and Ed25519 signatures. Verification detects
  changes within the supplied chain but does not prove complete capture or immutable storage.
- OpenTelemetry and Prometheus provide operational signals. Sampling, queue pressure, exporter
  failures, retention, and alert delivery can create gaps.
- The canary, watermark, and agent-loop features are heuristic research controls. A marker is a
  correlation signal, not proof of who disclosed content. A repeated-call threshold is not a
  general detector for unsafe agent behavior.

Use [durable audit delivery and external retention](/docs/immutable-retention) where the evidence
requirements call for them. See the [compliance evidence boundaries](/docs/compliance-overview)
before mapping these features to controls.

## Criteria, the proxy, and your job

The ids below refer to the AICPA 2017 Trust Services Criteria with the revised points of focus
of 2022. The short descriptions are in our own words. Check the exact wording, and which
criteria are in your scope, with your auditor.

| Criterion | What the proxy does | What stays your job |
| :--- | :--- | :--- |
| CC6.1: limit logical access | Refuses a key that is not in `VALID_VIRTUAL_KEYS` with HTTP 401, unless `OVERRIDE_CLIENT_AUTH` or `ENABLE_OPEN_BYOK_PASSTHROUGH` is on (both are off by default). For your virtual keys it holds the provider key, so clients do not need it. Can also check signed agent identity (`AGENT_IDENTITY_ENFORCER`, off by default). To use it with a virtual key, send the key in `X-Shield-Virtual-Key` and the agent's token in `Authorization`. | Keys are shared secrets with no expiry date. Protect them. There are no user accounts, passwords or multi-factor sign-in. `/metrics` needs no token until you set `METRICS_BEARER_TOKEN`. The Envoy `ext_proc` hook checks no key, so control who can reach its socket. Control access to the host, the settings and Redis. |
| CC6.2: add and remove users | A key works while it is in `VALID_VIRTUAL_KEYS`. A change to a `config.yaml` or `.env` file that was read at start-up is applied while the proxy runs, by default within about 5 seconds, however the file was saved. Deleting the file does not revoke its keys. A key set in the process environment, as with the Helm chart's Secret, changes only with a restart. See [the limits](/docs/deployment#changing-the-files-while-the-proxy-runs). | Decide who gets a key, and record it. Remove keys when people or services leave. The proxy keeps no joiner or leaver record and runs no access review. |
| CC6.3: roles and least privilege | A [policy file](/docs/policies) maps keys to roles. A role can change settings such as detection, masking modes and rate limits. With a policy file and the default `SHIELD_FAILURE_MODE=FAIL_CLOSED`, a key with no role and no default role gets HTTP 403. Tool rules in the policy file also apply on `/v1/mcp`. | Without a policy file every key gets the same settings. Design the roles and review them. |
| CC6.6: protect the boundary | Replaces the values it detects before a request goes to the provider. Limits request size and depth. Checks destinations on supported outbound URL paths. Has an [air-gapped mode](/docs/features/air-gapped-egress). | Detection is not complete: see [limitations](/docs/limitations). Block routes from your applications to the provider that skip the proxy. Firewalls and network policy are yours; the Helm chart's network policy is off by default. Refused keys are not rate limited. |
| CC6.7: protect data in transit | Serves TLS and mutual TLS when you give it certificate files. Verifies provider certificates unless `INSECURE_SKIP_VERIFY` is on. Accepts a `rediss://` URL for Redis. | Inbound TLS is off until you configure it, or end TLS in front of the proxy. Use `https` for every provider URL. Manage certificates. Values the proxy does not detect are sent to the provider as written. |
| CC6.8: block unwanted software | Release images on GitHub Container Registry are signed and carry a signed list of their contents (SBOM). From 1.13.0 the images on Docker Hub and the Helm chart are signed too. The image runs as a non-root user. The Helm chart makes its root file system read-only and drops Linux capabilities. | [Verify signatures](/docs/features/secure-infrastructure-service-mesh/ci-cd-supply-chain-security) before you deploy, or enforce that in the cluster. With `docker run`, set a read-only file system yourself. Scan images and patch the host. |
| CC7.1: detect configuration changes and weaknesses | Checks its settings and policy file at start-up and logs a summary. Releases have [release notes](/docs/releases) and [security announcements](/docs/security-announcements). | The proxy does not check for updates or scan for vulnerabilities. Track releases, scan your deployment, and detect changes to its settings and files. |
| CC7.2: detect unusual events | Prometheus metrics, traces when telemetry is on (off by default), and audit records that can be chained and signed. | Collect them, set alert thresholds and watch the alerts. The audit log is not a record of every event. It records requests refused because of their key, at most 60 a minute for each process and 5 for one key; the `llm_shield_access_refused_total` metric counts them all. It records each change of the policy file that is applied, and allowed and forbidden tool calls on `/v1/mcp`. The `ext_proc` hook writes a record for a value it finds in a header or in the URL. It writes none for the values it replaces in a body. |
| CC7.3 and CC7.4: assess and handle incidents | Gives records to investigate with: request ids, key ids, counts by type and refusals on some routes. The [operations runbook](/docs/operations) has steps for a suspected leak. | Your incident plan, on-call, triage, notices and reports. The proxy does not open or track incidents. |
| CC7.5 and A1: recovery and availability | `/livez` and `/readyz`, retries and a fallback provider, and several replicas that share Redis. The Helm chart has a disruption budget and an optional autoscaler. By default it fails closed: a request it cannot mask is not sent. | Capacity, redundancy, recovery tests and service levels. The proxy backs up nothing. If Redis data is lost, stand-ins from earlier turns may not be restored. |
| CC8.1: control changes | Versioned releases with release notes. A settings or policy file that cannot be used is not applied. See [how this project controls its own changes](change-control.md). | Test and approve upgrades and changes to your settings. Keep them in version control. The audit log records policy file changes, not changes to `config.yaml` or `.env`, and it is not your approval record. |
| C1.1: protect confidential data | Puts stand-ins in place of detected values. Audit records name types and counts, not the values. | Decide what is confidential and test detection on samples of your own data. Scanned images and, by default, PDF and Word files are not read for values. |
| C1.2: delete confidential data | Real values of a session are kept for `SESSION_TTL_SECONDS` (3600) after their last use. The real values of a Responses API request without a session id are kept for `NEXT_TURN_VALUES_SECONDS` (28800) after their last use, unless it has `"store": false`; `KEEP_VALUES_FOR_NEXT_TURN=false` turns that off. With Redis, all these real values are stored there for that time, in clear text unless you set `STORED_VALUES_ENCRYPTION_KEYS` (from 1.18.0). For a Responses API reply that had values the proxy also keeps a marker for 30 days (`EXPIRED_TURN_MARKER_SECONDS`): a hash, with no value. A role can enforce `STATELESS_CRYPTO` (needs `SHIELD_ENCRYPTION_KEY`), which keeps no stored values; the stand-in then carries the value, encrypted, to the provider. `SCRUB` keeps no values and does not restore them. | Redis snapshots, append-only files and backups can keep copies longer. From 1.18.0 the [`delete-values` command](/docs/cli#delete-values) deletes the values of one session or conversation early. Logs and what the provider received are under your retention rules. |
| PI1: processing integrity | Restores stand-ins in replies in the default mode. A request it cannot mask is refused under `FAIL_CLOSED`. | The proxy does not check that model output is correct. A stand-in that the model rewrites is not restored. Test with your own traffic. Read [limitations](/docs/limitations). |
| Privacy criteria (P1 to P8) | Supports them only, by reducing the personal data that reaches the provider. | Notice, choice and consent, requests from people, retention, disclosure records and your agreement with the provider are all yours. |

A client can choose another masking mode with the `X-Shield-Masking-Mode` header. To rely on one
mode, set `enforced_masking_mode` (or limit `allowed_masking_modes`) in the role.

## What you must do

1. **Keep the audit log durable.** The default, `AUDIT_DURABILITY=best_effort`, writes to standard
   output and drops records if its queue fills. Set `required` with `AUDIT_DURABLE_PATH` on a
   persistent disk. If a record cannot be written, the client gets an error. The provider may
   already have received the masked request by then.
2. **Sign it with a fixed key.** By default each proxy process makes a new signing key when it
   starts. Set `AUDIT_SIGNING_KEY_FILE`, and keep the public key where your auditor can get it.
3. **Ship it to storage that cannot be changed.** The proxy does not upload or delete its audit
   files. See [immutable retention](/docs/immutable-retention). If you rotate an audit file, give
   all its parts to `audit-verify`, or give the later part with the checkpoint made before it. Do
   not join the parts: a joined file does not match its checkpoint.
4. **Protect the metrics endpoint.** Set `METRICS_BEARER_TOKEN`.
5. **Turn on rate limits.** They are off by default. Set `ENABLE_RATE_LIMITING=true`. The
   default numbers are `RATE_LIMIT_RPM=6000` and `RATE_LIMIT_BURST=200` for each key. Without
   Redis, each process counts on its own.
6. **Secure Redis.** Use TLS and authentication. Stored values are plain text, unless you
   [encrypt them with your own key](/docs/features/data-protection-pii-redaction/stateless-redis-ttl-vault#encrypt-the-stored-values)
   (from 1.18.0). If they must not be written to disk, turn off Redis persistence and snapshots, or enforce a mode that stores no
   values. Requests without `X-Session-ID` save no values, except Responses API requests: their real
   values are kept in the same way for `NEXT_TURN_VALUES_SECONDS` (8 hours) after their last use, for the
   [next turn](/docs/features/data-protection-pii-redaction/stateless-redis-ttl-vault#follow-up-turns-without-a-session-id).
   A hash without a value or an id in clear stays for 30 days (`EXPIRED_TURN_MARKER_SECONDS`).
   A request with `"store": false` saves none. `KEEP_VALUES_FOR_NEXT_TURN=false` turns this off.
   `SHIELD_ENCRYPTION_KEY` does not encrypt stored values.
7. **Manage keys.** Give each caller its own key. To rotate, add the new key to
   `VALID_VIRTUAL_KEYS`, move the caller, then remove the old key. Restart if the list comes from
   the environment or a secret store that the process reads only at start. On Windows with more
   than one worker, also restart after you remove a key.
8. **Back up Redis if you need to.** The proxy does not. A backup holds real values, so protect
   it and expire it like the data itself.

## A hardened example

This sets the items above. Change the paths, numbers and hosts for your deployment, and take the
secrets from your secret manager. See [every setting](/docs/deployment).

```dotenv
# Wait until each audit record is saved.
AUDIT_DURABILITY=required
# Put this file on a persistent disk.
AUDIT_DURABLE_PATH=/var/lib/llm-shield/audit-{instance_id}-{pid}.jsonl
# One fixed Ed25519 key signs all records.
AUDIT_SIGNING_KEY_FILE=/run/secrets/llm-shield-audit-ed25519.pem
# Require this token to read the metrics.
METRICS_BEARER_TOKEN=<long-random-token>
# Rate limits are off unless you enable.
ENABLE_RATE_LIMITING=true
# Requests per minute for each virtual key.
RATE_LIMIT_RPM=600
# Largest short burst for each virtual key.
RATE_LIMIT_BURST=100
# Encrypted and authenticated connection to shared Redis.
REDIS_URL=rediss://:<password>@<redis-host>:6379/0
# Unused session values expire after this time.
SESSION_TTL_SECONDS=3600
# So do the values of a Responses API request without a session id.
NEXT_TURN_VALUES_SECONDS=28800
# One key per caller; remove unused keys.
VALID_VIRTUAL_KEYS=<key-for-app-a>,<key-for-app-b>
```

The same with the [Helm chart](/docs/deployment#kubernetes-helm). `llm-shield-keys` is a Secret
with `VALID_VIRTUAL_KEYS`, `METRICS_BEARER_TOKEN` and your provider key. `llm-shield-redis` holds
`REDIS_URL`, `llm-shield-audit-key` holds `audit.pem`, and `llm-shield-audit` is a persistent
volume claim.

```yaml
# Load client keys and tokens from Secret.
envFrom:
  - secretRef:
      name: llm-shield-keys

config:
  # Keep the password URL in a Secret.
  redisUrlSecret:
    name: llm-shield-redis
  # With more than one replica, stop a pod that has no Redis.
  sharedStateCheck: refuse

extraEnv:
  # Wait until each audit record is saved.
  - name: AUDIT_DURABILITY
    value: required
  # One file per pod on the disk.
  - name: AUDIT_DURABLE_PATH
    value: /var/lib/llm-shield/audit-{instance_id}-{pid}.jsonl
  # One fixed key signs all audit records.
  - name: AUDIT_SIGNING_KEY_FILE
    value: /etc/llm-shield-audit/audit.pem
  # Rate limits are off unless you enable.
  - name: ENABLE_RATE_LIMITING
    value: "true"
  # Requests per minute for each virtual key.
  - name: RATE_LIMIT_RPM
    value: "600"
  # Largest short burst for each virtual key.
  - name: RATE_LIMIT_BURST
    value: "100"
  # Unused session values expire after this time.
  - name: SESSION_TTL_SECONDS
    value: "3600"
  # So do the values of a Responses API request without a session id.
  - name: NEXT_TURN_VALUES_SECONDS
    value: "28800"

extraVolumes:
  # Persistent disk that holds the audit files.
  - name: audit
    persistentVolumeClaim:
      claimName: llm-shield-audit
  # Secret that holds the audit signing key.
  - name: audit-key
    secret:
      secretName: llm-shield-audit-key

extraVolumeMounts:
  # Writable folder for the audit files.
  - name: audit
    mountPath: /var/lib/llm-shield
  # Read-only folder with the signing key.
  - name: audit-key
    mountPath: /etc/llm-shield-audit
    readOnly: true
```

With more than one replica the audit disk must allow that: see
[files and disks](/docs/deployment#files-and-disks). If Prometheus Operator scrapes the proxy,
give the chart's `serviceMonitor` the same token with `bearerTokenSecret`.
