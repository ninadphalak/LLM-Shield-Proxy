# Role-Based Policy Configuration

The `policies.yaml` file defines security roles and maps incoming request identifiers (e.g., `virtual_key_id` or `x-tenant-id`) to those roles. 

This allows you to apply different security profiles-such as strict data protection for external users, and relaxed boundaries for internal developers-within the same proxy instance.

By default, the proxy operates under a strict **Zero-Trust (`FAIL_CLOSED`)** model. Requests using an unknown identifier that is not mapped to a role (and lacks a `default_role`) are rejected with `HTTP 403 Forbidden`.

## Configurable Request-Scoped Controls

The following core security features can be overridden on a per-role basis:

1. **`ENABLE_CANARY_TRIPWIRE`** (boolean)
   - Injects a unique cryptographic marker into the system prompt. If this marker appears in the LLM output, it provides a heuristic signal for prompt extraction.
   - In a role, `true` also needs a token: set `CANARY_TOKEN`, in the role or in the proxy's settings,
     unless the proxy's own `ENABLE_CANARY_TRIPWIRE` is on. With no token it does nothing, and the start
     logs a warning.

2. **`ENABLE_BLAST_RADIUS_LIMITS`** (boolean)
   - Limits how many sensitive entities (e.g., SSNs, credit cards) one key can send over time. Each key has a
     bucket that refills over time. A request with more entities than are left gets `HTTP 429`. See
     [Entity-Weighted Request Limits](features/advanced-threat-defense-enterprise-resilience/entity-weighted-blast-radius-limits.md).

3. **`ENABLE_FINOPS_METERING`** (boolean)
   - Extracts token usage statistics from the LLM provider's response and attributes them to the assigned role/tenant for cost tracking.

4. **`ENABLE_TIER3_ONNX_NER`** (boolean)
   - In a role, only `false` changes anything: it turns name detection off for that role. `true`
     does not turn it on. Names are detected only when the proxy itself has a
     [local model](features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner.md) or a
     [name service](features/data-protection-pii-redaction/bring-your-own-name-model.md)
     (`NER_PLUGIN_URL`), set up in the proxy's settings for every role. The start logs a warning when a
     role has `true` and the proxy detects no names.

5. **`payload_skip_keys`** (list of strings)
   - JSON keys this role's traffic carries that redaction must not walk or rewrite.
   - Redaction walks every field a request carries, because the proxy forwards every
     field. JSON is schemaless, so a deployment's own field names cannot be known in
     advance. Naming them here is how you declare them.
   - Use it for two cases: a value that must reach the provider byte for byte, and a
     large binary field that costs time to walk and can never contain matchable text.
   - Sibling fields are still redacted. Only the named keys are skipped.

6. **`REDACTION_ALLOW_VALUES`** and **`REDACTION_DISABLED_TYPES`** (list of strings)
   - Values this role's traffic keeps unchanged, and entity types it does not replace. See
     [values and types you keep](features/data-protection-pii-redaction/supported-pii-types.md#values-and-types-you-keep).

7. **`SYSTEM_PROMPT_VALUES`** (`one_way` or `restore`)
   - Whether this role's replies get the values of the system prompt back. With `restore`, the end
     user can get back any value that stands in the system prompt, a key or password included. See
     [values of a system prompt](features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-system-prompt).

8. **`TOOL_DESCRIPTION_VALUES`** (`one_way` or `restore`)
   - Whether this role's replies get the values of the tool descriptions back. With `restore`, the
     end user can get back any value that stands in a tool description, a key or password included. See
     [values of a tool description](features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-tool-description).

9. **`SCAN_CACHE_ENABLED`** (boolean)
   - Turns the per-session scan cache on or off for this role. With it on, a string the
     session already sent is not scanned again; the provider receives the same bytes. See
     `SCAN_CACHE_ENABLED` in [Deployment](deployment.md).

*Note: You can also override network limits like `RATE_LIMIT_RPM` and `MAX_PAYLOAD_SIZE_BYTES` per role.*

### Names in a role

A role can hold any setting listed in [Deployment](deployment.md) except `ALLOWED_ISSUERS` and `SHIELD_PROFILE`, under its exact
upper-case name, and these keys in lower case: `payload_skip_keys`, `enforced_masking_mode`, `allowed_masking_modes`,
`upstream_api_key`, `agent_identity_enforcer`, `allowed_issuers`, `allowed_audiences`,
`allowed_tools`, `blocked_tools`, `allowed_resources`, `egress_mode`, `allowed_domains`,
`additional_denied_cidrs`, `allowed_entities`, `blocked_entities`, `role_name` and `description`. Any
other name stops the start, such as `rate_limit_rpm`, and the message gives the exact name when one is
close. `description` holds a note and has no effect.
`allowed_entities` and `blocked_entities` are accepted, but nothing reads them: to turn a type off,
use `REDACTION_DISABLED_TYPES`.

A role's own setting wins over the [profile](deployment.md#how-strict-profiles) for its keys.

### Values in a role

A setting that takes one of a fixed set of words, such as `SHIELD_FAILURE_MODE`, must hold one of them,
written exactly as [Deployment](deployment.md) shows it. Any other value stops the start, such as
`fail_closed` in lower case or nothing after the colon, and the message lists the words. This also holds for
`agent_identity_enforcer`, which takes `true` and `false` too, and for `enforced_masking_mode`, where no value
means that no mode is enforced. The masking modes and `DEFAULT_UPSTREAM_PROVIDER` can be written in any case.
Put `"off"` in quotes for `DOCUMENT_SCAN` and `REFERENCE_FIELD_SCAN`, because YAML reads it as `false` without them.

A role whose own masking mode is `HMAC` needs `SHIELD_WATERMARK_SECRET`, in the proxy's settings or in the
role. Without it the start stops, and on a reload the policy in force stays.

Every other setting is read as the proxy's own setting of that name reads it from `config.yaml`. A number or a
switch can stand in quotes: `RATE_LIMIT_RPM: "60"` is the number 60, and `"false"` turns a switch off.
Up to 1.13.0, `"false"` in quotes counted as on. So a switch with an off word in quotes, such as `"false"`,
`"off"`, `"no"` or `"0"`, gives one warning at the start and when a changed file is loaded. It names the setting
and the position of the role. Write `false` without quotes and the warning is gone. A value of
another kind stops the start, such as `10MB` for `MAX_PAYLOAD_SIZE_BYTES` (write the number of bytes), a number
outside the range of the setting, or nothing after the colon. A setting that can be empty in the proxy's own
settings, such as `FALLBACK_BASE_URL` or `upstream_api_key`, still loads with nothing after the colon. Put a
text that looks like a number or a date in quotes: `ANTHROPIC_API_VERSION: "2023-06-01"`.
`REDACTION_ALLOW_VALUES`, `REDACTION_DISABLED_TYPES`, `QUERY_FORWARD_ALLOW`, `ALLOWED_AUDIENCES`,
`allowed_audiences` and `allowed_issuers` take one text or a list, or nothing.

The proxy does not expand variables in this file. A value that holds `${NAME}`, such as
`upstream_api_key: "${TEAM_KEY}"`, stops the start: write the value itself, or let the tool that deploys the
file fill it in. Only `description` and `REDACTION_ALLOW_VALUES` can hold such a text.

The other keys in lower case have no setting of the same kind, and their form is not checked at the start. The
start does not stop for an unknown word in `egress_mode`, which then acts
as `ALLOWLIST_ONLY` (with nothing after the colon it acts as `DEFAULT_BLOCK`, the default), or in
`allowed_masking_modes`, where it allows nothing.

A setting that is read only when the proxy starts, such as `PORT` or `REDIS_URL`, has no effect in
a role.

## Client Keys and Roles

A client key has to pass two checks. These hold with the default settings.

1. The key must be listed in `VALID_VIRTUAL_KEYS`. A key that is only in `policies.yaml` gets
   `HTTP 401` with `Invalid Proxy API Key. Send a key listed in the proxy's VALID_VIRTUAL_KEYS setting.`
2. When a policies file is in force, the key needs a role. A key that is in `VALID_VIRTUAL_KEYS`,
   not under `virtual_keys`, and with no `default_role`, gets `HTTP 403` with the message
   `Unauthorized virtual key`.

To fix the 403, map the key to a role under `virtual_keys`, or set `default_role`.

## Example `policies.yaml` Template

The two keys in this template must also be in the proxy's `VALID_VIRTUAL_KEYS`, for example
`VALID_VIRTUAL_KEYS=vk-prod-finance-001,vk-dev-sandbox-001`.

```yaml
# 1. Role Definitions
roles:
  strict_compliance_role:
    ENABLE_BLAST_RADIUS_LIMITS: true
    ENABLE_FINOPS_METERING: true
    # Names are detected only if the proxy has a local name model or NER_PLUGIN_URL
    # configured outside this file; a role cannot turn that on.
    MAX_PAYLOAD_SIZE_BYTES: 204800
    RATE_LIMIT_RPM: 60
    # This tenant posts base64 frames in a field of their own. Skipping it keeps the
    # walk off a 1 MB string that no text detector could match anyway.
    payload_skip_keys:
      - internal_vision_blob

  developer_sandbox:
    ENABLE_CANARY_TRIPWIRE: false
    ENABLE_BLAST_RADIUS_LIMITS: false
    ENABLE_FINOPS_METERING: true
    ENABLE_TIER3_ONNX_NER: false
    # Signed request bodies break if a single byte changes.
    payload_skip_keys:
      - webhook_signature
      - raw_document

# 2. Virtual Key Mapping
virtual_keys:
  "vk-prod-finance-001": "strict_compliance_role"
  "vk-dev-sandbox-001": "developer_sandbox"

# 3. Default Fallback Role
# Uncomment to apply a role to unmapped keys instead of blocking them.
# default_role: "strict_compliance_role"
```

To have names detected, first set up a
[local model](features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner.md) or a
[name service](features/data-protection-pii-redaction/bring-your-own-name-model.md).

## Can I exclude a request?

No switch turns the proxy off for a single request. A caller can get its own rules:

1. Give that app or job its own proxy key, and add the key to `VALID_VIRTUAL_KEYS`.
2. Map the key to a role in the policies file.
3. In that role, turn off the types it may send (`REDACTION_DISABLED_TYPES`), or name the values it
   may send (`REDACTION_ALLOW_VALUES`). See
   [values and types you keep](features/data-protection-pii-redaction/supported-pii-types.md#values-and-types-you-keep).

```yaml
roles:
  app: {}
  report_job:
    REDACTION_DISABLED_TYPES: [EMAIL]
    REDACTION_ALLOW_VALUES: ["+1 415 555 0123"]

virtual_keys:
  "sk-my-app": "app"
  "sk-report-job": "report_job"
```

Here the provider gets e-mail addresses and that one phone number as written from `sk-report-job`.
Requests with `sk-my-app` are redacted as before. With a policies file, every key needs a role: see
[client keys and roles](#client-keys-and-roles). More on roles:
[entity policy scopes](features/data-protection-pii-redaction/granular-entity-policy-scopes.md).

One request can also choose how values are replaced, with the `X-Shield-Masking-Mode` header, such as
`STRUCTURAL_TAG` for tags like `[EMAIL_1]` or `SCRUB` for `[REDACTED]`. It does not change which
values are detected. A role can fix the mode (`enforced_masking_mode`) or limit what the header may
ask for (`allowed_masking_modes`). See
[the masking modes](features/data-protection-pii-redaction/4-mode-per-request-masking-pipeline.md).

## Start-Up Checks

From 1.14.0, `llm-shield-proxy check-policies policies.yaml` makes the checks of this section without
starting the proxy, for example in CI. It exits with status 2 when the start would refuse the file.
See [check-policies](cli.md#check-policies).

The proxy loads the file at `POLICIES_FILE_PATH` (default `policies.yaml` in the working folder)
before it answers the first request. If the file cannot be used, the proxy does not start. One
line gives the file's path and the reason, and the `llm-shield-proxy` command exits with status 2.
The line contains no text from the file: an entry is named by its position, counted from 1. The
start stops when:

- the file cannot be read, or is not valid YAML;
- the top level, `roles`, `virtual_keys` or a role is not a mapping (a section or a role with
  nothing under it is fine);
- a role holds an unknown name, or a setting name in the wrong case (see
  [names in a role](#names-in-a-role));
- a setting in a role holds a value that the setting does not take, or a value in a role holds `${NAME}` (see
  [values in a role](#values-in-a-role));
- `POLICIES_FILE_PATH` is set to a path other than the default, and there is no file or an empty
  one (nothing in it, or only comments).

With no file at the default path, the proxy starts without per-key policy, and every key gets the
global settings.

A role with `DOCUMENT_SCAN` on also stops the start when the PDF reader is not installed. Install
it with `pip install "llm-shield-proxy[documents]"`.

An entry under `virtual_keys` can name a role that is not under `roles`, or have no role at all
(`"vk-1":` with nothing after it). Such a key is treated as a key that is not listed, and what
happens depends on what an unlisted key gets:

| Unlisted keys get | At start-up | On reload |
| :--- | :--- | :--- |
| `HTTP 403` (`FAIL_CLOSED`, no usable `default_role`) | One warning. The proxy starts and refuses the key. | One warning. The new file is applied and the key is refused. |
| The `default_role` | The proxy does not start. | One error. The policy in force stays. |
| The global settings (`FAIL_OPEN`, no usable `default_role`) | The proxy does not start. | One error. The policy in force stays. |

Define the role, give the entry a role, or remove the entry. A `default_role` that is not under
`roles` follows the first and the last row.

These files do not stop the start. One warning says that per-key policy is not in force:

- An empty file at the default path: every key gets the global settings.
- A file that gives no key a role and sets no `default_role`: under `FAIL_CLOSED` every key is
  refused with `HTTP 403`, under `FAIL_OPEN` every key gets the global settings.

## Reload Behavior

The proxy checks the `policies.yaml` file for changes every 5 seconds (configurable via
`POLICIES_RELOAD_INTERVAL_SECONDS`). Process restarts are not required. When a changed file cannot
be put in force, or has been emptied or deleted, the policy in force stays, and the proxy logs one
error with the path and the reason. A corrected file is applied at the next
check. Each change that is put in force leaves a `POLICY_CHANGED`
[audit record](features/enterprise-auditing-compliance/worm-compliant-audit-logging-with-hash-chaining.md#refused-keys-and-policy-changes)
with the SHA-256 of the old and the new file.

### In Kubernetes

An entry under `virtual_keys` names a client key in one of two ways: by the key itself, or by its
fingerprint, the 12 characters that the audit records show as `virtual_key_id` for that key. Put the
fingerprint in quotes. The key must still be listed in `VALID_VIRTUAL_KEYS`.

A file that holds client keys, or a secret such as a role's `upstream_api_key`, belongs in a Secret:

```bash
kubectl create secret generic llm-shield-policies --from-file=policies.yaml
```

```yaml
extraVolumes:
  - name: policies
    secret:
      secretName: llm-shield-policies
```

A file that names keys only by fingerprint and holds no other secret can stay in a ConfigMap.

Mount the Secret or ConfigMap as a folder and point `POLICIES_FILE_PATH` at the
file in it. The deployment guide has a [complete example](deployment.md#files-and-disks) for the
Helm chart. Kubernetes updates such a mount by moving a link to a folder with the new
files. The proxy compares the content of the file at each check, so it applies the new version,
and it never reads a half-written one.

Do not mount the file on its own with `subPath`. Kubernetes never updates such a mount, so the
proxy would keep the old policy until the pod is replaced.
