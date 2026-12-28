# Role-Based Policy-as-Code & Hot-Reloading

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
**Role-Based Policy-as-Code & Hot-Reloading** allows security teams to manage RBAC roles and routing settings in a YAML file (`policies.yaml`). The proxy periodically polls this file and hot-reloads it in memory without requiring a full process restart.

## How It Works
Waiting for a Kubernetes deployment rollout during an active security incident is too slow.

1. **GitOps Integration:** Policies are defined in a `policies.yaml` file, typically mounted in Kubernetes from a Secret (when the file holds client keys or other secrets) or a ConfigMap. The [deployment guide](/docs/deployment#files-and-disks) shows the Helm values for it.
2. **Asynchronous Polling:** A background task polls the file for a new SHA-256 hash.
3. **Validated Replacement:** When a change is detected, the proxy validates the new YAML structure. If valid, it atomically swaps the in-memory policy reference.
4. **Request-Scoped Transition:** Existing in-flight requests finish using the policy they started with. New requests immediately use the new policy. This holds for the MCP tool rules of a role too (`allowed_tools`, `blocked_tools`, `allowed_resources` and the egress keys), unless [another source](/docs/pluggable-rbac-engine#which-source-answers) such as OPA answers for them.

```mermaid
flowchart LR
    A[Security Team pushes YAML] --> B(K8s Secret or ConfigMap Updates)
    B --> C(Proxy Polling Thread)
    C -->|Diff Detected| D[Parse & Validate]
    D --> E[Atomic Pointer Swap in Memory]
```

## Performance Profile
- **Overhead:** Parsing and validating the YAML takes a few milliseconds but runs concurrently on a background worker thread, ensuring the main proxy event loop is not blocked.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `POLICIES_FILE_PATH` | The path of the policies file (default `policies.yaml` in the working folder). In Kubernetes, the path inside the mounted Secret or ConfigMap. | [View in deployment.md](/docs/deployment#files-and-disks) |
| `POLICIES_RELOAD_INTERVAL_SECONDS` | The polling interval to check `policies.yaml`, `config.yaml` and `.env` for changes (default 5s). | [View in deployment.md](/docs/deployment#changing-the-files-while-the-proxy-runs) |

## Implementation Details & Edge Cases
* **Validation Safety:** If a malformed YAML file is pushed (for example invalid syntax, or a role with a misspelled setting name or a value that the setting does not take), the proxy rejects it, logs an error, and **continues using the last known good policy**. This prevents an accidental Denial of Service (DoS). At start-up there is no earlier policy to keep, so the proxy does not start. See [start-up checks](/docs/policies#start-up-checks).
* **Propagation Delay:** Reload time includes the polling interval plus the time it takes Kubernetes to propagate Secret or ConfigMap updates to the mounted pod volume (which can take up to a minute). Mount it as a folder: Kubernetes never updates a file mounted with `subPath`.

## FAQ

**Q: Can I use this to hot-reload TLS certificates or core regex rules?**
A: No. TLS certificates and compiled regex patterns currently require a graceful pod restart. Hot-reloading strictly applies to the RBAC roles and tool governance settings defined in `policies.yaml`.

## Practical Effect
This feature allows rapid iteration and incident response for RBAC and tool governance policies without dropping active proxy connections or requiring full deployment rollouts.

## Related Tests
Tests: [`tests/test_policy_engine.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_policy_engine.py), `tests/test_policy_file_at_start_up.py`, `tests/test_role_values_are_checked.py` and `tests/test_tool_rules_in_the_policies_file.py`.
