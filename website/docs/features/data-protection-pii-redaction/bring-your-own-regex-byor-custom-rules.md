# Bring-Your-Own-Regex (BYOR) Custom Rules

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
**Bring-Your-Own-Regex (BYOR)** enables you to load custom Tier 1 detection rules from a YAML configuration file. This allows operators to match internal identifiers (like employee IDs or project codenames) without modifying the proxy's source code.

## How It Works
Custom patterns are loaded, validated, and compiled alongside the built-in Tier 1 rules. 

1. **YAML Ingestion:** The proxy reads a mounted `custom_regex.yaml` file during startup (FastAPI `lifespan` event).
2. **Validation:** A Pydantic loader validates the `name`, `pattern`, and optional `description` fields.
3. **Compilation:** Supported custom patterns are compiled using `google-re2`, which prevents catastrophic backtracking. Unsupported regex constructs are safely rejected.

```mermaid
flowchart LR
    A[custom_regex.yaml] --> B(Pydantic Validator)
    B --> C(google-re2 Compilation)
    C --> D[Active Tier 1 Engine]
```

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `CUSTOM_REGEX_PATH` | Absolute path to the YAML file containing custom rules. | [View in deployment.md](/docs/deployment) |
| `CUSTOM_REGEX_ON_ERROR` | `refuse` (default) or `warn`. What happens at start-up when the file cannot be used. | [View in deployment.md](/docs/deployment) |

### When the file cannot be used
When `CUSTOM_REGEX_PATH` is set and the file is missing, cannot be read, is not valid YAML, is
empty, has a top-level key other than `custom_patterns`, `profiles` and `tenant_mappings` (for
example a misspelt `custom_pattern:`), or has an entry that is not valid or that RE2 does not
accept, the proxy refuses to start. One line names the file and the problem: the YAML line
number, the top-level key by its number (with the section name it is close to, if any), or the
entry by its number and name (for example `custom_patterns entry 2 pattern` or
`a tenant_mappings entry`). It never prints a pattern's text, a `tenant_mappings` key (a client
key) or any other value from the file. The exit status is 2. A file with only `profiles` or `tenant_mappings` is valid.

With `CUSTOM_REGEX_ON_ERROR=warn` the proxy logs the same line as a warning and starts with the
entries that did load. Up to 1.8.0 it always started, and an error anywhere in the file could
leave all custom patterns out, so the values they should protect reached the provider.

When `CUSTOM_REGEX_PATH` is set, the start-up log says `Loaded N custom patterns:` followed by
their names, or `none`. `Loaded 0` means no custom pattern protects anything.

### Names of custom patterns
Write a pattern's `name` with letters, digits and underscores, for example `ACME_ID`. It becomes
part of the placeholder (`[ACME_ID_1]`). Do not use a `:` in it. With `REDIS_URL` set, the values
of a pattern named `ACME:ID` came back wrong (`ID:` was added in front) from the second request of
a session on. The proxy now refuses to start with such a name when `REDIS_URL` is set, and names
the entry. `CUSTOM_REGEX_ON_ERROR=warn` starts it anyway, with that error still there. Without
`REDIS_URL` such a name works, and the proxy only logs a warning.

After you rename a pattern, sessions that are still in Redis keep the wrong values until they
expire (`SESSION_TTL_SECONDS`). Start a new session to avoid them.

The `assess` and `benchmark` subcommands do not refuse: they log the same line as a warning
and run without the patterns that did not load.

### Configuration Example
```yaml
custom_patterns:
  - name: INTERNAL_PROJECT_CODENAME
    pattern: "(?i)PROJECT-(APOLLO|ZEUS|ARES)-\\d+"
    description: "Matches sensitive internal R&D project codes"
  - name: PROPRIETARY_BILLING_ID
    pattern: "\\bBILL-[A-Z0-9]{8,12}\\b"
```

Do not put `^` at the start or `$` at the end of a pattern: it then matches only when the whole text
is the ID, not when the ID stands in a sentence. `\b` marks the edge of a word made of ASCII letters,
digits and underscores, so leave it out beside an accented letter. Check a pattern with
`llm-shield-proxy redact "Invoice BILL-ABC12345 is due"`.

## Implementation Details & Edge Cases
* **Regex Flavor Compatibility:** The RE2 engine does not support advanced constructs like lookbehinds or backreferences. Always validate your patterns; unsupported patterns will be rejected.
* **Execution Order:** Custom rules execute concurrently with built-in Tier 1 rules. If an entity matches both a custom rule and a built-in rule, the proxy tags it safely without double-masking.

## FAQ

**Q: What happens if a poorly written regex (e.g., `(a+)+$`) is added to the YAML?**
A: The RE2 engine automatically rejects syntax that can cause backtracking-based exponential slowdowns (ReDoS). However, you should still benchmark your rule set to measure the impact of evaluating a large number of custom patterns.

**Q: Can I hot-reload `custom_regex.yaml` without dropping active streams?**
A: No. Regex compilation occurs at startup for maximum performance. You must restart the proxy pod to apply new regex rules. *(Note: RBAC policies in `policies.yaml` can be hot-reloaded).*

**Q: How do custom rules interact with Synthetic Masking?**
A: BYOR entities default to structural strings. If Synthetic Masking is enabled, they will be masked with an anonymized hash or generic placeholder, unless a specific synthetic locale provider is mapped to the custom rule's name.

## Practical Effect
While built-in patterns cover standard formats (like credit cards and emails), BYOR rules allow you to seamlessly redact proprietary data formats. When adding custom rules, be sure to evaluate them for false positives, false negatives, and latency against a representative dataset.

## Related Tests
Tests: [`tests/test_pii_engine.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_pii_engine.py).
