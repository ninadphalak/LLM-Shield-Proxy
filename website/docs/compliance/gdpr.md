# GDPR engineering considerations

LLM-Shield-Proxy provides controls that may support an organization's GDPR program. It does not
determine lawful basis, satisfy data-subject rights, set retention policy, or make a deployment
GDPR compliant. Controllers and processors remain responsible for those decisions and for legal
review.

[For data-protection officers](data-protection-officers.md) goes through the articles one by one and has draft
text for an impact assessment and a record of processing.

## Data minimization and erasure

- The proxy can replace detected values before it builds a request for the configured upstream. Detection has false positives and false negatives, so test it on the languages and data in scope. Note that name (PERSON) redaction needs a name model: a local ONNX model, or a name service you run and set in `NER_PLUGIN_URL` (1.13.0 or later). With neither, name redaction is inactive.
- Structured audit events are designed to record categories and decisions instead of prompt and
  response bodies. Verify errors, traces, custom attributes, and downstream log systems
  separately.
- Local and Redis vault mappings expire after a configured TTL. Values of a session go 1 hour after
  their last use by default. Values kept for the next turn of a Responses API conversation go after 8
  hours (`NEXT_TURN_VALUES_SECONDS`). Expiry does not prove that every
  copy was erased from memory, replicas, persistence files, backups, logs, or downstream systems.
- From 1.18.0 the [`delete-values` command](/docs/cli#delete-values) deletes the stored values of one
  session or conversation before they expire. You need its session id or reply id: the proxy cannot
  search by person.
- A TTL is not a complete process for Article 17 requests. The organization should identify and
  handle every other system that stores the data.

## Data protection by design

The masking mode controls how a detected value is represented:

- `SYNTHETIC` uses a deterministic, format-aware substitute within the configured mapping scope.
- `STRUCTURAL_TAG` uses a token such as `[EMAIL_1]`.
- `SCRUB` uses a fixed marker and creates no rehydration mapping for that value.
- `STATELESS_CRYPTO` encrypts selected values in the payload with AES-256-GCM. Rehydration requires
  an intact token and the correct key and context.
- `HMAC` uses the type and a keyed digest, and creates no rehydration mapping.

None of these modes makes the text anonymous by itself. Where your side can restore the values, the
masked text is pseudonymised, and stays personal data for you (Article 4(5) and Recital 26).

These modes do not improve detector recall. They can also change tokenization, model behavior,
schemas, and response fidelity. Test the selected mode with the actual provider and workload.

## Contracts, records, assessments and transfers

The proxy does not replace any of these. You need a contract with the model provider (Article 28), an entry
in your record of processing (Article 30), an impact assessment where the risk is likely to be high (Article 35),
and a basis for a transfer outside the EU (Articles 44 to 46). Masked requests can still be personal data, so
masking does not remove the need.

## Security of processing

The proxy can contribute to a layered security design through TLS/mTLS configuration, identity
and policy checks, SSRF controls on supported paths, and signed audit records. Each control has a
defined boundary. Local audit files are not WORM storage, and the default best-effort audit mode
can drop events under queue pressure.

See the [architecture](/docs/architecture), [limitations](/docs/limitations), and
[compliance evidence boundaries](/docs/compliance-overview) before using these controls in an
assessment.
