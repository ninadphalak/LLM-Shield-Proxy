---
title: Answers for a security review
description: Answers about LLM-Shield-Proxy for a vendor security questionnaire. What you can verify yourself, access control, data handling, logging, development, incidents and continuity, with the limits of each.
---

# Answers for a security review

A team that runs LLM-Shield-Proxy, or puts it in a product, is often asked about it in a vendor
questionnaire. These answers describe release 1.17.0. "You" is the company that runs the proxy.
A setting can change an answer, so check each one against your own settings before you send it.
The proxy can support your security controls. It does not make a deployment compliant with any
framework.

## What you can verify yourself

- **Signed images and Helm chart.** Release images are signed with cosign. Run the commands
  under [verify it yourself](/docs/features/secure-infrastructure-service-mesh/ci-cd-supply-chain-security).
- **SBOM.** Each platform image carries a signed SPDX list of its contents. The files are also
  attached to each [GitHub Release](https://github.com/ninadphalak/LLM-Shield-Proxy/releases).
- **Tests and scans.** Read the workflow files for the
  [tests and static checks](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml)
  and for the
  [dependency and image check](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/dependency-check.yml),
  and see their [runs](https://github.com/ninadphalak/LLM-Shield-Proxy/actions). One of the jobs
  installs the Helm chart on a test cluster and sends requests through its Service.
- **Change control.** [How this project controls its changes](change-control.md) says what is
  required before a merge and what is not.
- **Published advisories.** They are on the
  [security advisories page](https://github.com/ninadphalak/LLM-Shield-Proxy/security/advisories).
- **Behavior.** Run the [conformance benchmark](/docs/conformance/reproducing) on your own setup.

## Access control

### Where does it run, and do you host any of our data?

It runs in your own infrastructure: a container, a Python package, or the Helm chart. There is no
hosted service and no account with the project, and the project receives none of your data. You
choose the country and the data center. The source is Apache 2.0. See the
[deployment guide](/docs/deployment).
To keep every place in the EU, see [keeping data in the EU](/docs/compliance/keep-data-in-the-eu).

### How are callers authenticated?

Clients send a key from `VALID_VIRTUAL_KEYS`; any other key is refused with HTTP 401. Two
settings relax this, and both are off by default: `OVERRIDE_CLIENT_AUTH` and
`ENABLE_OPEN_BYOK_PASSTHROUGH`.

Some endpoints do not check this key, so limit who can reach them: the health pages, the API
description pages (`/docs`, `/redoc`, `/openapi.json`), `/metrics` (until you set
`METRICS_BEARER_TOKEN`), the audit public key page and the Envoy `ext_proc` hook. The Kubernetes
webhook is off by default and has its own token setting, `K8S_WEBHOOK_AUTH_TOKEN`.

### Do you support single sign-on and multi-factor sign-in?

No. The proxy has no user accounts, no passwords and no admin console. Use your own single
sign-on and multi-factor sign-in for the host, the settings and the secret store.

### Can access be limited by role?

Yes. A [policy file](/docs/policies) maps each key to a role, and a role can set detection, the
masking mode, rate limits and the provider key. With a policy file and the default
`SHIELD_FAILURE_MODE=FAIL_CLOSED`, a key with no role and no default role is refused with
HTTP 403. Rules for MCP tool calls can come from the policy file, OPA, Vault or Redis. You design
the roles and review them.

### How is access removed, and how often is it reviewed?

This is your job. Remove the key from `VALID_VIRTUAL_KEYS`. A change to a `config.yaml` or `.env`
file that was read at start-up is applied while the proxy runs. A key set in the process
environment, as with a Helm Secret, changes only with a restart. See
[the limits](/docs/deployment#changing-the-files-while-the-proxy-runs). The proxy keeps no list
of joiners and leavers and runs no access review.

### How are keys and secrets stored?

The proxy reads them from the environment, a settings file or HashiCorp Vault. The Helm chart also
works with Kubernetes Secrets and the External Secrets Operator. The proxy does not encrypt them
itself, and caller keys have no expiry date, so set your own rotation schedule. The proxy's own
logs and audit records show a fingerprint of a caller key, not the key.

### Do our applications hold the model provider's key?

Not by default. The provider key stays on the proxy and applications use their own proxy key.
The proxy adds the provider key to the outgoing request.

### How are teams or customers kept apart?

Stored values belong to one caller key and one session id. A reply gets real values back only for
the same key and session that sent them. A Responses API request without a session id is the one
exception: its values belong to the caller key, its role and the id of the reply, and a later request that
names this id in `previous_response_id`, or fetches that reply, gets them back. The same holds for a stored chat completion. A session id or a reply id works as a
secret within a key, so give each application its own key and use random session ids. With `OVERRIDE_CLIENT_AUTH` on, every
caller counts as the same key. See [limitations](/docs/limitations).

### Does the supplier have remote access to our deployment?

No. The maintainer has no access to it. The proxy makes no call to the project and does not check
for updates.

## Data handling and encryption

### What data leaves the network?

The request goes to the model provider you configure, with the values the proxy detected replaced
by stand-ins. Values it does not detect are sent as written. Out of the box the proxy calls only
that provider. A fallback provider, Redis, a name-detection service and telemetry are each off
until you configure them. When telemetry is on, it sends trace spans and usage counts to the
address you set; the usage count holds no request or reply text.

### Which sub-processors do you use, and is our data used to train models?

The project uses none for your data, because it receives none of it. It trains nothing on your
data. The model provider and every service you connect to the proxy are your own suppliers. Your
contract with the provider decides what it does with your requests.

### Does the proxy find all personal data?

No. No detector is complete. Names are found only with a name model or a name-detection service
that you set up. Some identifiers, such as dates other than a labeled date of birth, are not found
by pattern. Pictures are not read, and PDF and Word files are read only when you turn it on. Test
it on synthetic samples of your own data before you rely on it. See
[limitations](/docs/limitations) and the [published test results](/docs/conformance/results).

### How long is data kept?

The real values of a session are kept for `SESSION_TTL_SECONDS` after their last use, 3600 seconds
by default, in the proxy's memory or in Redis if you connect it. They are also in the proxy's
memory while it handles a request, so run it inside your trust boundary. How long logs are kept is
your choice.

A request without a session id stores nothing for later requests, with one exception that is on by
default. For an OpenAI Responses API request the proxy keeps the real values with their stand-ins, so that
the next turn of the conversation can have them restored. They are kept in the same place as those of a
session, for `NEXT_TURN_VALUES_SECONDS` after their last use, 28800 seconds (8 hours) by default. Nothing is
kept when the request has `"store": false` or the caller sends no key.

For such a reply the proxy also keeps a marker for 30 days (`EXPIRED_TURN_MARKER_SECONDS`), in the same place. It is a hash of the
reply's id, the caller's key fingerprint and its role, keyed with `SHIELD_ENCRYPTION_KEY` when that is set. It holds no real value and no id in clear.
With it the proxy refuses a later request that needs values it no longer has.

To turn both off for all requests, set
`KEEP_VALUES_FOR_NEXT_TURN=false`. See
[follow-up turns](/docs/features/data-protection-pii-redaction/stateless-redis-ttl-vault#follow-up-turns-without-a-session-id).

### How is data deleted, for example at the end of a contract?

This is your job. Stored values expire after the times above. From 1.18.0 the
[`delete-values` command](/docs/cli#delete-values) deletes those of one session or conversation
early, and leaves an audit record. To remove everything, delete the proxy's data in Redis, its logs and audit files,
and your Redis snapshots and backups.

### Is data encrypted at rest?

You set this up. By default the proxy stores values in Redis as plain text. From 1.18.0 it
encrypts them with your own key (AES-256-GCM) when you set
[`STORED_VALUES_ENCRYPTION_KEYS`](/docs/features/data-protection-pii-redaction/stateless-redis-ttl-vault#encrypt-the-stored-values).
Stand-ins, counts, lengths and session ids stay readable. `SHIELD_ENCRYPTION_KEY` does not encrypt stored
values. Also use a Redis service that encrypts its disks, or turn off saving to disk. The project's
Terraform module for Amazon ElastiCache turns encryption on. The masking modes `SCRUB` and `STATELESS_CRYPTO` keep no stored
values. Encrypt the disk that holds the audit files.

### Is data encrypted in transit?

Yes, when you configure it. The proxy serves TLS and mutual TLS with your certificate files, or
you end TLS in front of it. It can present a client certificate to the provider. It verifies the
certificate of an `https` provider unless `INSECURE_SKIP_VERIFY` is on, and accepts a `rediss://`
address for Redis. Use `https` for every provider address. See
[TLS and mTLS](/docs/features/secure-infrastructure-service-mesh/tls-mtls-support).

### Is the cryptography FIPS 140-3 validated?

No. The proxy uses AES-256-GCM, SHA-256 and Ed25519 from the Python `cryptography` package. It
tests itself at start-up. That test is not a FIPS 140-3 validation.

### Will you sign a data processing agreement or a HIPAA business associate agreement?

No. The project publishes no such agreement, and it holds none of your data. Sign these with your
model provider and your hosting provider. Requests from people about their data are also yours to
answer.

## Logging and monitoring

### What does the audit log record?

For each model request with a JSON body that the proxy sends on: the time, the request id, the fingerprint of the caller
key, a session reference, the path, the status, the role, and how many values of each type were
replaced. It does not hold the values. It also records other events, such as refused keys, applied
changes of the policy file and MCP tool calls. It is not a record of every event. The Envoy hook
records less: see the [SOC 2 page](soc2.md).

### Are refused access attempts logged?

Yes. The application log names the route and the header, never the key, and counts repeats within
a short time. The audit log also records requests refused because of their key, at most 60 a
minute for each process and 5 for one key. The `llm_shield_access_refused_total` metric counts
them all. The client's address is in the server's access log or your load balancer's log.

### How is the audit log protected against changes?

Each record holds the hash of the record before it and an Ed25519 signature. The `audit-verify`
command finds a record that was changed, moved or removed from the middle. It cannot show from the
file alone that records were cut from the end. Set your own signing key and copy the files to
storage that cannot be changed. See [immutable retention](/docs/immutable-retention).

### Can audit records be lost?

By default, yes. The default mode writes to standard output and drops records if its queue is
full. A metric counts the dropped records. Set `AUDIT_DURABILITY=required` and
`AUDIT_DURABLE_PATH` to wait until each record is on disk. A model request whose record cannot be
saved then gets an error, although the provider may already have received the masked request.

### How long are logs kept, and can they go to our SIEM?

This is your job. Audit records are JSON lines on standard output or in a file, so your log
collector can read them. The proxy does not send them to a SIEM and never deletes an audit file.
Set the retention time in your log system.

### What monitoring is there?

Prometheus metrics at `/metrics`, and OpenTelemetry traces that are off by default. The Helm chart
has alert rules that you can turn on. Set `METRICS_BEARER_TOKEN` to protect the metrics. You
collect the data and answer the alerts. See [operations](/docs/operations).

### Are configuration changes tracked?

Partly. The audit log records an applied change of the policy file, not a change to `config.yaml`
or `.env`. Keep your settings and policy file in version control and approve changes there. The
proxy does not apply a policy file it cannot use, and keeps the one in force.

## Development and vulnerabilities

### How are changes to the software controlled?

Changes reach the main branch through a pull request. One check, an automated review, is required
before a merge. Tests, static checks and container tests also run, but no rule makes them block a
merge. There is one maintainer and no second human approver.
[How this project controls its changes](change-control.md) gives the detail, including the two
automated paths that no one reviews.

### How is the code tested for security?

A pull request runs the test suite with a real Redis server, the Bandit security scanner, GitHub
CodeQL and a type checker. The suite includes tests with random hostile input. The image is built
and started in a test, and the Helm chart is installed on a test cluster.

### Do you scan dependencies and the container image for known weaknesses?

Yes. `pip-audit` and Grype run on every pull request and every day. A weakness of high or critical
severity that has a fix fails the check. Scan the image you deploy as well.

### How do we know a release is genuine, and is there an SBOM?

Release images on GitHub Container Registry are signed with cosign and carry SPDX SBOMs, which
are also attached to the GitHub Release. From 1.13.0 the images on Docker Hub and the Helm chart
are signed too.
[Signed supply chain](/docs/features/secure-infrastructure-service-mesh/ci-cd-supply-chain-security)
shows how to verify them. The source archive on the GitHub Release has a signed checksum, but the
public key is not published in the repository. Python packages on PyPI are uploaded by hand and
are not signed.

### How do we report a vulnerability?

Use GitHub private vulnerability reporting, as
[SECURITY.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/SECURITY.md) describes. The
report stays private until a fix is published. Please do not open a public issue.

### How fast are vulnerabilities fixed?

This is a single-maintainer project. There is no staffed response rota and no guaranteed
turnaround. Reports are read and acknowledged; a fix timeline depends on severity and on the
maintainer's availability. Only the latest minor release line gets fixes, so plan to stay on it.

### How will we hear about vulnerabilities?

Security fixes are announced in the release notes and as GitHub security advisories. See
[security announcements](/docs/security-announcements) for the releases feed and release watching.

### Is there an independent penetration test?

No. The project has published no independent test report. The
[penetration test scope](/docs/pentest-scope) tells your own testers what the proxy promises, what
to test and how to set it up.

### Do you have a SOC 2 report or an ISO 27001 certificate?

No. The project has neither. The proxy can support your SOC 2 controls, and the
[SOC 2 page](soc2.md) says what it does and what stays your job.

### How is the container hardened?

It runs as a non-root user. The Helm chart makes its root file system read-only and drops all
Linux capabilities. With `docker run`, set a read-only file system yourself. The chart's network
policy is off by default, so turn it on or use your own.

## Incidents and continuity

### What is your incident response process?

You run the proxy, so you detect and handle incidents in your deployment. The operations page has
[steps for a suspected leak](/docs/operations). If the cause is a weakness in the software, report
it privately. The project promises no notice time.

### What happens when something fails?

`SHIELD_FAILURE_MODE=FAIL_CLOSED` is the default. If a request cannot be masked, it is not sent.
With `ENABLE_RESPONSE_PII_REDACTION=true`, a reply that cannot be scanned is stopped too.
If Redis cannot be reached, a request that needs it is refused with HTTP 503. By default a
provider call is retried after a connection error or a 408 or 5xx answer. A call that ran out of
time after it was sent is not sent again. You can set a fallback provider. Behind LiteLLM, a
request is blocked when the proxy is unreachable. The settings are in the
[deployment guide](/docs/deployment).

### What about availability, backup and disaster recovery?

This is your job: set the targets and test the recovery. Run several copies that share one Redis.
The proxy has health checks and lets open requests finish when it stops, and the Helm chart has an
optional autoscaler. The proxy makes no backups. If Redis data is lost, stand-ins from earlier
turns may not be restored.

### What support or service level do you offer, and what if the project stops?

It is an open-source project with one maintainer. There is no support contract or service level.
The code is Apache 2.0, so you can keep and change your copy. Pin the image version you tested and
keep a copy of it. A [30-day pilot](/docs/design-partner-pilot) with the maintainer's help is
available for evaluation.

Questions about things this repository cannot show, such as insurance, a legal entity or staff
training, are answered by the maintainer on request.
