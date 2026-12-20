# 30-Day Design Partner Pilot

The maintainer helps a small number of teams try LLM-Shield-Proxy on their own test setup for 30
days. It is for teams that send regulated data to an LLM provider, such as patient data,
financial data or client documents. It is a technical evaluation. It does not certify a
deployment as compliant with anything.

## Who it is for

- Healthcare and life sciences teams handling patient data.
- Financial services teams handling customer financial or card data.
- Legal and professional services teams handling client documents.
- Security consultancies that set up LLM gateways for clients.
- Startups that build LLM features for any of the above.

## What you provide

- One person on your side who runs the evaluation.
- A test environment that is not production.
- A typical LLM or MCP workload, or synthetic data that looks like it.
- A 30-minute call once a week.

**Do not send production data or live credentials to the maintainer.** All testing runs inside
your own environment.

## The 30 days

### Week 1: scope and baseline

Choose the test workloads and the masking settings, pin the deployment configuration, and write
down what counts as a pass or a fail.

### Week 2: integration

Connect one application. Check that values are replaced in the request and restored in the
reply, including streamed replies. Write down any request shape the proxy does not handle.

### Week 3: security and operations

Run load tests and the [conformance benchmark](/docs/conformance/reproducing). Check that requests
are refused when they cannot be masked, that audit records are kept, and how much latency and
memory the proxy adds in your environment.

### Week 4: decision

Compare the results with the Week 1 criteria. Write a short technical summary with no personal
data in it, and decide whether to go on to production.

## Before you start

- [Using it with patient data](/docs/compliance/patient-data) lists the settings a healthcare
  team usually needs.
- [Answers for a security review](/docs/compliance/security-review) covers the questions a
  customer or your own security team will ask.
- The [pilot assessment](/docs/guides/pilot-assessment) tool measures a sample of your traffic
  offline, with no model call.

## Apply

Email `ninad.phalak@gmail.com` with the subject **LLM-Shield-Proxy 30-Day Pilot**. Say which
industry you work in, what data you need to protect, which LLM stack you use, and when you would
like to start.

Questions before you apply can go to
[GitHub Discussions](https://github.com/ninadphalak/LLM-Shield-Proxy/discussions).

Already running it? [Add yourself to the adopters list](/docs/adopters).
