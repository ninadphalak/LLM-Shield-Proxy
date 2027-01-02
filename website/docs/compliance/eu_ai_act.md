# EU AI Act engineering support

Whether the EU AI Act applies to you, how your system is classified, and which duties you have as a
provider or a deployer need a legal analysis of your own. LLM-Shield-Proxy can support parts of a
record-keeping and oversight design. It does not establish conformity.

The law was read on 30 December 2026, in the
[consolidated text of Regulation (EU) 2024/1689](https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27/eng).
Check it again before you rely on this page.

## Which dates apply

[Regulation (EU) 2026/1744](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng) moved some dates of
the AI Act. It has been in force since 27 July 2026.

| Rules | Apply from |
| --- | --- |
| Definitions, AI literacy (Article 4) and most prohibited practices (Article 5) | 2 February 2025 |
| Most rules for general-purpose AI models | 2 August 2025 |
| Most other rules, among them the transparency duties of Article 50 | 2 August 2026 |
| High-risk systems for the uses in Annex III | 2 December 2027 (was 2 August 2026) |
| High-risk systems that are, or are part of, products under Annex I | 2 August 2028 (was 2 August 2027) |

Two transition rules matter for older systems. A high-risk system that was in use before these dates
is covered only after a significant change to its design. One meant for public authorities must comply
by 2 August 2030 (Article 111(2)). A system that makes synthetic content and was on the market
before 2 August 2026 had until 2 December 2026 to mark it (Article 111(4)).

Articles 12, 14, 19 and 26 below bind high-risk systems only. If yours is not high-risk, they are
good practice and not a duty under this law.

## Logs: Articles 12, 19 and 26

- **Article 12** asks that a high-risk system can record events automatically over its lifetime. It is a
  design duty for the system.
- **Article 19** asks the provider to keep the logs it controls for at least six months.
- **Article 26(6)** asks the deployer to do the same, unless other law, data protection law in
  particular, says otherwise.

The proxy can emit audit metadata for the requests that pass through it. Records may include sequence
numbers, SHA-256 predecessor links, and Ed25519 signatures. The verifier can detect changes and gaps
within the chain it receives.

This is a log of the proxy, not of your AI system. It is not automatically complete either:

- the default `best_effort` mode can drop events when its bounded queue is full;
- local JSONL files remain deletable by an administrator;
- multiple workers have separate chains rather than one global order; and
- deletion of an unanchored suffix cannot be detected from the shortened file alone.

Use acknowledged audit delivery, independently managed retention, and external terminal-state
anchors when the assessment requires those properties. The proxy never deletes an audit file and sets
no retention time, so the six months are yours to arrange. OSCAL output can package selected
observations for exchange. It does not prove control effectiveness.

## Human oversight: Articles 14 and 26

Article 14 asks that people can oversee a high-risk system while it is in use. They must be able to
understand it, not rely on it blindly, override it and stop it. Article 26(2) asks the deployer to give
this task to people with the competence, training and authority for it.

The proxy does not supply that oversight. It has no step where a person approves a call. It applies
rules that you set in advance: policy checks can deny supported tool calls, and the agent-loop breaker
can return HTTP 429 after a repeated-action threshold. These controls do not explain model behavior,
cover every tool route, or detect every unsafe loop.

Document who sets policy, who reviews denials and alerts, how an operator can intervene, and what
happens when a policy service is unavailable. See [MCP tool governance](/docs/guides/mcp-tool-governance)
and the [compliance evidence boundaries](/docs/compliance-overview).

## Transparency: Article 50

Article 50 has applied since 2 August 2026, and not only to high-risk systems. Among other things, people must be
told that they are dealing with an AI system unless that is obvious, and synthetic content must be marked. The
proxy does neither for you. The European Commission has published
[guidelines on Article 50](https://digital-strategy.ec.europa.eu/en/policies/guidelines-ai-transparency-obligations).

## The AI Act and the GDPR

The AI Act leaves the GDPR as it is (Article 2(7)). If personal data goes through your system, both
can apply. See [the page for data-protection officers](data-protection-officers.md).
