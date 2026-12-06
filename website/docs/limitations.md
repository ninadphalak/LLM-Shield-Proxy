# Limitations and Assurance Boundaries

The canonical source of truth for the proxy's limitations and assurance boundaries is the root [`LIMITATIONS.md`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LIMITATIONS.md) file.

It details the project's limits regarding:
- Detector accuracy (false positives / false negatives)
- Storage, memory, and performance overhead
- Cryptographic key custody boundaries
- Session ids, which act as secrets within a virtual key
- Streaming rehydration edge cases
- Compatibility with upstream providers and MCP
- Audit evidence maturity

What works and what does not yet for coding agents such as Claude Code and Codex CLI is listed on
[Coding agents](coding-agents.md).

No feature documentation page should be interpreted as superseding or broadening the assurance boundaries defined in the root `LIMITATIONS.md` file.
