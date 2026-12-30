# Who runs it

People and teams who run LLM-Shield-Proxy, or use `pii-leak-benchmark`, `chunk-invariance` or
`mcp-ssrf-check`, and chose to say so. The same list is on the site at
[llmshieldproxy.com/docs/adopters](https://llmshieldproxy.com/docs/adopters).

Nobody is added without their consent. The maintainer does not add names from issues, stars,
downloads or mentions elsewhere. If the table below is empty, nobody has added themselves yet.

<!-- adopters:start -->
| Name | Link | How it is used | Stage |
|---|---|---|---|
| llm-stream-guardrails | https://github.com/roshcompanylabs/llm-stream-guardrails | chunk-invariance in the test suite (11 bodies, narrowed policy, and a naive per-chunk control test). | testing |
<!-- adopters:end -->

## Add yourself

It takes a minute. Pick one:

- **Pull request.** Edit this file on GitHub (the pencil icon) and add one row to the table
  above, between the two comment lines. Title the pull request `docs: add <name> to ADOPTERS.md`.
- **Issue form.** If a pull request is too much, fill in the
  [I run it](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=i-run-it.yml)
  form. The maintainer adds the row as you wrote it.

One row, four cells:

| Cell | What to write |
|---|---|
| Name | An organisation, a project, a handle, or an anonymous description such as "A team in fintech". |
| Link | A plain `https://` address, or nothing. Other links are not shown on the site. |
| How it is used | One sentence. Where it sits and what it protects. |
| Stage | `in production`, `testing`, or nothing. |

A made-up example, not a real user:

```
| A team in fintech | | Behind LiteLLM, in front of OpenAI, for support chat. | in production |
| Example Org | https://example.org | chunk-invariance in the test suite of our stream filter. | testing |
```

Write only what you are happy for anyone to read. No keys, hostnames or customer names.

## Why add yourself

1. **Others in your field can find you.** Someone weighing the proxy for a similar setup can see
   that it runs somewhere like theirs, and who to ask.
2. **It helps keep the project maintained.** This is a single-maintainer project. A list of real
   users is the plainest evidence that the work is used and worth continuing.
3. **A direct line for security news.** The maintainer knows your kind of setup is in use and
   can say in an announcement whether it is affected. To get those announcements, see
   [security announcements](https://llmshieldproxy.com/docs/security-announcements).

## What a listing means

- It is a statement by the person who added it. This project does not verify entries.
- It is not an endorsement in either direction, and not a partnership, a support agreement or
  a promise of priority.
- The pull request or issue is public and shows your GitHub handle, even when the row itself is
  anonymous.
- To change or remove a row, open an issue or a pull request. It is removed without questions.
