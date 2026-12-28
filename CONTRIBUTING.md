[⬅️ Back to README](README.md)

# Contributing to LLM-Shield-Proxy

Contributions, bug reports, and documentation corrections are welcome.

## Code of Conduct
All contributors are expected to uphold respectful, inclusive, and professional communication.

## Pull Request Guidelines & Latency Benchmarking

To protect the bounded streaming path, pull requests must preserve the published correctness and measurement contracts:

1. **Performance and Memory Benchmarking:**
   - Do not introduce unbounded buffering or market component timings as end-to-end proxy latency.
   - Add or update configured-upstream conformance fixtures when changing redaction behavior.
   - Changes to the request or streaming path must include workload, environment, sample count, and distributional results from the published benchmark protocol.
   - Pull requests that introduce unbounded memory growth, unexplained latency regressions, or blocking event-loop work must address those findings before merge.

2. **Automated Testing:**
   - Ensure all existing unit and integration tests pass cleanly (`py -m pytest tests/`).
   - Include test coverage for any new features or bug fixes.

3. **Code Style & Formatting:**
   - Code must adhere to PEP 8 standard formatting and include type hints where applicable.

## Documentation style

- Lead with what the feature does, what changes for the operator, and what it does not prove.
- Use short sentences, active voice, and common words. Define necessary technical terms on first use.
- Name the product or component directly. Avoid indirect labels that make the reader look elsewhere
  for the name.
- Do not use em dashes. Split the thought into two sentences or use a colon.
- State measured results with their workload and environment. Do not turn component measurements
  into end-to-end claims.
- Avoid marketing adjectives, metaphors, and absolute claims such as “zero overhead,” “seamless,”
  or “production-ready.”
- Preserve negative results and known limitations. If evidence is missing, say that directly.
- Treat examples as starting points, not deployment-ready configurations.

## Changes to the setup skill

Every line in `skills/llm-shield-proxy-setup/` is an instruction that a coding agent follows on somebody's
machine. So a change to it is reviewed like code. A change is not accepted if it makes an agent:

- send data anywhere, other than the gap report in `SKILL.md`, which the person reads and approves first;
- fetch and run something from the network that the skill did not run before;
- show or copy a key;
- weaken a safe default;
- act without asking first.

Every setting, command and link the skill names must exist. `tests/test_setup_skill.py` checks this. If you
found a gap but have no fix, use the
[skill gap form](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=skill-gap.yml).

## Submission Workflow
1. Fork the repository and create a feature branch (`git checkout -b feature/amazing-feature`).
2. Commit your changes with clear, descriptive commit messages.
3. Submit a Pull Request targeting the `main` branch.
4. Wait for code review and latency benchmark verification by Ninad Phalak.

## Releasing

This section is for maintainers. A proxy release is a GitHub Release on a tag `vX.Y.Z`, where
`X.Y.Z` is the `version` in the root `pyproject.toml`.

### What happens when the release is published

Publishing the GitHub Release starts these workflows, among others:

- `release.yml` builds the source zip and the container tar, and attaches them to the release
  with a GPG-signed `checksums.txt`.
- `docker-publish.yml` pushes the signed container image.
- `publish-pypi.yml` checks the package. It checks out the tag, checks that the tag equals `v`
  plus the version in `pyproject.toml`, builds the wheel and the sdist, runs
  `twine check --strict`, installs the wheel in a clean virtual environment and runs
  `pii-leak-benchmark selfcheck` against it. The job log shows only the exit status of that
  check, because on a failure selfcheck prints the synthetic values it sent. To see the details,
  run the same check locally. On a published release the workflow stops there and uploads
  nothing. The package goes to TestPyPI and PyPI by hand, as described in "Uploading by hand"
  below.

Only tags of the form `vX.Y.Z` are published to PyPI. Evidence tags (`v2-evidence-round-N`) and
the tags of the other packages in this repository (`mcp-check-v*`, `benchmark-v*`,
`pii-leak-benchmark-v*`, `chunk-invariance-v*`) are not. A release marked as a pre-release on
GitHub is still published to PyPI as a normal version, because PyPI decides that from the
version string, not from GitHub.

A failure in `publish-pypi.yml` does not change the other two workflows. The release assets and
the container image are published either way.

### Uploading by hand

This is how releases reach TestPyPI and PyPI today. It needs a `~/.pypirc` with a `[testpypi]`
and a `[pypi]` section, each holding an API token for `llm-shield-proxy`. Wait until
`publish-pypi.yml` is green for the tag, then, from a clean checkout of the tag:

```bash
git switch --detach vX.Y.Z
python -m build --outdir dist .
python -m twine check --strict dist/*
python -m twine upload -r testpypi dist/*
python scripts/verify_pypi_release.py --index testpypi --version X.Y.Z --dist dist
python -m twine upload -r pypi dist/*
python scripts/verify_pypi_release.py --index pypi --version X.Y.Z --dist dist
```

`dist/` must hold only the two files of this version. `scripts/verify_pypi_release.py` checks
that the index serves the same SHA-256 as your local files and that `pip download` returns the
same wheel. Do not go on to PyPI if the TestPyPI check fails. PyPI does not accept a second
upload of a version, even after the first is deleted.

### One-time setup for trusted publishing

Trusted publishing is optional. It lets a manual run of the workflow upload instead of a hand
upload. It works only after both indexes know this workflow. On
[pypi.org](https://pypi.org/manage/project/llm-shield-proxy/settings/publishing/), open
`llm-shield-proxy`, then Publishing, and add a GitHub publisher:

| Field | Value |
| :--- | :--- |
| Owner | `ninadphalak` |
| Repository name | `LLM-Shield-Proxy` |
| Workflow name | `publish-pypi.yml` |
| Environment name | `pypi` |

On [test.pypi.org](https://test.pypi.org/manage/project/llm-shield-proxy/settings/publishing/),
add the same publisher with the environment name `testpypi`.

Until this is done, a manual run fails at "Publish llm-shield-proxy to TestPyPI" with
`invalid-publisher: valid token, but no corresponding publisher`, and nothing reaches PyPI.

### Publishing with a manual run

With trusted publishing set up, open Actions, choose "Publish llm-shield-proxy to PyPI", then
"Run workflow". Keep "Use workflow from" on
`main` and enter the tag, for example `v1.7.3`. The run refuses a tag that is not `vX.Y.Z`, a
tag that does not exist, and a tag without a published, non-draft GitHub Release. It runs only
the PyPI jobs: no signing, container or `mcp-ssrf-check` job. A version that is already on an
index is skipped there, and the check then fails if the files on the index differ from the
files this run built.

If a version was uploaded by hand, a manual run for it skips the upload, and its check fails
because the two builds are not byte-identical. That failure is expected and harmless.

### Release notes

Each proxy release adds its full notes as a docs page, `website/docs/releases/X.Y.Z.md`, in the
release commit: who must act, each security fix with affected versions and a workaround, the
behaviour changes with their settings and, for a minor release, the migration notes. Add the
page to the "Release notes" group in `website/sidebars.ts` and to the list in
`website/docs/releases/index.md`. The GitHub Release body is a short summary that links to that
page.

### Announcing a release

A release that fixes a security problem, or changes how the proxy behaves, is announced on the
routes listed on the [security announcements](https://llmshieldproxy.com/docs/security-announcements)
page:

- The GitHub Release itself reaches release watchers and the releases feed. Its summary and the
  notes page it links to say what was wrong, the affected versions, what to do if a user
  cannot upgrade yet, and each behaviour change with the setting that controls it.
- For a security fix, publish the repository security advisory as well, so pip users with
  Dependabot alerts get one.
- Send the same facts to the email list as plain text, with links written out.
  Check that open and click tracking are still off before sending.

The email list runs on Buttondown. Its signup URL is set in two places that a test keeps equal:
`SECURITY_LIST_FORM_URL` in `website/docusaurus.config.ts` (every form on the site) and
`SECURITY_LIST_SIGNUP_URL` in `llm_shield_proxy/cli.py` (`llm-shield-proxy subscribe`). Both hold
the list's form action URL. If both are set to `''`, the signup is off: the site shows no
form, only the routes that need no signup, and the command prints them. The site build refuses
a value that is not an `https://` URL. The command takes effect from the next release.
