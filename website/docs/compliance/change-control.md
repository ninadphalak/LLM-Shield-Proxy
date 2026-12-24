---
title: How this project controls its changes
description: Change control for LLM-Shield-Proxy, a project with one maintainer. What runs on a pull request, how releases are built and published, what is kept for each release, and what a single maintainer means.
---

# How this project controls its changes

A vendor security form often asks how a supplier controls changes to its software. This page
answers for LLM-Shield-Proxy. It describes this project, not your deployment. The workflow
files it names are in the
[repository](https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/.github/workflows), so you
can check each statement.

## Changes to the code

The `main` branch is protected. Changes go through a pull request, and this applies to
administrators too. No approving review is required. One status check is required, "Review the
pull request". A branch does not have to be up to date with `main` before it merges. No other
check is required: the tests, CodeQL and the dependency and image check run on pull requests,
but no rule makes them block a merge. Blocking force pushes is a separate branch setting; ask
the maintainer for its current value.

Two automatic paths are written into the project's own automation. No person and no automated
review checks what they change.

- A scheduled job (`result-flags.yml`) is set to commit a count of open disputes to a data file
  of the website and push it to `main`.
- When a benchmark result is submitted as an issue, `conformance-intake.yml` opens a pull
  request that adds the result row and its archived files, and sets it to merge by itself. The
  job refuses to push if anything else is staged.

## What runs on a pull request

For a pull request into `main`:

| Check | Workflow file | What it does |
| :--- | :--- | :--- |
| Tests | `ci.yml` | The proxy's test suite on Python 3.11, 3.12, 3.14 and 3.15, with a real Redis server. The pattern, URL check, vault and detector tests also run on Python 3.11.0. |
| Lint and static checks | `ci.yml` | Ruff, Pyright and the Bandit security scanner. |
| Container and package tests | `ci.yml` | Builds the image and the wheel and runs them. |
| Supply chain dry run | `ci.yml` | Builds, signs and lists the contents of an image and the Helm chart in a local registry. Publishes nothing. |
| Name model, Helm and Terraform | `ci.yml` | Runs the local name model, renders the chart and alert rules, and tests the Terraform module. |
| Companion packages | `ci.yml` | Tests them on their supported Python and Node versions. |
| Published results | `benchmark.yml`, `scorecard.yml` | Re-runs or re-computes benchmark and detection figures and fails if they drop or no longer match. |
| LiteLLM contract | `litellm-contract.yml` | Runs when the files it covers change. |
| CodeQL | none: GitHub's default code scanning setup | Static security analysis of the Python, JavaScript, TypeScript and workflow code. |
| Dependency and image check | `dependency-check.yml` | Audits the installed Python packages and scans the container image. Fails on a weakness of high or critical severity that has a fix. Also runs every day. |
| Automated review | `pr_review.yml` | Runs when the pull request is opened, reopened or marked ready, and again on request. |

A pull request that only adds a row to the public benchmark results skips most of these.

Know the limits of the automated review:

- It does not run again on later commits unless the maintainer asks. On those commits the
  required check is marked as passed because the job is skipped.
- A passed check does not mean that the review found nothing. Acting on findings is the
  maintainer's job.
- It does not run by itself for a pull request from a fork. The job is skipped there too.

Third-party GitHub Actions in the workflows are pinned to a full commit id. Dependabot proposes
updates to Python packages, the base image and Actions weekly. Python dependencies are declared
as minimum versions (`tokenizers` also has an upper limit), and the container base image is
pinned by digest. CodeQL, secret scanning, push protection and Dependabot security updates are
turned on for the repository.

## How a release is made

The maintainer publishes a GitHub Release on a tag `vX.Y.Z`. Nothing in the workflows enforces
that the tag points at a commit on `main`. The release starts these steps:

- The source archive and a container archive are built. Their SHA-256 checksums are signed with
  GPG, and the release workflow verifies the signature before upload. The public key is not
  published in the repository.
- The container image is built for `linux/amd64` and `linux/arm64`, pushed to GitHub Container
  Registry and Docker Hub, and signed with cosign using GitHub's identity token. An SBOM is made
  for each platform and attached as a signed attestation. Signing on Docker Hub starts from
  1.13.0.
- The `latest` image tag moves only for the newest stable release. A manual run of
  `docker-publish.yml` does not move it.
- The Helm chart is pushed to GitHub Container Registry and signed the same way. This starts
  from 1.13.0.
- The Python package is built from the tag, installed in a clean environment and checked.

The Python package is not uploaded by this automation. The maintainer builds it again from a
clean checkout of the tag, uploads it to TestPyPI and then PyPI by hand, and checks that each
index serves the files that were built. The steps are in
[CONTRIBUTING.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/CONTRIBUTING.md#releasing).

To check a signature yourself, see
[signed supply chain](../features/secure-infrastructure-service-mesh/ci-cd-supply-chain-security.md).

## What is kept for each release

- The Git tag and the GitHub Release.
- A [release notes page](../releases/index.md), from 1.8.0 on.
- The source and container archives, `checksums.txt` and its signature, on the GitHub Release.
- The SBOM files on the GitHub Release, and signatures and attestations in the registries.
- The package files on PyPI.

## Security reports

See [SECURITY.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/SECURITY.md) for how to
report a vulnerability, what to expect and which versions get fixes.

## What a single maintainer means

One person writes or accepts each code change, decides that it can merge, and publishes each release.
There is no second human approver. There is no separation of duties between development and
release.

The substitute is checks that run automatically, and a record kept for each release:
the tag, the notes, the checksums and the signatures. A substitute is not the same as a second
person. If your policy needs two-person approval from a supplier, this project does not give it.
Your own review and testing before an upgrade is the control you can add.
