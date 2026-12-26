# Reproducible Conformance and Signed Supply Chain

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The proxy project provides a reproducible CI/CD conformance test suite to empirically validate streaming-privacy behavior, rather than relying on abstract claims. Furthermore, published container images are signed and bundled with SBOM (Software Bill of Materials) attestations to ensure supply chain integrity.

## How It Works

### 1. Reproducible Conformance CI
The `.github/workflows/benchmark.yml` workflow runs on every push to `main` and on releases. It executes a local benchmark testing fragmentation safety, non-egress, SSE validity, rehydration fidelity, and component timing.
* Results are written to `CONFORMANCE_LATEST.json` and uploaded as an artifact.
* Note: Component timings reflect the CI runner's performance, not absolute production latency or memory capacity.

### 2. Signed Container Images, SBOM and Helm Chart
The `.github/workflows/docker-publish.yml` workflow runs when a proxy release `vX.Y.Z` is published.
* Builds one image index for `linux/amd64` and `linux/arm64` and pushes it to GitHub Container Registry (GHCR) and Docker Hub. It is tagged `vX.Y.Z` and `X.Y.Z`. The tag `latest` moves only to the newest stable release. A manual run on `main` is tagged `edge`, which is unreleased code.
* Signs the index digest with cosign, keyless: the certificate comes from GitHub's OIDC token through Sigstore, so no signing key is stored anywhere. The signature is written to both registries.
* Writes an SPDX SBOM for each platform image with syft and attaches it to that image as a signed in-toto attestation, on both registries. The SBOM files are also attached to the GitHub Release.
* Packages the Helm chart under the release version, pushes it to `oci://ghcr.io/ninadphalak/charts`, and signs it the same way. Before it pushes, it checks that the chart installs the image of the same release, and it never replaces a chart version that is already published.
* Verifies every signature and attestation before the job ends.

The CI job `supply-chain-dry-run` runs the same tools and the same chart script on every pull request, against a registry inside the job, with a throwaway key and nothing sent to a transparency log.

### Verify it yourself
Replace `v1.15.0` with the release you are installing. The identity names the one workflow file that may sign, at that release's tag, so an image signed by any other workflow does not verify.

```bash
IDENTITY="https://github.com/ninadphalak/LLM-Shield-Proxy/.github/workflows/docker-publish.yml@refs/tags/v1.15.0"
ISSUER="https://token.actions.githubusercontent.com"

# The image (the same command works for docker.io/<user>/llm-shield-proxy)
cosign verify --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  ghcr.io/ninadphalak/llm-shield-proxy:v1.15.0

# The SBOM is attached to each platform image, not to the index, so look up that digest first
AMD64=$(docker buildx imagetools inspect ghcr.io/ninadphalak/llm-shield-proxy:v1.15.0 --format '{{json .Manifest}}' \
  | jq -r '.manifests[] | select(.platform.architecture == "amd64") | .digest')
cosign verify-attestation --type spdxjson --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  "ghcr.io/ninadphalak/llm-shield-proxy@$AMD64" \
  | head -1 | jq -r '.payload' | base64 -d | jq '.predicate'

# The chart, then install it
cosign verify --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  ghcr.io/ninadphalak/charts/llm-shield-proxy:1.15.0
helm install llm-shield oci://ghcr.io/ninadphalak/charts/llm-shield-proxy --version 1.15.0
```

In a cluster, an admission policy (Kyverno, or the Sigstore policy-controller) can run the same image check on every pod, with the same identity and issuer.

### 3. PyPI Package
The `.github/workflows/publish-pypi.yml` workflow runs when a proxy release `vX.Y.Z` is published.
* Builds the wheel and the sdist from the release tag, installs the wheel in a clean virtual environment, and runs `pii-leak-benchmark selfcheck` against it.
* On a published release it uploads nothing. The maintainer uploads the package to TestPyPI and then PyPI by hand with `twine`, and checks each upload with `scripts/verify_pypi_release.py`. The steps are in `CONTRIBUTING.md`, "Uploading by hand". No PyPI token is stored in the repository.
* A manual run of the workflow can upload instead, with PyPI trusted publishing (GitHub OIDC), once trusted publishing is set up on both indexes. After each upload it checks that the index serves the same SHA-256 for both files as the build, and that `pip download` returns the same wheel. The upload action then also publishes a PyPI attestation for each file.

### 4. Prompt-Template Linter
A reusable GitHub Action (`.github/actions/prompt-linter`) allows downstream consumers to run the proxy's regex and entropy checks against their prompt-template files in their own CI pipelines before deployment.

### 5. Dependency and Image Checks
The `.github/workflows/dependency-check.yml` workflow runs on every pull request, on every push to `main`, and once a day.
* `pip-audit` checks the Python packages the proxy installs, with its runtime extras.
* Grype checks the container image, which it builds from the commit under test.
* A known weakness of high or critical severity that has a fix fails the job. The others are listed in the job log.

The `Dockerfile` names its base image by digest, so a rebuild starts from the same base. The Python packages are not pinned by hash: a rebuild installs the newest versions that `requirements.txt` allows.

```mermaid
flowchart LR
    A[Push or release] --> B[benchmark.yml]
    B --> C[CONFORMANCE_LATEST.json]
    E[Release published] --> F[docker-publish.yml]
    E --> K[publish-pypi.yml]
    K --> L[Wheel built and checked]
    F --> G[Build and push to GHCR and Docker Hub]
    G --> H[Keyless signature]
    G --> I[SPDX SBOM attestation]
    G --> M[Helm chart on GHCR, signed]
    H --> J[Verification]
    I --> J
    M --> J
```

## Performance Profile
- **Overhead:** These processes run entirely within CI/CD pipelines. They have zero impact on proxy runtime performance.

## Implementation Details & Edge Cases
* **Verification:** Keyless signing proves which repository and workflow built the image, but it does not remove the need for you to verify the signatures in your own deployment pipeline (e.g., using Kyverno or Sigstore Cosign).
* **Conformance Limits:** A passing CI benchmark proves the proxy handles the specific test cases successfully. It does not certify that your specific deployment topology or custom configurations are secure.

## Reproduce It
You can run the conformance benchmark locally to verify behavior:
```bash
llm-shield-proxy benchmark --iterations 2000 --json-out CONFORMANCE_LATEST.json
```

## Practical Effect
These CI/CD controls provide transparency and cryptographic provenance for the proxy software, allowing organizations to independently verify the software's behavior and origin before deploying it to production.

## Related Files
- `benchmarks/conformance.py`
- `.github/workflows/benchmark.yml`
- `.github/workflows/docker-publish.yml`
- `.github/workflows/dependency-check.yml`
- `scripts/check_dependency_audit.py`
- `scripts/publish_helm_chart.py`
- `tests/test_supply_chain_publish.py`
- `.github/workflows/publish-pypi.yml`
- `scripts/verify_pypi_release.py`
- `.github/actions/prompt-linter`
