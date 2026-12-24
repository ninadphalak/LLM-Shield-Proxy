# Multi-stage security-hardened non-root Dockerfile for LLM-Shield-Proxy
#
# Both stages name the base image by digest, so a rebuild starts from the same bytes. The
# digest is the multi-arch index of the tag beside it. Dependabot (the docker entry in
# .github/dependabot.yml) updates the tag and the digest together, in both lines.
# The Python version must be one that the test matrix in ci.yml runs.
#
# Python 3.14, not 3.15: onnxruntime, which the local name model (`llm-shield-proxy[ner]`)
# needs, has no package for Python 3.15 yet, so the extra could not be added to an image
# built FROM this one. When it has one, move both lines and remove the docker `ignore` in
# .github/dependabot.yml.

# Stage 1: Build Dependencies
FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0 AS builder

WORKDIR /build

COPY requirements.txt pyproject.toml setup.py README.md ./
COPY ./llm_shield_proxy ./llm_shield_proxy
# The neutral conformance harness is a separate distribution in this repo. Install it
# from source rather than from the index so an image can be built from a commit that
# has not been released yet -- `pip install .` requires it, and the ordering must not
# depend on PyPI having caught up.
COPY ./pii-leak-benchmark ./pii-leak-benchmark
RUN pip install --no-cache-dir --user ./pii-leak-benchmark && \
    pip install --no-cache-dir --user -r requirements.txt .

# Stage 2: Production Distroless-style Non-Root Runtime
FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0 AS runner

WORKDIR /app

# Create non-root system user and group, and provision socket directory
RUN groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -d /app -s /bin/false appuser && \
    mkdir -p /var/run/llm-shield && \
    chown appuser:appgroup /var/run/llm-shield

# Copy installed Python dependencies from builder
COPY --from=builder --chown=appuser:appgroup /root/.local /app/.local

# Set environment paths
ENV PATH="/app/.local/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Copy application source code
COPY --chown=appuser:appgroup ./llm_shield_proxy ./llm_shield_proxy

# Switch to unprivileged user
USER 10001

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')" || exit 1

# The CLI, not uvicorn directly: it reads HOST, PORT, WORKERS, LOG_LEVEL and the TLS_*
# settings. With uvicorn as the entrypoint those settings were silently ignored, so a
# container configured with TLS_CERT_FILE served plain HTTP.
ENTRYPOINT ["llm-shield-proxy"]
