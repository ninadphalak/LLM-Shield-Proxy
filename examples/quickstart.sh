#!/usr/bin/env bash
# LLM-Shield-Proxy quick start with Docker Compose. It needs OPENAI_API_KEY.
# To see a redaction with no key and no Docker, run: llm-shield-proxy demo
set -euo pipefail

if [ -z "${OPENAI_API_KEY:-}" ]; then
    echo "Set OPENAI_API_KEY to your OpenAI key first." >&2
    echo "To see a redaction with no key, run: llm-shield-proxy demo" >&2
    exit 1
fi

# 1. Start the proxy
docker-compose up -d

# 2. Wait up to 60 seconds for the health check
echo "Waiting for LLM-Shield-Proxy to be healthy..."
for _ in $(seq 1 60); do
    if curl -s http://localhost:8000/healthz > /dev/null; then
        break
    fi
    sleep 1
done
if ! curl -s http://localhost:8000/healthz > /dev/null; then
    echo "The proxy did not answer on http://localhost:8000/healthz. See: docker-compose logs" >&2
    exit 1
fi

# 3. Run the demo script
echo "Running Quickstart Demo..."
python examples/demo.py
