"""LangChain ChatOpenAI routed through a deployed LLM-Shield-Proxy.

    pip install "langchain-openai>=0.2"
    export SHIELD_BASE_URL=http://shield-llm-shield-proxy.llm-shield.svc:8000   # no /v1
    export SHIELD_VIRTUAL_KEY=<one of the proxy's VALID_VIRTUAL_KEYS>
    python shielded_chat.py

The provider key stays inside the proxy. One X-Session-ID per conversation lets the
proxy restore masked values in replies consistently across turns (set REDIS_URL on the
proxy when it runs more than one replica).
"""

from __future__ import annotations

import os
import uuid

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI


def shielded_chat(session_id: str | None = None, model: str | None = None) -> ChatOpenAI:
    base = os.environ["SHIELD_BASE_URL"].rstrip("/")
    return ChatOpenAI(
        base_url=f"{base}/v1",
        api_key=os.environ["SHIELD_VIRTUAL_KEY"],
        model=model or os.getenv("SHIELD_MODEL", "gpt-4o-mini"),
        streaming=True,
        timeout=120,
        max_retries=2,
        default_headers={"X-Session-ID": session_id or str(uuid.uuid4())},
    )


if __name__ == "__main__":
    chat = shielded_chat()
    messages = [
        SystemMessage(content="You are a support assistant."),
        # Synthetic data only.
        HumanMessage(content="Customer jane.doe@example.com, SSN 000-11-2222, asks about her refund."),
    ]
    for chunk in chat.stream(messages):
        print(chunk.content or "", end="", flush=True)
    print()
