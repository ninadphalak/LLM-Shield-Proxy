"""LLM-Shield-Proxy. `Shield` is the Python call that needs no server (see python_call.py)."""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from llm_shield_proxy.python_call import Shield
else:

    def __getattr__(name: str) -> Any:
        # Looked up on first use, so that importing the package loads and reads nothing.
        if name == "Shield":
            from llm_shield_proxy.python_call import Shield

            return Shield
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = ["Shield"]
