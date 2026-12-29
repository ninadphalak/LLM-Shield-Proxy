import re
from collections.abc import Generator
from urllib.parse import urlsplit

import requests
from dify_plugin import OAICompatLargeLanguageModel
from dify_plugin.entities.model.llm import LLMMode, LLMResult
from dify_plugin.entities.model.message import PromptMessage, PromptMessageTool
from dify_plugin.errors.model import CredentialsValidateFailedError, InvokeError

MASKING_MODE_HEADER = "X-Shield-Masking-Mode"
MASKING_MODES = ("SYNTHETIC", "STRUCTURAL_TAG", "SCRUB")
PROVIDER_NAME = re.compile(r"[a-z0-9-]+")
# OpenAI's reasoning models refuse `max_tokens` and want `max_completion_tokens`.
NEEDS_MAX_COMPLETION_TOKENS = re.compile(r"^(o\d|gpt-([5-9]|\d{2}))", re.IGNORECASE)
HEALTH_TIMEOUT = (10, 15)
CHECK_TIMEOUT = (10, 120)


def proxy_root(credentials: dict) -> str:
    """The proxy's address without a trailing `/v1`."""
    root = str(credentials.get("proxy_url") or "").strip().rstrip("/")
    root = root.removesuffix("/v1").rstrip("/")
    parts = urlsplit(root)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(
            "Proxy URL must start with http:// or https://, for example http://<proxy-host>:8000"
        )
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("Proxy URL must not hold a user name, a password, a query or a fragment")
    return root


def endpoint_url(credentials: dict) -> str:
    """`<proxy>/v1`, or `<proxy>/<name>/v1` for a provider named in EXTRA_PROVIDERS."""
    root = proxy_root(credentials)
    name = str(credentials.get("provider_name") or "").strip().strip("/")
    if not name:
        return f"{root}/v1"
    if not PROVIDER_NAME.fullmatch(name):
        raise ValueError(
            "Provider name has lower-case letters, digits and '-' only. "
            "Use a name from EXTRA_PROVIDERS on the proxy, or leave it empty."
        )
    return f"{root}/{name}/v1"


def shield_headers(credentials: dict) -> dict[str, str]:
    mode = credentials.get("masking_mode") or "proxy_default"
    if mode == "proxy_default":
        return {}
    if mode not in MASKING_MODES:
        raise ValueError(f"Unknown stand-in style: {mode}")
    return {MASKING_MODE_HEADER: mode}


def uses_max_completion_tokens(model: str, credentials: dict) -> bool:
    choice = credentials.get("token_param_name") or "auto"
    if choice == "auto":
        return bool(NEEDS_MAX_COMPLETION_TOKENS.match(model.rsplit("/", 1)[-1]))
    return choice == "max_completion_tokens"


def check_is_shield(credentials: dict) -> None:
    """Refuse an address that is not LLM-Shield-Proxy.

    With a provider's own address here, chats would work and every value would leave as written.
    No key is sent, because the address is not known to be the proxy yet.
    """
    url = f"{proxy_root(credentials)}/healthz"
    try:
        response = requests.get(url, timeout=HEALTH_TIMEOUT, allow_redirects=False)
    except requests.RequestException as exc:
        raise CredentialsValidateFailedError(
            f"No answer from {url} ({type(exc).__name__}). Dify's plugin service must be able to "
            "reach the proxy. When Dify runs in Docker, localhost is the container itself."
        ) from exc
    try:
        body = response.json()
    except ValueError:
        body = None
    if response.status_code != 200 or not isinstance(body, dict) or "name_redaction" not in body:
        raise CredentialsValidateFailedError(
            f"{url} is not LLM-Shield-Proxy (HTTP {response.status_code}), so the model was not "
            "saved. Enter the address of the proxy, not of the model provider, and put a provider "
            "name such as 'ollama' in its own field."
        )


class LLMShieldProxyLargeLanguageModel(OAICompatLargeLanguageModel):
    """Chat models behind LLM-Shield-Proxy.

    The proxy replaces and restores the values, in whole and in streamed replies.
    """

    @staticmethod
    def _for_base_class(credentials: dict) -> dict:
        return {
            **credentials,
            "endpoint_url": endpoint_url(credentials),
            "extra_headers": shield_headers(credentials),
            "mode": LLMMode.CHAT.value,
        }

    def validate_credentials(self, model: str, credentials: dict) -> None:
        try:
            ready = self._for_base_class(credentials)
        except ValueError as exc:
            raise CredentialsValidateFailedError(str(exc)) from exc
        check_is_shield(credentials)

        headers = {"Content-Type": "application/json", **ready["extra_headers"]}
        if api_key := credentials.get("api_key"):
            headers["Authorization"] = f"Bearer {api_key}"
        limit = (
            "max_completion_tokens"
            if uses_max_completion_tokens(model, credentials)
            else "max_tokens"
        )
        try:
            response = requests.post(
                f"{ready['endpoint_url']}/chat/completions",
                headers=headers,
                json={
                    "model": model,
                    "messages": [{"role": "user", "content": "ping"}],
                    limit: 16,
                },
                timeout=CHECK_TIMEOUT,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            raise CredentialsValidateFailedError(
                f"The proxy did not answer a test message ({type(exc).__name__})."
            ) from exc
        if response.status_code == 401:
            raise CredentialsValidateFailedError(
                "HTTP 401. Either the proxy key is not in VALID_VIRTUAL_KEYS on the proxy, or the "
                f"model provider refused the key that the proxy holds. Reply: {response.text}"
            )
        if response.status_code != 200:
            raise CredentialsValidateFailedError(
                f"The test message failed with HTTP {response.status_code}: {response.text}"
            )
        try:
            answered = bool(response.json().get("choices"))
        except (ValueError, AttributeError):
            answered = False
        if not answered:
            raise CredentialsValidateFailedError(
                f"The reply to the test message is not a chat completion: {response.text}"
            )

    def get_customizable_model_schema(self, model: str, credentials: dict):
        return super().get_customizable_model_schema(
            model, {**credentials, "mode": LLMMode.CHAT.value}
        )

    def get_num_tokens(
        self,
        model: str,
        credentials: dict,
        prompt_messages: list[PromptMessage],
        tools: list[PromptMessageTool] | None = None,
    ) -> int:
        return super().get_num_tokens(
            model, {**credentials, "mode": LLMMode.CHAT.value}, prompt_messages, tools
        )

    def _invoke(
        self,
        model: str,
        credentials: dict,
        prompt_messages: list[PromptMessage],
        model_parameters: dict,
        tools: list[PromptMessageTool] | None = None,
        stop: list[str] | None = None,
        stream: bool = True,
        user: str | None = None,
    ) -> LLMResult | Generator:
        try:
            ready = self._for_base_class(credentials)
        except ValueError as exc:
            raise InvokeError(str(exc)) from exc
        parameters = dict(model_parameters)
        if "max_tokens" in parameters and uses_max_completion_tokens(model, credentials):
            parameters["max_completion_tokens"] = parameters.pop("max_tokens")
        if stream:
            # Without this, Dify shows a guess in place of the provider's token counts.
            parameters.setdefault("stream_options", {"include_usage": True})
        return super()._invoke(
            model=model,
            credentials=ready,
            prompt_messages=prompt_messages,
            model_parameters=parameters,
            tools=tools,
            stop=stop,
            stream=stream,
            # Dify's user id is not needed for the reply, so the provider does not get it.
            user=None,
        )
