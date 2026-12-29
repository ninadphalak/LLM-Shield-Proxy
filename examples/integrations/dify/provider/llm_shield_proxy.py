from collections.abc import Mapping

from dify_plugin import ModelProvider


class LLMShieldProxyProvider(ModelProvider):
    def validate_provider_credentials(self, credentials: Mapping) -> None:
        """Models are added one by one, so there are no provider-level credentials."""
