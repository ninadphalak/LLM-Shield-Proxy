"""`Shield`: redact a text and restore the reply from Python, with no server.

    from llm_shield_proxy import Shield

    shield = Shield()
    sent = shield.redact("Write to jane.doe@example.com")
    reply = ask_the_model(sent)
    print(shield.restore(reply))

It runs the scan that `/v1/guard/redact` runs and the vault and stream buffer that the guard's
restore routes use. It uses the built-in default settings: no environment variable, `.env`,
`config.yaml` or `policies.yaml` changes what it does.

Not covered, because a plain text has none of it: the structure of a chat request (roles, tool calls,
attached files), the rule that a value of a system prompt is not restored, custom patterns and name
detection. Use the proxy or its guard API for those. Names of people are sent as written.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import logging
import random
import secrets
import threading
from typing import TYPE_CHECKING, Any, Dict, Iterator

from llm_shield_proxy.core.built_in_defaults import only_defaults

if TYPE_CHECKING:
    from llm_shield_proxy.engines.vault import Vault

__all__ = ["Shield", "StreamRestorer"]

# A stream buffer takes at most 64 * 1024 characters at a time, with what it holds.
_STEP_CHARS = 16 * 1024

_load_lock = threading.Lock()


@contextlib.contextmanager
def _built_in_defaults() -> Iterator[None]:
    token = only_defaults.set(True)
    try:
        yield
    finally:
        only_defaults.reset(token)


def _load_engine() -> None:
    """Imports the engine. The first import builds it from the settings and logs what a server
    operator should know (no audit key, no name model): not of use here, so it is not shown."""
    package_logger = logging.getLogger("llm_shield_proxy")
    with _load_lock, _built_in_defaults():
        level = package_logger.level
        random_state = random.getstate()  # a library can draw from it while it is imported (rich does)
        package_logger.setLevel(logging.ERROR)
        try:
            import llm_shield_proxy.engines.request_scan
            import llm_shield_proxy.streaming.streaming  # noqa: F401
        finally:
            package_logger.setLevel(level)
            random.setstate(random_state)


def _new_vault() -> Vault:
    from llm_shield_proxy.engines.vault import Vault

    class ShieldVault(Vault):
        """A vault whose stand-ins come from a random key of its own, not from the key of the process."""

        _key = secrets.token_bytes(32)

        def _synthetic_seed(self, original_val: str, entity_type: str) -> int:
            material = f"{entity_type}\x00{original_val}".encode("utf-8", "surrogatepass")
            return int.from_bytes(hmac.new(self._key, material, hashlib.sha256).digest()[:8], "big")

    return ShieldVault(synthetic=True)


def _checked(text: Any) -> str:
    if not isinstance(text, str):
        raise TypeError(f"Shield works on one str at a time, not on {type(text).__name__}")
    return text


class Shield:
    """One conversation: the values it replaced, and the stand-ins they got.

    A value keeps its stand-in for as long as the object lives. Two objects share nothing, so make one
    for each conversation, person or document. The values are kept in memory only, as plain text, and
    are gone with the object.

    Threads can share an object; their calls take turns. The calls are plain functions that use the
    processor: inside an event loop call `await asyncio.to_thread(shield.redact, text)`.
    """

    def __init__(self, profile: str = "balanced") -> None:
        """`profile` is "balanced" (the default of the proxy), "strict" or "permissive". For a plain
        text, "strict" also replaces personal data that the model itself wrote in the reply with a
        marker such as [EMAIL_REDACTED]. "permissive" lets reply text through when that scan fails;
        the scan is off in this profile, so here it does the same as "balanced"."""
        _load_engine()
        from llm_shield_proxy.core.config import PROFILES, Settings
        from llm_shield_proxy.engines.pii_engine import CompiledProfile, tier1_patterns
        from llm_shield_proxy.engines.sent_values import SentValues

        if profile not in PROFILES:
            raise ValueError(f"profile must be one of: {', '.join(PROFILES)}")
        with _built_in_defaults():
            settings = Settings(_env_file=None, SHIELD_PROFILE=profile)  # type: ignore[call-arg]
        self._settings: Dict[str, Any] = {name: getattr(settings, name) for name in type(settings).model_fields}
        # The built-in patterns and no name detection, also in a process that loaded others.
        self._detectors = CompiledProfile(name="python-call", tier1_patterns=list(tier1_patterns()), tier3_ner_entities=set())
        self._vault = _new_vault()
        self._sent_as_written = SentValues()
        self._lock = threading.RLock()

    @contextlib.contextmanager
    def _in_use(self) -> Iterator[None]:
        """One caller at a time, with the settings of this object in force for it alone."""
        from llm_shield_proxy.core.config import request_policy_ctx
        from llm_shield_proxy.engines import sent_values

        with self._lock:
            policy = request_policy_ctx.set(self._settings)
            sent = sent_values._sent.set(self._sent_as_written)
            try:
                yield
            finally:
                sent_values._sent.reset(sent)
                request_policy_ctx.reset(policy)

    def redact(self, text: str) -> str:
        """`text` with a stand-in for each value found: what you may send to the provider.

        Raises ValueError when the text is longer than one call scans (10,485,760 characters). On any
        error nothing is returned, so never send the original instead.
        """
        from llm_shield_proxy.engines import request_scan
        from llm_shield_proxy.engines.pii_engine import ScanBudgetExceeded

        _checked(text)
        with self._in_use():
            try:
                scanned = request_scan.scan_request_sync(
                    route=request_scan.ROUTE_GUARD,
                    texts=[text],
                    vault=self._vault,
                    profile=self._detectors,
                    separate_budget=True,
                )
            except ScanBudgetExceeded as error:
                raise ValueError(f"The text is longer than one call scans ({int(error.limit):,} characters)") from None
            return scanned.body[0]

    def restore(self, text: str) -> str:
        """A whole reply with the real values in place of the stand-ins that this object gave out.

        A stand-in that the model changed is not recognised and stays. In a URL that was not in the
        redacted text, a value is not filled in: it shows as [EMAIL_REDACTED].
        """
        _checked(text)
        with self._in_use():
            if not self._settings["ENABLE_RESPONSE_PII_REDACTION"]:
                return self._vault.rehydrate(text)
            # The reply scan of "strict" is part of the stream buffer.
            restorer = self.stream_restorer()
            return restorer.feed(text) + restorer.finish()

    def stream_restorer(self) -> StreamRestorer:
        """A restorer for one reply that arrives in pieces."""
        return StreamRestorer(self)


class StreamRestorer:
    """Restores one streamed reply. Made by `Shield.stream_restorer()`; use one for each reply.

    Print what `feed` returns for each piece, and at the end what `finish` returns: a stand-in can be
    cut in two, so `feed` holds back the end of a piece that may be the start of one.
    """

    def __init__(self, shield: Shield) -> None:
        from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer

        self._shield = shield
        self._buffer = SSERehydrationBuffer(shield._vault)

    def feed(self, chunk: str) -> str:
        """The text that can be shown now. It can be empty."""
        _checked(chunk)
        with self._shield._in_use():
            steps = range(0, len(chunk), _STEP_CHARS)
            return "".join(self._buffer.process_delta_text(chunk[at : at + _STEP_CHARS]) for at in steps)

    def finish(self) -> str:
        """The rest, at the end of the reply or when it stopped early."""
        with self._shield._in_use():
            return self._buffer.process_delta_text("", is_final=True)
