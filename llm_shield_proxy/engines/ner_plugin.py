"""Bring your own name model: Tier 3 name detection through a service the operator runs.

Instead of loading an ONNX file into the proxy, an operator can point ``NER_PLUGIN_URL`` at
any name-detection service: Presidio Analyzer, a spaCy or Hugging Face model behind a small
web server, or their own. The proxy sends text and gets back where the names are.

The contract (version 1)
========================

Request: ``POST NER_PLUGIN_URL`` with ``Content-Type: application/json``::

    {"text": "Escalate to Ravi Kumar.", "language": "en", "entities": ["PERSON"]}

plus ``Authorization: Bearer <NER_PLUGIN_API_KEY>`` when that setting is set.

Answer: status 200 and JSON, either a list of spans or an object with an ``entities`` list::

    [{"start": 12, "end": 22, "entity_type": "PERSON", "score": 0.85}]

* ``start`` and ``end`` are character offsets into ``text`` (Unicode code points, the
  way Python, Presidio and spaCy count them), ``end`` exclusive.
* The type may be given as ``entity_type`` (Presidio), ``type`` or ``label`` (spaCy).
  ``PERSON``, ``PER``, ``persName``, ``PRS`` and ``PS`` (the labels of spaCy and Hugging Face
  models) mean a person's name. Other types are ignored.
* ``text``, when the service sends it, must equal ``text[start:end]``. A service that counts
  in UTF-16 or bytes gets offsets wrong on non-ASCII text; this check catches it.
* Any other field (``score``, ``analysis_explanation``, ...) is ignored.

Presidio Analyzer's ``/analyze`` endpoint takes this request and answers in this shape as
it is, so it needs no adapter. ``examples/ner-plugins/`` has a small spaCy server.

What the proxy does when the service fails
==========================================

A timeout, a refused connection, a status other than 200 or an answer that breaks the
contract is a failure. For request text, ``NER_PLUGIN_ON_ERROR=refuse`` (the default)
raises ``NamePluginFailed``, and the request is answered 503 and not forwarded: a request
whose names could not be checked does not leave. ``warn`` forwards it with every other
detector's redactions but no name redactions, and logs a warning.

For text that is not request text (a provider's reply when ENABLE_RESPONSE_PII_REDACTION
is on, or a provider's error message) a failure always means "no names found this time":
the callers of those scans forward the text unscanned on any exception, so raising there
would lose every other detector's redactions too.

The service sees text before it is redacted
===========================================

That is the point of it, and the reason it must run inside the operator's own network.
Before it sends, the proxy resolves the URL's host and sends only when every address is a
loopback, private, link-local or shared (100.64.0.0/10) address, unless
``NER_PLUGIN_ALLOW_PUBLIC_HOST=true``. It connects to the address it checked (pinned, with
the original Host header and TLS server name), and resolves and checks again every
PIN_SECONDS. The check guards against a mistyped or copied URL; it is not a substitute for
network policy. The client never uses HTTP(S)_PROXY from the environment and never follows
a redirect, so the text is not routed anywhere else either.

Streamed replies are scanned on the event loop, where a network call would hold up every
request, so their text is not sent to the service (see ``skipped_on_event_loop``).
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import os
import socket
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from prometheus_client import Counter, Histogram

logger = logging.getLogger(__name__)

CONTRACT_VERSION = 1

# Entity types the service may name for a person. Everything else is ignored.
# Upper case, as the answer's label is compared. The last three are spaCy's Polish, Swedish and
# Korean labels.
_PERSON_LABELS = frozenset({"PERSON", "PER", "PERSNAME", "PRS", "PS"})

# How long a resolved and checked address is used before the name is resolved again.
PIN_SECONDS = 30.0
# Shared address space (RFC 6598), used for Kubernetes pod and service ranges and VPNs.
_SHARED_ADDRESS_SPACE = ipaddress.ip_network("100.64.0.0/10")

ner_plugin_calls_total = Counter(
    "llm_shield_ner_plugin_calls_total",
    "Texts sent to the name-detection service (NER_PLUGIN_URL), by result: ok, cached, "
    "timeout, unreachable, bad_status, bad_answer, host_refused, skipped_on_event_loop.",
    ["result"],
)
ner_plugin_seconds = Histogram(
    "llm_shield_ner_plugin_seconds",
    "Time the name-detection service (NER_PLUGIN_URL) took to answer, failures included.",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

Span = Tuple[int, int, str]


class NamePluginFailed(RuntimeError):
    """The name-detection service did not answer usably. The message never holds text."""

    def __init__(self, reason: str, detail: str) -> None:
        self.reason = reason  # one of the result labels of llm_shield_ner_plugin_calls_total
        super().__init__(detail)


def url_problem(url: str) -> str:
    """Why NER_PLUGIN_URL cannot be used as written, or ""."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "Setting NER_PLUGIN_URL is not a usable URL. Fix: give a full URL starting with http:// or https://."
    if parsed.username or parsed.password:
        return (
            "Setting NER_PLUGIN_URL carries a user name or password. Fix: remove it from the URL "
            "and put the service's key in NER_PLUGIN_API_KEY."
        )
    return ""


def _address_is_internal(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _SHARED_ADDRESS_SPACE)
    )


def resolve_host(host: str) -> Tuple[Optional[bool], List[str]]:
    """(verdict, addresses) for `host`: True when every address is inside a private network,
    False when any is not, None when the name does not resolve. A literal address is judged
    as written; a name is resolved, whatever it looks like.
    """
    name = host.lower().rstrip(".").strip("[]")
    try:
        return _address_is_internal(name), [name]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return None, []
    addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    if not addresses:
        return None, []
    return all(_address_is_internal(address) for address in addresses), addresses


def host_is_internal(host: str) -> Optional[bool]:
    """True when `host` is inside a private network, False when it is not, None when unknown."""
    return resolve_host(host)[0]


def on_event_loop() -> bool:
    """True on a thread that runs an asyncio event loop, where a blocking call stalls every request."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


_loop_skip_warned: List[bool] = []


def skipped_on_event_loop() -> None:
    """A reply text scanned on the event loop was not sent: count it, and say so once."""
    ner_plugin_calls_total.labels(result="skipped_on_event_loop").inc()
    if not _loop_skip_warned:
        _loop_skip_warned.append(True)
        logger.warning(
            "Names in streamed replies are not sent to the name-detection service (NER_PLUGIN_URL): "
            "that scan runs on the event loop, where a network call would hold up every request. "
            "Request text and replies that are not streamed are checked."
        )


def public_host_problem(url: str, allow_public: bool) -> Tuple[str, str]:
    """(refusal, warning) for where NER_PLUGIN_URL points; both "" when it is inside the network."""
    if allow_public:
        return "", ""
    return _host_verdict_problem(url, host_is_internal(urlparse(url).hostname or ""))


def _host_verdict_problem(url: str, verdict: Optional[bool]) -> Tuple[str, str]:
    from llm_shield_proxy.core.startup_checks import url_for_log

    shown = url_for_log(url)
    if verdict is False:
        return (
            f"NER_PLUGIN_URL points at {shown}, which is not an address inside your own network. "
            "The name-detection service receives request text before it is redacted, so the proxy "
            "does not send text there. Fix: run the service inside your network, or set "
            "NER_PLUGIN_ALLOW_PUBLIC_HOST=true if that host is yours.",
            "",
        )
    if verdict is None:
        return (
            "",
            f"NER_PLUGIN_URL points at {shown}, whose host name does not resolve now, so the proxy "
            "cannot check that it is inside your network. It checks again before sending any text.",
        )
    return "", ""


def _person_spans(text: str, answer: Any) -> List[Span]:
    """The PERSON spans in a service's answer, or NamePluginFailed for one that breaks the contract."""
    items = answer.get("entities") if isinstance(answer, dict) else answer
    if not isinstance(items, list):
        raise NamePluginFailed("bad_answer", "the answer is neither a list of spans nor an object with an 'entities' list")
    spans: List[Span] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise NamePluginFailed("bad_answer", f"span {index} is not an object")
        label = item.get("entity_type", item.get("type", item.get("label")))
        if not isinstance(label, str):
            raise NamePluginFailed("bad_answer", f"span {index} has no entity_type, type or label")
        start, end = item.get("start"), item.get("end")
        if type(start) is not int or type(end) is not int:  # bool is not an offset
            raise NamePluginFailed("bad_answer", f"span {index} has no whole-number start and end")
        if not 0 <= start < end <= len(text):
            raise NamePluginFailed("bad_answer", f"span {index} falls outside the text")
        quoted = item.get("text")
        if quoted is not None and quoted != text[start:end]:
            # Offsets counted in UTF-16 or bytes. Never log either string.
            raise NamePluginFailed(
                "bad_answer",
                f"span {index}'s text does not match its offsets; the service must count characters (code points)",
            )
        if label.upper() in _PERSON_LABELS:
            spans.append((start, end, "PERSON"))
    return spans


class _AnswerCache:
    """Recent answers by a keyed digest of the text. Holds offsets and types, never text.

    A chat client sends every earlier turn again with each new one; without this the
    service would be asked about the same text on every turn. Bounded twice: by answers, and
    by the names all of them hold, because one long text can carry thousands of names.
    """

    # Names held cost about 144 bytes each. Up to NAMES_PER_ENTRY for each entry allowed, so
    # raising NER_PLUGIN_CACHE_ENTRIES raises both limits; about 7 MB at the default 10,000.
    NAMES_PER_ENTRY = 5
    MIN_NAMES = 10_000

    def __init__(self, entries: int) -> None:
        self._entries = entries
        self._max_names = max(self.MIN_NAMES, entries * self.NAMES_PER_ENTRY)
        self._names = 0
        self._secret = os.urandom(32)
        self._lock = threading.Lock()
        self._answers: "OrderedDict[bytes, Tuple[Span, ...]]" = OrderedDict()

    def key(self, text: str, language: str) -> bytes:
        material = f"{language}\x00{text}".encode("utf-8", "surrogatepass")
        return hashlib.blake2b(material, key=self._secret, digest_size=32).digest()

    def get(self, key: bytes) -> Optional[Tuple[Span, ...]]:
        if not self._entries:
            return None
        with self._lock:
            answer = self._answers.get(key)
            if answer is not None:
                self._answers.move_to_end(key)
            return answer

    def put(self, key: bytes, spans: List[Span]) -> None:
        if not self._entries or len(spans) > self._max_names:
            return
        with self._lock:
            self._names += len(spans) - len(self._answers.pop(key, ()))
            self._answers[key] = tuple(spans)
            while len(self._answers) > self._entries or self._names > self._max_names:
                self._names -= len(self._answers.popitem(last=False)[1])


class NamePlugin:
    """A client for one name-detection service, shared by every request thread."""

    def __init__(
        self,
        url: str,
        *,
        timeout: float = 2.0,
        on_error: str = "refuse",
        language: str = "en",
        api_key: Optional[str] = None,
        allow_public_host: bool = False,
        cache_entries: int = 10_000,
        verify: Any = True,
        transport: Any = None,
    ) -> None:
        self.url = url
        self.timeout = timeout
        self.refuse_on_error = on_error != "warn"
        self.language = language
        self._api_key = api_key
        self._allow_public_host = allow_public_host
        self._verify = verify
        self._transport = transport  # tests only: an httpx transport
        self._client: Any = None
        self._client_lock = threading.Lock()
        # (monotonic time it was made, (url, headers, extensions) to send to, or the refusal).
        self._pin: Optional[Tuple[float, Any]] = None
        self._cache = _AnswerCache(cache_entries)
        # Monotonic times of the last answer and the last failure, for /readyz.
        self.last_ok: Optional[float] = None
        self.last_failure: Optional[float] = None
        self.last_failure_reason: Optional[str] = None

    @property
    def failing(self) -> bool:
        """True when the last call failed: names are not being checked right now."""
        return self.last_failure is not None and (self.last_ok is None or self.last_failure > self.last_ok)

    def _http(self) -> Any:
        if self._client is None:
            with self._client_lock:
                if self._client is None:
                    import httpx

                    self._client = httpx.Client(
                        timeout=httpx.Timeout(self.timeout),
                        trust_env=False,  # never through HTTP(S)_PROXY: the text stays inside
                        verify=self._verify,
                        follow_redirects=False,  # a redirect could send the text elsewhere
                        transport=self._transport,
                    )
        return self._client

    def _target(self) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
        """Where to send: the URL with its host pinned to an address that passed the check.

        The name is resolved and checked, and the connection goes to the checked address
        (with the original Host header and TLS server name), so a name that resolves
        elsewhere between the check and the connection cannot redirect the text. The pin is
        kept for PIN_SECONDS, then the name is resolved and checked again.
        """
        if self._allow_public_host:
            return self.url, {}, {}
        now = time.monotonic()
        pin = self._pin
        if pin is None or now - pin[0] >= PIN_SECONDS:
            verdict, addresses = resolve_host(urlparse(self.url).hostname or "")
            if verdict is None:  # not pinned: resolved again on the next call
                raise NamePluginFailed("unreachable", "the service's host name does not resolve")
            refusal, _warning = _host_verdict_problem(self.url, verdict)
            if refusal:
                pin = (now, refusal)
            else:
                from llm_shield_proxy.security.egress_guard import pin_url_to_ip

                target = pin_url_to_ip(self.url, addresses[0])
                pin = (now, (target.url, dict(target.headers), dict(target.extensions)))
            self._pin = pin
        if isinstance(pin[1], str):
            raise NamePluginFailed("host_refused", pin[1])
        return pin[1]

    def _failed(self, error: NamePluginFailed) -> NamePluginFailed:
        self.last_failure = time.monotonic()
        self.last_failure_reason = error.reason
        ner_plugin_calls_total.labels(result=error.reason).inc()
        return error

    def find_names(self, text: str) -> List[Span]:
        """(start, end, "PERSON") for each name the service finds in `text`.

        Raises:
            NamePluginFailed: the service could not be reached or broke the contract.
        """
        if not any(character.isalpha() for character in text):
            return []  # no letters, no name: not worth a round trip
        # The reply scan has NUL characters in place of a stand-in (reply_scan._as_shown), and a
        # service or its JSON parser may refuse them. "_" is one character too, so every position
        # stays. It is in no name, and unlike a space it does not end the word, so a name model
        # reads one odd word there and cannot join the names on both sides of it.
        text = text.replace("\0", "_")
        key = self._cache.key(text, self.language)
        cached = self._cache.get(key)
        if cached is not None:
            ner_plugin_calls_total.labels(result="cached").inc()
            return list(cached)
        try:
            url, pinned_headers, extensions = self._target()
        except NamePluginFailed as error:
            raise self._failed(error) from None
        import httpx

        headers = {"Content-Type": "application/json", "Accept": "application/json", **pinned_headers}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        body = {"text": text, "language": self.language, "entities": ["PERSON"]}
        started = time.monotonic()
        try:
            response = self._http().post(url, json=body, headers=headers, extensions=extensions)
        except httpx.TimeoutException:
            raise self._failed(NamePluginFailed("timeout", f"no answer within {self.timeout:g} s")) from None
        except httpx.HTTPError as exc:
            raise self._failed(NamePluginFailed("unreachable", type(exc).__name__)) from None
        finally:
            ner_plugin_seconds.observe(time.monotonic() - started)
        if response.status_code != 200:
            # The body is not logged: a service may echo the text back in its error.
            raise self._failed(NamePluginFailed("bad_status", f"status {response.status_code}"))
        try:
            answer = response.json()
        except ValueError:
            raise self._failed(NamePluginFailed("bad_answer", "the answer is not JSON")) from None
        try:
            spans = _person_spans(text, answer)
        except NamePluginFailed as error:
            raise self._failed(error) from None
        self.last_ok = time.monotonic()
        ner_plugin_calls_total.labels(result="ok").inc()
        self._cache.put(key, spans)
        return spans

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None


def from_settings(settings: Any) -> Tuple[Optional[NamePlugin], str]:
    """(the plugin NER_PLUGIN_URL configures, or None; why the URL is unusable, or "")."""
    url = (settings.NER_PLUGIN_URL or "").strip()
    if not url:
        return None, ""
    problem = url_problem(url)
    if problem:
        return None, problem
    plugin = NamePlugin(
        url,
        timeout=float(settings.NER_PLUGIN_TIMEOUT_SECONDS),
        on_error=settings.NER_PLUGIN_ON_ERROR,
        language=settings.NER_PLUGIN_LANGUAGE,
        api_key=settings.NER_PLUGIN_API_KEY,
        allow_public_host=bool(settings.NER_PLUGIN_ALLOW_PUBLIC_HOST),
        cache_entries=int(settings.NER_PLUGIN_CACHE_ENTRIES),
        verify=settings.CA_BUNDLE_FILE or True,
    )
    return plugin, ""
