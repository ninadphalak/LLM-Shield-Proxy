"""`from llm_shield_proxy import Shield`: redact and restore from Python, with no server."""

import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy import Shield
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import CompiledProfile, pii_engine, request_scan_budget

REPO_ROOT = Path(__file__).resolve().parents[1]
EMAIL = "john.doe@example.com"
PROMPT = f"Email {EMAIL} about it"
HEADERS = {"X-Session-ID": "python-call", "Authorization": "Bearer dev-key"}
# Any look for an address or connection fails, and so does the test.
NO_NETWORK = """
import socket
def refused(*args, **kwargs):
    raise AssertionError("the network was used")
socket.create_connection = socket.getaddrinfo = refused
connect = socket.socket.connect
def local_only(self, address):
    # On Windows an event loop is made with a socket pair on this machine.
    if not (isinstance(address, tuple) and address[0] in ("127.0.0.1", "::1")):
        refused()
    return connect(self, address)
socket.socket.connect = local_only
"""


def run_alone(code: str, folder: Path) -> str:
    """Runs `code` in a new process with a bare environment, in `folder`. Returns what it printed."""
    paths = os.pathsep.join([str(REPO_ROOT), *filter(None, sys.path)])
    environment = {"PYTHONPATH": paths, "PYTHONIOENCODING": "utf-8"}
    if sys.platform == "win32":
        environment["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    done = subprocess.run(
        [sys.executable, "-c", NO_NETWORK + code],
        cwd=folder, env=environment, capture_output=True, text=True, encoding="utf-8", timeout=120,
    )
    assert done.returncode == 0, done.stderr
    assert done.stderr == ""  # no log line, no warning
    return done.stdout


def python_blocks(name: str) -> list[str]:
    text = (REPO_ROOT / name).read_text(encoding="utf-8")
    blocks = re.findall(r"^```python\n(.*?)^```", text, re.MULTILINE | re.DOTALL)
    return [block for block in blocks if "import Shield" in block]


@pytest.mark.parametrize(
    ("name", "at", "last_line"),
    [
        ("README.md", 0, "Done: Write to jane.doe@example.com"),
        ("website/docs/guides/python-call.md", 0, "Done: Write to jane.doe@example.com"),
        ("website/docs/guides/python-call.md", 1, "Done: Write to jane.doe@example.com."),
        ("website/docs/guides/python-call.md", 2, "Done: Write to jane.doe@example.com"),
        ("website/docs/guides/python-call.md", 3, "Write to jane.doe@example.com and to [EMAIL_REDACTED]"),
    ],
)
def test_each_documented_example_runs_as_written(name, at, last_line, tmp_path):
    assert run_alone(python_blocks(name)[at], tmp_path).splitlines()[-1] == last_line


def test_every_example_of_the_pages_is_in_the_list_above():
    assert len(python_blocks("README.md")) == 1
    page = (REPO_ROOT / "website/docs/guides/python-call.md").read_text(encoding="utf-8")
    assert len(python_blocks("website/docs/guides/python-call.md")) == page.count("```python") == 4


def test_importing_the_package_loads_and_changes_nothing(tmp_path):
    code = """
import logging, os, sys
before = dict(os.environ), logging.getLogger().level, list(logging.getLogger().handlers)
import llm_shield_proxy
print(sorted(name for name in sys.modules if name.startswith("llm_shield_proxy")))
from llm_shield_proxy import Shield
Shield().redact("a@example.com")
assert before == (dict(os.environ), logging.getLogger().level, list(logging.getLogger().handlers))
assert logging.getLogger("llm_shield_proxy").level == logging.NOTSET
print("redis" in sys.modules, "llm_shield_proxy.api.main" in sys.modules)
"""
    assert run_alone(code, tmp_path) == "['llm_shield_proxy']\nFalse False\n"


def test_the_environment_and_files_of_the_folder_change_nothing(tmp_path):
    """Each of these settings would stop the proxy, connect somewhere or turn a detector off."""
    lines = "PORT=abc\nSHIELD_PROFILE=nonsense\nREDIS_URL=redis://192.0.2.1:1/0\nREDACTION_DISABLED_TYPES=EMAIL\n"
    (tmp_path / ".env").write_text(lines, encoding="utf-8")
    (tmp_path / "config.yaml").write_text("REDACTION_DISABLED_TYPES: EMAIL\n", encoding="utf-8")
    code = f"""
import os
for line in {lines!r}.splitlines():
    name, _, value = line.partition("=")
    os.environ[name] = value
from llm_shield_proxy import Shield
shield = Shield()
sent = shield.redact({PROMPT!r})
assert {EMAIL!r} not in sent
print(shield.restore(sent))
"""
    assert run_alone(code, tmp_path).strip() == PROMPT


def test_the_proxy_does_not_start_on_the_settings_of_a_shield(tmp_path):
    code = """
from llm_shield_proxy import Shield
Shield()
try:
    import llm_shield_proxy.api.main
except RuntimeError as error:
    print(error)
"""
    assert "Run the proxy in a process of its own" in run_alone(code, tmp_path)


def test_the_tracing_of_the_program_is_its_own(tmp_path):
    """The global tracer provider can be set only once, so a Shield must not set it."""
    code = f"""
from llm_shield_proxy import Shield
Shield().redact({PROMPT!r})
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
exporter, provider = InMemorySpanExporter(), TracerProvider()
provider.add_span_processor(SimpleSpanProcessor(exporter))
trace.set_tracer_provider(provider)
with trace.get_tracer("theirs").start_as_current_span("their span"):
    Shield().redact({PROMPT!r})
print([span.name for span in exporter.get_finished_spans()])
"""
    assert run_alone(code, tmp_path) == "['their span']\n"


def test_nothing_else_of_the_program_changes(tmp_path):
    code = """
import asyncio, logging, os, random, signal, sys, threading, warnings
OURS = ("llm_shield", "opentelemetry.sdk")  # the loggers of the package and of a library it loads
def state():
    others = [logging.getLogger()] + [
        logger for name, logger in sorted(logging.root.manager.loggerDict.items())
        if isinstance(logger, logging.Logger) and not name.startswith(OURS)
    ]
    return dict(
        loggers=[(l.name, l.level, l.handlers, l.filters, l.disabled) for l in others
                 if l is logging.root or l.level or l.handlers or l.filters or l.disabled],
        logging=(logging.root.manager.disable, logging.getLogRecordFactory(), logging.getLoggerClass()),
        warnings=list(warnings.filters),
        signals=[signal.getsignal(number) for number in signal.valid_signals()],
        hooks=(sys.excepthook, sys.unraisablehook, threading.excepthook, sys.getrecursionlimit()),
        random=random.getstate(),
        folder=os.getcwd(),
        environment=dict(os.environ),
    )
random.seed(7)
before = state()
from llm_shield_proxy import Shield
for profile in ("balanced", "strict"):
    shield = Shield(profile)
    text = shield.restore(shield.redact("a@example.com, +1 415 555 0123, 4111 1111 1111 1111, 8.8.8.8, 123-45-6789"))
after = state()
print([name for name in before if before[name] != after[name]])
for name in before:
    if before[name] != after[name]:
        print(name, [item for item in after[name] if item not in before[name]])
"""
    assert run_alone(code, tmp_path) == "[]\n"


def test_the_settings_of_a_running_proxy_are_left_alone(monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "EMAIL")
    assert EMAIL not in Shield("strict").redact(PROMPT)
    assert settings.REDACTION_DISABLED_TYPES == "EMAIL"
    assert settings.ENABLE_RESPONSE_PII_REDACTION is False


@pytest.mark.parametrize(
    "text",
    [
        PROMPT,
        "",
        "Nothing to find in here.",
        "Call +1 415 555 0123 or pay with 4111 1111 1111 1111. Order 857436502.",
        "Jane Doe, SSN 123-45-6789, password: hunter2-Orange!",
        'Read https://shop.example/u?mail=john.doe@example.com and {"mail": "john.doe@example.com"}',
        "john.doe@example.com, ann@example.com and john.doe@example.com again",
        "The password is Tr0ub4dor&3x.\nLater: Tr0ub4dor&3x",
    ],
)
def test_it_does_what_the_guard_api_does(text, monkeypatch):
    """The stand-ins differ, because each session has its own. Everything around them is the same."""
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    client = TestClient(app)
    headers = {**HEADERS, "X-Session-ID": f"python-call-{hash(text)}"}

    def guard(route: str, value: str) -> str:
        response = client.post(route, headers=headers, json={"texts": [value]})
        assert response.status_code == 200, response.text
        return response.json()["texts"][0]

    from llm_shield_proxy.engines.vault import vault_store

    shield = Shield()
    sent, by_guard = shield.redact(text), guard("/v1/guard/redact", text)
    vault = vault_store.get_existing_vault(headers["X-Session-ID"], "anonymous")

    def without_stand_ins(value: str, tokens: dict) -> str:
        for token in sorted(tokens, key=len, reverse=True):
            value = value.replace(token, f"<{tokens[token]}>")
        return value

    assert without_stand_ins(sent, shield._vault.token_to_original) == without_stand_ins(
        by_guard, vault.token_to_original if vault else {}
    )
    reply = "You wrote: {}. See https://new.example/?q={}"
    assert shield.restore(sent) == guard("/v1/guard/rehydrate", by_guard) == text
    assert shield.restore(reply.format(sent, sent)) == guard(
        "/v1/guard/rehydrate", reply.format(by_guard, by_guard)
    ).replace(by_guard, sent)


def test_the_address_of_an_image_that_holds_a_value_is_blocked():
    shield = Shield()
    image = f"![x](https://a.example/i.png?u={shield.redact(EMAIL)})"
    assert shield.restore(image) == "![x]([IMAGE_EXFILTRATION_BLOCKED])"
    own = f"![x](https://a.example/p.png?u={EMAIL})"
    assert shield.restore(shield.redact(own)) == own


def test_a_streamed_reply_cut_at_every_place():
    shield = Shield()
    reply = f"Sure. {shield.redact(PROMPT)} today, ![x](https://a.example/i.png) done"
    whole = shield.restore(reply)
    assert whole == f"Sure. {PROMPT} today, ![x](https://a.example/i.png) done"
    for cut in range(len(reply) + 1):
        restorer = shield.stream_restorer()
        assert restorer.feed(reply[:cut]) + restorer.feed(reply[cut:]) + restorer.finish() == whole, cut
    restorer = shield.stream_restorer()
    assert "".join(map(restorer.feed, reply)) + restorer.finish() == whole


def test_a_stream_shows_no_part_of_a_stand_in_and_does_not_wait_for_the_end():
    shield = Shield()
    stand_in = shield.redact(EMAIL)
    restorer = shield.stream_restorer()
    assert restorer.feed("Write to ") == "Write to "
    assert restorer.feed(stand_in[:6]) == ""
    assert restorer.feed(stand_in[6:] + " now. ") == f"{EMAIL} now. "
    assert restorer.finish() == ""


def test_a_stream_that_stops_early_gives_the_rest():
    shield = Shield()
    stand_in = shield.redact(EMAIL)
    restorer = shield.stream_restorer()
    assert restorer.feed(f"To {stand_in[:5]}") + restorer.finish() == f"To {stand_in[:5]}"
    restorer = shield.stream_restorer()
    assert restorer.feed(f"To {stand_in}") + restorer.finish() == f"To {EMAIL}"


def test_one_long_piece_is_restored():
    shield = Shield()
    reply = f"{'word ' * 40_000}{shield.redact(EMAIL)} end"
    restorer = shield.stream_restorer()
    assert restorer.feed(reply) + restorer.finish() == shield.restore(reply) == f"{'word ' * 40_000}{EMAIL} end"


def test_a_later_turn_keeps_the_stand_ins():
    shield = Shield()
    first = shield.redact(EMAIL)
    second = shield.redact(f"{EMAIL} and ann@example.com")
    assert second.startswith(f"{first} and ")
    assert "ann@" not in second
    assert shield.restore(f"{first} / {second}") == f"{EMAIL} / {EMAIL} and ann@example.com"


def test_two_objects_share_nothing():
    one, other = Shield(), Shield()
    sent = one.redact(EMAIL)
    assert other.redact(EMAIL) != sent
    assert other.restore(sent) == sent


def test_strict_reads_the_reply_too_whole_and_streamed():
    shield = Shield("strict")
    sent = shield.redact(f"{PROMPT}, order 857436502")
    reply = f"{sent}. Also bob@example.org."
    expected = f"{PROMPT}, order 857436502. Also [EMAIL_REDACTED]."
    assert shield.restore(reply) == expected
    restorer = shield.stream_restorer()
    assert "".join(map(restorer.feed, reply)) + restorer.finish() == expected
    assert Shield().restore(reply) == reply


def test_threads_can_share_one_object():
    shield = Shield()
    results: list[bool] = []

    def work(number: int) -> None:
        for turn in range(10):
            text = f"to user{number}x{turn}@example.com and {EMAIL}"
            results.append(shield.restore(shield.redact(text)) == text)

    threads = [threading.Thread(target=work, args=(number,)) for number in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == [True] * 80


def test_the_calls_on_one_object_take_turns():
    shield = Shield()
    thread = threading.Thread(target=shield.redact, args=(EMAIL,))
    with shield._in_use():
        thread.start()
        thread.join(0.3)
        assert thread.is_alive()
    thread.join(30)
    assert not thread.is_alive()


def test_the_patterns_and_the_scan_budget_of_the_proxy_are_not_used(monkeypatch):
    custom = CompiledProfile(name="custom", tier1_patterns=[("TICKET", re.compile(r"TICKET-\d+"))])
    monkeypatch.setattr(pii_engine, "_global_strict_profile", custom)
    with request_scan_budget(limit=5):
        sent = Shield().redact(f"TICKET-42 {EMAIL}")
    assert sent.startswith("TICKET-42 ") and EMAIL not in sent


def test_wrong_calls_say_what_is_wrong(monkeypatch):
    with pytest.raises(ValueError, match="strict, balanced, permissive"):
        Shield("loose")
    shield = Shield()
    with pytest.raises(TypeError, match="not on list"):
        shield.redact(["a"])  # type: ignore[arg-type]
    shield._settings["PAYLOAD_MAX_SCAN_CHARS"] = 10
    with pytest.raises(ValueError, match="longer than one call scans") as error:
        shield.redact(PROMPT)
    assert EMAIL not in str(error.value)
