"""The time a pattern takes grows with the length of the text.

This file reads every pattern of the package and builds texts from the pattern's own pieces: each of
its characters, the start of a match cut at every place, and a match with one character repeated in
it.
"""

from __future__ import annotations

import ast
import functools
import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path
from re import _compiler, _constants, _parser

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import european_addresses as addresses
from llm_shield_proxy.engines import json_text, query_scan, reply_urls, request_walk, url_scan, vault
from llm_shield_proxy.engines import pii_engine as pe
from llm_shield_proxy.observability import metrics
from llm_shield_proxy.security import canary, egress_guard

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "llm_shield_proxy"

# Used only with match() or fullmatch(), so they are tried from one place and tested so.
FROM_ONE_PLACE = {
    pattern.pattern
    for pattern in (
        canary._JSON_LINE_START, egress_guard._SIGN_AFTER_HOST, egress_guard._DENIED_NAME, egress_guard._NAME, json_text._JSON_START,
        json_text._AFTER_NUMBER, json_text._LINE_BREAKS, vault._TRUNK_IN_BRACKETS,
        metrics._MODEL_NAME, reply_urls._AFTER_HOST, request_walk.GEMINI_PART, *pe._QUOTED_BODIES.values(), *query_scan._SHAPES.values(),
        pe._PATH_AND_USER,
        addresses._REST, addresses._FIELD_NAME, addresses._NO_STREETS, addresses._LABELED, addresses._AFTER_LABELED, addresses._US_FORM,
        addresses._DE_HOUSE, addresses._NL_HOUSE, *addresses._NAME_THEN_NUMBER.values(),
        addresses._ONLY_A_TOWN, addresses._A_FLAT, addresses._ONLY_A_US_TOWN, *addresses._TOWNS_OF.values(),
    )
}  # fmt: skip
# Read only a short text: `_expand` cuts it at _MAX_HOST_LENGTH, `scan_url` refuses more than MAX_URL_CHARS,
# `request_format` does not read a path of more than 1,024 characters, `Place.add` reads the paths in our own table,
# `address_is_host` reads no more than MAX_OWN_URL characters before a host, and `_ordinary_number` reads one phone
# number that the phone pattern found.
# `keep_json` looks for strings only in a text that json.loads accepted, where every quote that opens one is closed.
SHORT_TEXT = {r"\[[^\]]*\]|\([^)]*\)|[^.\[\]()]+"} | {pattern.pattern for pattern in (egress_guard._CURL_PATTERN, url_scan._LOGGED_KEY_FORMATS, reply_urls._BEFORE_HOST, reply_urls._LINE_BREAK, reply_urls._WRITTEN_BREAK, json_text._JSON_STRING, pe._PLAIN_NUMBER, *(route for route, _ in request_walk._ROUTES))}

# Prints the patterns that the package's own files compile when each of them is imported, in a fresh
# process, so the result does not depend on the other tests.
_COLLECT = """
import importlib, json, pathlib, re, sys
from re import _compiler
root = pathlib.Path(sys.argv[1]).resolve()
found, compile_pattern = set(), _compiler.compile
def record(pattern, flags=0):
    frame = sys._getframe(1)
    while frame.f_globals.get("__name__") in ("re", "functools"):
        frame = frame.f_back
    if isinstance(pattern, str) and pathlib.Path(frame.f_code.co_filename).resolve().is_relative_to(root):
        found.add((pattern, int(flags) & ~re.UNICODE))
    return compile_pattern(pattern, flags)
_compiler.compile = record
for path in sorted(root.rglob("*.py")):
    if path.stem != "__main__":
        importlib.import_module(".".join(path.relative_to(root.parent).with_suffix("").parts).removesuffix(".__init__"))
print("\\n" + json.dumps(sorted(found)))
"""


def _package_patterns() -> set:
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT), str(ROOT / "pii-leak-benchmark")]), "PYTHONIOENCODING": "utf-8"}
    done = subprocess.run([sys.executable, "-c", _COLLECT, str(PACKAGE)], capture_output=True, encoding="utf-8", env=environment, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    found = {tuple(item) for item in json.loads(done.stdout.splitlines()[-1])}
    # A pattern written in a function is not compiled on import: the text in each call of `re`.
    for path in PACKAGE.rglob("*.py"):
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and ast.unparse(call.func.value) == "re" and call.args:
                if isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
                    found.add((call.args[0].value, 0))
    return found


# --- Texts from the pieces of a pattern ---

_CHARACTERS = [*map(chr, range(32, 127)), "\n", "\r", "\t", "\u00e9", "\u2015", "\u3002"]
_SEPARATORS = ["-", "=", " ", ".", "\n", "/", ":", "\\", "@", ","]
_REPEATS = (_constants.MAX_REPEAT, _constants.MIN_REPEAT, _constants.POSSESSIVE_REPEAT)
_MATCHED: dict = {}
_ONE_CHARACTER = (_constants.LITERAL, _constants.NOT_LITERAL, _constants.ANY, _constants.IN)


def _matched_by(node) -> list:
    """The characters that a one-character part of a pattern matches."""
    if node[0] is _constants.LITERAL:
        return [chr(node[1])]
    if str(node) not in _MATCHED:
        compiled = _compiler.compile(_parser.SubPattern(_parser.State(), [node]))
        _MATCHED[str(node)] = [character for character in _CHARACTERS if compiled.match(character)] or ["a"]
    return _MATCHED[str(node)]


def _parts(node) -> list:
    """The parts inside a part: a group, a repeat, a branch; not a look-around."""
    kind, value = node
    if kind is _constants.BRANCH:
        return value[1]
    if kind in _REPEATS:
        return [value[2]]
    return [value[3]] if kind is _constants.SUBPATTERN else [value] if kind is _constants.ATOMIC_GROUP else []


def _example(tree, rng: random.Random) -> str:
    """A text that `tree` matches, look-arounds aside."""
    text = ""
    for node in tree:
        if node[0] in _ONE_CHARACTER:
            text += rng.choice(_matched_by(node))
        elif node[0] is _constants.GROUPREF:
            text += "-"
        elif parts := _parts(node):
            times = 1
            if node[0] in _REPEATS:
                low, high = int(node[1][0]), int(node[1][1])
                times = min(low if rng.random() < 0.5 else max(1, min(high, low + 1)), 40)
            text += "".join(_example(rng.choice(parts), rng) for _ in range(times))
    return text


def _one_of_each(tree, rng: random.Random, found: set) -> set:
    for node in tree:
        if node[0] in _ONE_CHARACTER:
            matched = _matched_by(node)
            found |= {min(matched), rng.choice(matched)}
        for part in _parts(node):
            _one_of_each(part, rng, found)
    return found


def _hostile(pattern: str, flags: int) -> list:
    """(start, repeated part, end) of each text."""
    rng = random.Random(pattern)
    tree = _parser.parse(pattern, flags)
    characters = sorted(_one_of_each(tree, rng, set()))
    texts = {("", character, "") for character in characters}
    for _ in range(2):
        example = _example(tree, rng)
        cuts = range(1, len(example) + 1) if len(example) <= 24 else [*range(1, 13), len(example), *(rng.randrange(1, len(example)) for _ in range(8))]
        for cut in cuts:
            texts |= {("", example[:cut] + separator, "") for separator in ["", *(_SEPARATORS if cut < 5 else rng.sample(_SEPARATORS, 2))]}
        for character in rng.sample(characters, min(4, len(characters))):
            cut = rng.randrange(len(example) + 1)
            texts |= {(example[:cut], character, "\x01"), (example[:cut], character, example[cut:])}
    return sorted(texts)


def _text(parts: tuple, length: int) -> str:
    start, repeated, end = parts
    return start + repeated * (length // len(repeated)) + end


def _seconds(run, text: str, times: int, enough: float = 0) -> float:
    """The best of `times` runs. One run is enough when it takes no more than `enough`, or over half a second."""
    best = float("inf")
    for _ in range(times):
        started = time.perf_counter()
        run(text)
        best = min(best, time.perf_counter() - started)
        if best <= enough or best >= 0.5:
            break
    return best


def _grows_too_fast(run, parts: tuple) -> bool:
    """Whether the time of `run` grows clearly faster than the text.

    The text gets longer until it takes 5 ms; a linear pattern takes less for 10,000 characters, so
    most texts are done here. Then it is timed against four times the length, and that against four
    times again: linear is 4 times the time and quadratic 16, and both must be over 9. The time of a
    linear pattern can jump once, where a longer text needs a larger block of memory, but not twice.
    Each time is the best of five runs, as another job on the machine makes some of them slow.
    """
    length = 625
    while _seconds(run, _text(parts, length), 3, 0.005) <= 0.005:
        length *= 4
        if length > 10_000:
            return False
    for at in (length, 4 * length):
        limit = 9 * _seconds(run, _text(parts, at), 5)
        if _seconds(run, _text(parts, 4 * at), 5, limit) <= limit:
            return False
    return True


def _slow_texts(pattern: str, flags: int) -> list:
    compiled = re.compile(pattern, flags)
    runs = [compiled.match, compiled.fullmatch] if pattern in FROM_ONE_PLACE else [lambda text: sum(1 for _ in compiled.finditer(text))]
    for parts in _hostile(pattern, flags):
        if any(_grows_too_fast(run, parts) for run in runs):
            return [(pattern[:80], tuple(part[:40] for part in parts))]
    return []


@pytest.mark.parametrize("pattern", [
    r"<<.*?>>", r"(?<![a-z])ok[a-z-]+\.[a-z-]+", r"[;,]([^:,]*):", r"[ \t]*\{", r"a+b+c",
])  # fmt: skip
def test_the_check_finds_a_pattern_that_takes_quadratic_time(pattern):
    assert _slow_texts(pattern, 0)


@pytest.mark.parametrize("pattern", [r"<<(?:.*?(>>)|.*)", r"(?<![a-z])ok[a-z-]++(?:(\.)[a-z-]+)?", r"[a-z]+", r"(?:ab?c)*", r"\d{3}-\d{4}"])
def test_the_check_passes_a_pattern_that_takes_linear_time(pattern):
    assert not _slow_texts(pattern, re.DOTALL)


def test_no_pattern_of_the_package_takes_quadratic_time():
    patterns = _package_patterns()
    assert len(patterns) > 200
    known = {pattern for pattern, _ in patterns}
    assert FROM_ONE_PLACE | SHORT_TEXT <= known, "a pattern in the lists above is gone"
    assert vault._ADDRESS.pattern in known and dict(pe.TIER1_PATTERNS)["JWT_TOKEN"].pattern in known
    slow = [found for pattern, flags in sorted(patterns) if pattern not in SHORT_TEXT for found in _slow_texts(pattern, flags)]
    assert slow == [], "these patterns take more than linear time; one used only on a short text or with match() goes in a list above"


# --- The changed patterns find what they found before ---

_LEFT, _RIGHT = r"(?<![A-Za-z0-9_])", r"(?![A-Za-z0-9_])"
# The detector finds a key by its two ends with str.find, so a static check of the patterns has none to read.
KEY = re.compile(r"-----BEGIN.*?PRIVATE KEY-----", re.DOTALL)
TOKEN = re.compile(_LEFT + r"ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]*" + _RIGHT)
IMAGE = re.compile(r"!\[(.*?)\]\((https?://[^\s)]+)\)")
PAIR = re.compile(r"[?&]([^=&#]*)=([^&#]*)")
_BEGIN, _END = "-----BEGIN", "PRIVATE" + " KEY-----"


def _spans(matches, *groups: int) -> list:
    return [[match.span(group) for group in groups] or [match.span()] for match in matches]


@pytest.mark.parametrize("name, pieces", [
    ("key", [_BEGIN, _END, "PRIVATE KEY", "-----END", " RSA ", "-----", "-", "\n", "\\n", "a"]),
    ("token", ["ey", " ey", "-ey", "=ey", " eyJh.eyJz.Sf-_", " eyA.b.", ".", ".", "-", "_", "+", "/", "9", " ", "\\n", "\\", "\\u0041", "\u00e9"]),
    ("image", ["![", "]", "](", "](http://", "](https://a.b/c", ")", "a", "?q=1", "wxyz", " ", "\n", "![x](https://e.com/l?k=1)", "![x](https://e.com/l?k=wxyz)", "(", "[", "\u00a0"]),
    ("pair", ["?", "&", "=", "#", "a", "sig", "?key=v", "%3D", " "]),
])  # fmt: skip
def test_a_changed_pattern_matches_the_same(name, pieces):
    rng = random.Random(name)
    detectors = dict(pe.TIER1_PATTERNS)
    matched = 0
    holder = vault.Vault(synthetic=False)
    holder._register_restorable("wxyz", "[P_1]")
    for index in range(4000):
        text = "".join(rng.choices(pieces, k=rng.choice((3, 6, 12, 25)) if index % 100 else 1500))
        if name == "image":
            found = holder.block_image_exfiltration(text)
            expected = IMAGE.sub(lambda m: f"![{m[1]}]([IMAGE_EXFILTRATION_BLOCKED])" if "wxyz" in m[2] else m[0], text)
            matched += expected != text
        elif name == "pair":
            found = _spans((m for m in pe._URL_QUERY_PAIR.finditer(text) if m.group(2) is not None), 1, 2)
            expected = _spans(PAIR.finditer(text), 1, 2)
        else:
            old, new = (KEY, detectors["SSH_PRIVATE_KEY"]) if name == "key" else (TOKEN, detectors["JWT_TOKEN"])
            found = _spans(new.finditer(text)) + _spans(pe._escape_aware(new).finditer(text))
            expected = _spans(old.finditer(text)) + _spans(pe._escape_aware(old).finditer(text))
            assert bool(new.search(text)) == bool(old.search(text))
            after = [form and form.search(text) for form in (pe._after_an_escape(old), pe._after_an_escape(new))]
            assert bool(after[0]) == bool(after[1])
        assert found == expected, text
        matched += name != "image" and bool(expected)
    assert matched > 400


def test_an_image_address_that_carries_a_value_is_still_blocked():
    text = "see ![a](b) ](https://x.io/ ![logo](https://x.io/l.png?v=1) ![x](https://x.io/?v=wxyz) ![no end](https://x.io/?v=wxyz"
    blocked = "see ![a](b) ](https://x.io/ ![logo](https://x.io/l.png?v=1) ![x]([IMAGE_EXFILTRATION_BLOCKED]) ![no end](https://x.io/?v=wxyz"
    holder = vault.Vault(synthetic=False)
    holder._register_restorable("wxyz", "[P_1]")
    assert holder.block_image_exfiltration(text) == blocked


def test_the_signed_parameters_of_a_long_url_are_kept(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    url = "https://x.io/a?" + "&".join(f"m{i}=jane{i}@example.com&sig=joe{i}@example.com&sv" for i in range(300)) + "?q&to=a@example.com"
    sent = pe.pii_engine._redact_reference(url, vault.Vault(), None, url=True)
    assert re.sub(r"\[EMAIL_\d+\]", "@", sent) == re.sub(r"(?<=[mo\d]=)[a-z]+\d*@example\.com", "@", re.sub(r"(m\d+)=jane\d+@example\.com", r"\1=@", url))


# --- The image check of a reply ---


@functools.cache
def _vault_with(count: int) -> vault.Vault:
    filled = vault.Vault()
    for index in range(count):
        filled.get_or_create_token(f"user{index}.{index * 7919 % 99991}@example.com", "EMAIL")
    return filled


IMAGES = [("", "![logo](https://cdn.example.com/user/a.png) text\n", ""), ("", "![", ""), ("", "![](http://", ""), ("![x](https://e.com/", "user", ")")]


@pytest.mark.parametrize("parts", IMAGES)
def test_the_image_check_grows_with_the_reply(parts):
    assert not _grows_too_fast(_vault_with(1000).block_image_exfiltration, parts)


@pytest.mark.parametrize("parts", IMAGES)
def test_the_image_check_does_not_grow_with_the_values(parts):
    """Sixteen times the values: linear would be 16 times the time."""
    text = _text(parts, 50_000)
    few, many = (_vault_with(count).block_image_exfiltration for count in (1000, 16_000))
    assert any(_seconds(many, text, 3) < 5 * _seconds(few, text, 3) for _ in range(3))


# --- Through the proxy ---

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
LONG = 300_000


@pytest.mark.parametrize("part", ["-----BEGIN ", "ey-", "\\ney-", "![", "![](http://"])
def test_a_long_text_is_answered_in_time(httpx_mock, monkeypatch, part):
    """The request and its reply both hold the text. A long text is answered in time."""
    text = part * (LONG // len(part))

    def reply(request):  # with the stand-in in it, so that the reply is restored
        message = {"role": "assistant", "content": json.loads(request.content)["messages"][0]["content"]}
        return httpx.Response(200, json={"choices": [{"index": 0, "message": message}]})

    httpx_mock.add_callback(reply, method="POST", url=OPENAI_CHAT)
    started = time.perf_counter()
    response = TestClient(app).post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-proj-abc123"},
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "mail jane@example.com " + text}]},
    )
    assert time.perf_counter() - started < 20
    assert response.status_code == 200, response.text
    assert response.json()["choices"][0]["message"]["content"] == "mail jane@example.com " + text


@pytest.mark.parametrize("part", ["?", "m=jane@example.com&sig=1&"])
def test_a_long_url_is_read_in_time(part):
    query = part * (LONG // len(part))
    started = time.perf_counter()
    pe.pii_engine._redact_reference("https://x.io/?m=jane@example.com&" + query, vault.Vault(), None, url=True)
    assert time.perf_counter() - started < 10
