"""Every path the installed OpenAI, Anthropic and Gemini SDKs call belongs to exactly one provider.

The paths are read from the source of the installed packages: the first argument of each request a
resource makes (OpenAI, Anthropic), and each `path` of a request (google-genai). A new SDK version
with a path that no rule of `provider_routes` claims fails here. So does a call whose path this
reader cannot make out, so none is passed over. Fix: add the path's first word to the table there.

The `container-tests` job of ci.yml runs this with fixed SDK versions, and the weekly tool-recipes
workflow with the newest ones. Both set SHIELD_REQUIRE_SDKS=1.
"""

from __future__ import annotations

import ast
import importlib
import os
import re
from pathlib import Path
from typing import Iterator

import pytest

from llm_shield_proxy.api import provider_routes as routes

# google-genai puts a whole resource name into some paths. These are the names of the Gemini API.
_NAMES = {
    "model": ["models/m", "tunedModels/t"],
    "models_url": ["models", "tunedModels"],
    "file_search_store_name": ["fileSearchStores/s"],
    "parent": ["fileSearchStores/s"],
    "operationName": ["models/m/operations/o", "fileSearchStores/s/operations/o"],
    "name": ["files/f", "cachedContents/c", "batches/b", "tunedModels/t", "fileSearchStores/s", "models/m", "operations/o"],
    "x": ["files/f"],
}
# Paths and methods that only Vertex AI has. It is another service, at another address.
_VERTEX = re.compile("batchPredictionJobs|tuningJobs|fetchPredictOperation")
_CALLS = {"_get", "_post", "_put", "_patch", "_delete", "_get_api_list"}


def _root(name: str) -> Path:
    try:
        return Path(str(importlib.import_module(name).__file__)).parent
    except ImportError:
        if os.environ.get("SHIELD_REQUIRE_SDKS") == "1":
            raise
        pytest.skip(f"{name} is not installed")


def _text(node: ast.expr | None) -> str | None:
    """The text of "...", f"...", "...".format_map(...) or path_template("...", ...), else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(str(part.value) if isinstance(part, ast.Constant) else "{x}" for part in node.values)
    if isinstance(node, ast.Call):
        inner = node.func.value if isinstance(node.func, ast.Attribute) else node.args[0] if node.args else None
        return _text(inner)
    return None


def _nodes(files: list[Path]) -> Iterator[tuple[str, ast.AST]]:
    for file in files:
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            yield f"{file.name}:{getattr(node, 'lineno', 0)}", node


def _resource_paths(name: str) -> set[str]:
    """Paths of the SDKs whose resources call self._get(path, ...) and the like."""
    paths, unread = set(), []
    for place, node in _nodes(sorted((_root(name) / "resources").rglob("*.py"))):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _CALLS:
            path = _text(node.args[0] if node.args else None)
            if path and path.startswith("/"):
                paths.add(path.partition("?")[0])
            elif not node.args or "results_url" not in ast.unparse(node.args[0]):  # an address out of a reply
                unread.append(place)
    assert not unread, f"requests of {name} whose path was not read: {unread}"
    return paths


def _gemini_paths() -> set[str]:
    root = _root("google.genai")
    paths = set()
    public = [file for file in root.glob("*.py") if not file.name.startswith("_")]
    for _, node in _nodes(public):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "path" for t in node.targets):
            path = _text(node.value)
            if path and "/ws/" not in path:
                paths.add(path if path.startswith("upload/") else f"{{api_version}}/{path}")
    for _, node in _nodes(sorted((root / "_gaos").rglob("*.py"))):
        if isinstance(node, ast.keyword) and node.arg == "path":
            path = _text(node.value)
            if path and "{api_version}" in path:
                paths.add(path)
    return paths


def _filled(path: str, version: str) -> list[str]:
    """`path` with the version, and with each resource name that can open it."""
    path = re.sub(r"\{+api_version\}+", version, path).partition("?")[0].lstrip("/")
    lead, whole, rest = re.match(r"((?:upload/)?v\w+/)(?:\{(\w+)\})?(.*)", path).groups()  # type: ignore[union-attr]
    return [lead + name + rest for name in (_NAMES[whole] if whole else [""])]


def _wrong(paths: set[str], provider: str, headers: set[str]) -> dict[str, list[str]]:
    """The paths that are not claimed by exactly one rule, or by one of another provider.
    `headers`: the names of those the SDK sends with every request."""
    found = {path: routes.claims(path, headers) for path in sorted(paths)}
    return {path: rules for path, rules in found.items() if [routes._RULE_PROVIDER[r] for r in rules] != [provider]}


def test_every_path_of_the_openai_sdk():
    paths = {f"/v1{path}" for path in _resource_paths("openai")} | {"/v1/realtime"}  # a websocket
    assert len(paths) > 200 and {"/v1/chat/completions", "/v1/responses", "/v1/models", "/v1/uploads"} <= paths
    assert _wrong(paths, routes.OPENAI, set()) == {}


def test_every_path_of_the_anthropic_sdk():
    paths = _resource_paths("anthropic")
    assert len(paths) > 150 and {"/v1/messages", "/v1/messages/count_tokens", "/v1/models", "/v1/files"} <= paths
    assert _wrong(paths, routes.ANTHROPIC, {"anthropic-version", "x-api-key"}) == {}


def test_every_path_of_the_gemini_sdk():
    paths = _gemini_paths()
    assert len(paths) > 50
    assert {"{api_version}/{model}:generateContent", "{api_version}/interactions"} <= {path.lstrip("/") for path in paths}
    from google import genai

    # The version the SDK uses by itself, and the other one its users name.
    versions = {str(genai.Client(api_key="invented")._api_client._http_options.api_version), "v1", "v1beta"}
    for version in versions:
        filled = {name for path in paths if not _VERTEX.search(path) for name in _filled(path, version)}
        assert len(filled) > 60
        filled.add(f"/ws/google.ai.generativelanguage.{version}.GenerativeService.BidiGenerateContent")
        assert _wrong(filled, routes.GEMINI, {"x-goog-api-key"}) == {}
