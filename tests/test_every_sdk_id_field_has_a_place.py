"""Every id field of a request that the installed OpenAI, Anthropic and Gemini SDKs can send goes out as written.

The fields are read from the SDKs' own types: the body of each request a resource makes (OpenAI,
Anthropic), the converters and the request models of google-genai. A field counts by its name (ID_NAME). A
random value is put into each one and the request walk of the proxy is run on it. A new SDK version with
an id at a place the table does not know fails here and names the route and the path.
Fix: add the path to FORMAT_PLACES or _ID_ROUTES of engines/request_walk.py.

What this does not cover: NOT_YET, bodies sent as a form (an upload), websockets, a link to a stored file
(`uri`), and an id or a sealed value under a name that ID_NAME does not match.

The `container-tests` job of ci.yml runs this with fixed SDK versions, and the weekly tool-recipes
workflow with the newest ones. Both set SHIELD_REQUIRE_SDKS=1.
"""

from __future__ import annotations

import ast
import base64
import collections
import importlib
import random
import re
import string
import types as python_types
import typing
from pathlib import Path
from typing import Any, Iterator

import typing_extensions as te

from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.request_walk import request_format
from llm_shield_proxy.engines.vault import Vault
from tests.test_every_sdk_path_has_one_provider import _VERTEX, _root, _text

ID_NAME = re.compile(
    r"(?:^|_)(?:ids?|token|cursor|fingerprint|signature|handle)$|^encrypted_|^cached_content$|^(?:input|training|validation)_file$"
    r"|^(?:container|conversation|environment|authorization|headers|file_search_store_names)$"
)
# Fields with such a name that are read as text, and why.
AS_TEXT = {
    r"(?:^|\.)metadata\.user_id$": "the application's name for its end user",
    r"\.(?:top_)?logprobs\[\]\.token$": "a piece of the model's text",
}
# Routes whose ids have no place yet: administration, and the hosted agents of the three providers.
NOT_YET = re.compile(
    "/v1/(?:organizations?|projects|agents|live|vaults|webhook_endpoints|evals|decisions"  # OpenAI, Anthropic too
    "|sessions|deployments|dreams|environments|memory_stores|tunnels|user_profiles|compliance)(?:/|$)"
    "|/v1beta/(?:agents|credentials|decisions|environments|triggers|voices|webhooks)(?:/|$)"
)
_VERBS = {"_post", "_put", "_patch", "_delete", "_get_api_list"}
Places = dict[str, set[str]]


def _bare(kind: Any) -> tuple[Any, str | None]:
    """A type without its wrappers, and the name its field has on the wire when that is another one."""
    alias = None
    while True:
        if type(kind).__name__ == "TypeAliasType":
            kind = kind.__value__
        elif te.get_origin(kind) in (te.Annotated, te.Required, te.NotRequired):
            alias = alias or next((m.alias for m in getattr(kind, "__metadata__", ()) if getattr(m, "alias", None)), None)
            kind = te.get_args(kind)[0]
        else:
            return kind, alias


def _fields(kind: Any) -> dict[str, Any] | None:
    if te.is_typeddict(kind):
        return te.get_type_hints(kind, include_extras=True)
    if not hasattr(kind, "model_fields"):
        return None
    wire = kind.model_config.get("alias_generator") or str
    return {f.serialization_alias or f.alias or wire(name): f.annotation for name, f in kind.model_fields.items()}


def _strings(kind: Any, path: str = "", above: tuple[Any, ...] = ()) -> Iterator[str]:
    """The path of every string in a value of this type, as request_walk writes a path."""
    kind = _bare(kind)[0]
    origin, inner, fields = te.get_origin(kind), te.get_args(kind), _fields(kind)
    if kind is str:
        yield path
    elif origin is typing.Union or isinstance(kind, python_types.UnionType):
        for one in inner:
            yield from _strings(one, path, above)
    elif fields is not None:
        if kind in above:
            return
        tag = _bare(fields.get("type"))[0]
        names = [n for n in te.get_args(tag) if isinstance(n, str)] if te.get_origin(tag) is typing.Literal else []
        for name in names if names and path else [""]:
            here = path if not name else f"{path[:-2]}[{name}]" if path.endswith("[]") else f"{path}({name})"
            for key, value in fields.items():
                yield from _strings(value, f"{here}.{_bare(value)[1] or key}".lstrip("."), (*above, kind))
    elif origin in (dict, collections.abc.Mapping):
        yield from _strings(inner[1], f"{path}.*", above)
    elif origin not in (None, typing.Literal, tuple) and inner:
        yield from _strings(inner[0], f"{path}[]", above)


def _wire(route: str, version: str = "/v1/") -> str:
    """The path of a request, from the way the SDK writes it."""
    return re.sub(r"\{\w+\}", "x1", version + re.sub(r"^/?\{+api_version\}+/|^/(?:v1/)?", "", route))


def _methods(file: Path) -> Iterator[tuple[str, ast.FunctionDef]]:
    for node in ast.parse(file.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.ClassDef) and not node.name.startswith("Async"):
            yield from ((node.name, part) for part in node.body if isinstance(part, ast.FunctionDef))


def _resource_places(name: str) -> Places:
    """OpenAI and Anthropic: body={"a": a, ...}, where `a` is an argument of the method, with its type."""
    root, places, unread = _root(name), collections.defaultdict(set), set()
    for file in sorted((root / "resources").rglob("*.py")):
        for owner, method in _methods(file):
            for call in ast.walk(method):
                if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr in _VERBS):
                    continue
                given = {word.arg: word.value for word in call.keywords}
                if "body" not in given or "files" in given:  # no body, or a form
                    continue
                route = (_text(call.args[0]) or "?").partition("?")[0]
                module = importlib.import_module(".".join(file.relative_to(root.parent).with_suffix("").parts))
                hints = te.get_type_hints(getattr(getattr(module, owner), method.name), include_extras=True)
                body = next((n for n in ast.walk(given["body"]) if isinstance(n, ast.Dict) and None not in n.keys), None)
                for key, value in zip(body.keys, body.values) if body else ():
                    source = next((n.id for n in ast.walk(value) if isinstance(n, ast.Name) and n.id in hints), "")
                    if source:
                        places[route].update(_strings(hints[source], str(ast.literal_eval(key))))  # type: ignore[arg-type]
                    else:
                        unread.add(f"{route} {ast.literal_eval(key)}")  # type: ignore[arg-type]
                if body is None:
                    unread.add(route)
    # Read by hand: the embeddings body has no id, and the others repeat a route that is read above.
    known = {"/v1/embeddings", "/v1/messages", "/v1/messages/count_tokens output_config", "/v1/realtime/calls"}
    unread = {path for path in map(_wire, unread) if not NOT_YET.match(path)} - known
    assert not unread, f"requests of {name} whose body was not read: {unread}"
    return places


def _gemini_places() -> Places:
    """google-genai: what each `_X_to_mldev` converter writes, with the types of the fields of X."""
    root = _root("google.genai")
    types, places = importlib.import_module("google.genai.types"), collections.defaultdict(set)
    files = [file for file in root.glob("*.py") if "_to_mldev" in file.read_text(encoding="utf-8")]
    nodes = [node for file in files for node in ast.parse(file.read_text(encoding="utf-8")).body]
    converters = {n.name: n for n in nodes if isinstance(n, ast.FunctionDef) and n.name.endswith("_to_mldev")}

    def calls(node: ast.AST, *names: str) -> list[ast.Call]:
        found = [n for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]
        return [n for n in found if n.func.id in (names or converters)]  # type: ignore[attr-defined]

    def written(name: str, at: str, parent: str, above: tuple[str, ...]) -> Iterator[str]:
        kind = name[1:].removesuffix("_to_mldev")
        fields = getattr(getattr(types, kind, None) or getattr(types, f"_{kind}", None), "model_fields", {})
        for call in calls(converters[name], "setv") if name not in above else ():
            target, keys, value = call.args
            steps = ".".join(ast.literal_eval(keys))
            if steps.startswith(("_url", "_query")):
                continue
            path = f"{parent if ast.unparse(target) == 'parent_object' else at}.{steps}".lstrip(".")
            nested = calls(value)
            item = "[]" if any(isinstance(n, ast.ListComp) for n in ast.walk(value)) else ""
            for inner in nested:
                yield from written(inner.func.id, path + item, at, (*above, name))  # type: ignore[attr-defined]
            source = next((ast.literal_eval(n.args[1])[0] for n in calls(value, "getv")), "")
            if not nested and source in fields:
                yield from _strings(types.Content if source == "contents" else fields[source].annotation, path)

    for file in files:
        for _, method in _methods(file):
            assigned = [n.value for n in ast.walk(method) if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "path"]
            paths = [path for path in map(_text, assigned) if path and not _VERTEX.search(path)]
            for call in calls(method)[:1] if paths else ():
                places[paths[-1].partition("?")[0]].update(written(call.func.id, "", "", ()))  # type: ignore[attr-defined]
    for file in sorted((root / "_gaos").glob("*.py")):  # the generated part: Interactions and the like
        for call in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            given = {word.arg: word.value for word in call.keywords} if isinstance(call, ast.Call) else {}
            if "get_serialized_body" in given and (path := _text(given["path"])):
                [(package, kind)] = re.findall(r"\b([a-z]\w*)\.([A-Z]\w*)", ast.unparse(given["get_serialized_body"]))
                package = package if package == "models" else f"types.{package}"
                places[path].update(_strings(getattr(importlib.import_module(f"google.genai._gaos.{package}"), kind)))
    return places


def _body(path: str, value: Any) -> Any:
    """The smallest body that holds `value` at `path`."""
    for step in reversed(re.findall(r"\[[^\]]*\]|\([^)]*\)|[^.\[\]()]+", path)):
        if step[0] == "(":
            value = {"type": step[1:-1], **value}
        elif step[0] == "[":
            value = [{"type": step[1:-1], **value} if step != "[]" and isinstance(value, dict) else value]
        else:
            value = {"Authorization" if step == "*" else step: value}
    return value


def _is_id(path: str) -> bool:
    if any(re.search(rule, path) for rule in AS_TEXT):
        return False
    name = re.sub(r"\[[^\]]*\]|\([^)]*\)|\.\*", "", path).split(".")[-1]
    name = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()
    return bool(ID_NAME.search(name)) or path.endswith("[redacted_thinking].data")


def _changed(places: Places, version: str = "/v1/") -> tuple[int, list[str]]:
    """How many id fields there are, and those whose value the walk changes."""
    rng, count, changed = random.Random(1), 0, []
    for route in sorted(places):
        path = _wire(route, version)
        for field in sorted(filter(_is_id, places[route])) if not NOT_YET.match(path) else ():
            count += 1
            # Long enough that the detector for long random strings finds it anywhere else.
            value = "ab_" + "".join(rng.choices(string.ascii_letters + string.digits, k=48))
            if field.endswith((".data", "signature", "Signature")) or "encrypted_" in field:
                value = base64.b64encode(rng.randbytes(140)).decode()
            body = _body(field, value)
            if pii_engine.redact_payload(body, Vault(), request_format=request_format(path)) != body:
                changed.append(f"{path} {field}")
    return count, changed


def test_every_id_field_of_the_openai_sdk():
    count, changed = _changed(_resource_places("openai"))
    assert count > 600 and changed == []


def test_every_id_field_of_the_anthropic_sdk():
    count, changed = _changed(_resource_places("anthropic"))
    assert count > 150 and changed == []


def test_every_id_field_of_the_gemini_sdk():
    count, changed = _changed(_gemini_places(), "/v1beta/")
    assert count > 120 and changed == []
