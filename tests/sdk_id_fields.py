"""Every field of a reply that is an id, read from the response types of the installed SDKs.

`id_fields("openai")`, `("anthropic")` and `("gemini")` give, for each request a method of the SDK makes,
the path it calls and each place in the type of its reply where a field named like an id holds text.

What this cannot see: a reply the SDK gives no type for (files, the JSON lines of a batch, websockets), a
Gemini request that is made in the `_gaos` part of google-genai (`interactions`, `agents`, ...), an id whose
name does not say so, and what a free-form object such as `metadata` holds. `_NAMED_LIKE_AN_ID` is the rule
for names: a field `url`, or one that ends in `_url` (but for `results_url`) or `_cursor`, is not looked for. The field `id` is left out: reply scanning reads it nowhere.
"""

from __future__ import annotations

import ast
import importlib
import inspect
import re
import typing
from pathlib import Path
from typing import Any, Iterator, NamedTuple, Optional

import pydantic

_NAMED_LIKE_AN_ID = re.compile(r"(_ids?|_files?|_page|_token|_uri|[a-z]Ids?|PageToken|Uri|sFile|^uri|^parent|^documentName|^results_url|^client_secret)$")
# Credentials that the client needs or sends back: `value` and `token` say so only by the type that holds them.
_CREDENTIAL = re.compile(r"ClientSecret|ResumptionAvailable")
_CALLS = {"_get", "_post", "_put", "_patch", "_delete", "_get_api_list"}
_KINDS = ("type", "object", "role")


class Step(NamedTuple):
    key: str
    in_list: bool
    kinds: tuple[tuple[str, Any], ...]  # what the object that has this key says it is


class IdField(NamedTuple):
    path: str  # of the request
    steps: tuple[Step, ...]  # from the top of the reply to the field, which is the last one

    @property
    def name(self) -> str:
        return ".".join(step.key for step in self.steps)

    def reply(self, value: str) -> Any:
        """The smallest reply of this shape with `value` in the field."""
        held: Any = value
        for step in reversed(self.steps):
            held = {**dict(step.kinds), step.key: [held] if step.in_list else held}
        return held


def _parts(annotation: Any, in_list: bool = False) -> Iterator[tuple[Any, bool]]:
    """The types in Optional, Union, List and Annotated, and whether each is in a list. Not in a dict: its keys are anybody's."""
    annotation = getattr(annotation, "__value__", annotation)
    origin = typing.get_origin(annotation)
    if isinstance(annotation, type) and origin is None:
        yield annotation, in_list
    elif origin not in (typing.Literal, dict):
        for inner in typing.get_args(annotation):
            yield from _parts(inner, in_list or origin is list)


def _models(annotation: Any) -> list[tuple[Any, bool]]:
    return [(kind, in_list) for kind, in_list in _parts(annotation) if issubclass(kind, pydantic.BaseModel)]


def _kinds(model: Any) -> tuple[tuple[str, Any], ...]:
    fields = model.model_fields
    said = [(key, typing.get_args(fields[key].annotation)) for key in _KINDS if key in fields]
    found = [(key, values[0]) for key, values in said if values and isinstance(values[0], str)]
    return (*found, ("has_more", False)) if "has_more" in fields else tuple(found)


def _fields(model: Any, wire: Any, is_id: Any, above: tuple[Any, ...] = ()) -> Iterator[tuple[Step, ...]]:
    if model in above:
        return
    kinds = _kinds(model)
    for keys, annotation in wire(model):
        lead = tuple(Step(key, False, kinds if n == 0 else ()) for n, key in enumerate(keys[:-1]))
        own = () if lead else kinds
        texts = [in_list for kind, in_list in _parts(annotation) if kind is str]
        if texts and is_id(model, keys[-1]):
            yield (*lead, Step(keys[-1], all(texts), own))
        for child, in_list in _models(annotation):
            for below in _fields(child, wire, is_id, (*above, model)):
                yield (*lead, Step(keys[-1], in_list, own), *below)


def _written(node: Optional[ast.expr]) -> str:
    """The text of "...", f"...", path_template("...", ...) or "...".format_map(...), with {x} for a value."""
    if isinstance(node, ast.Constant):
        return str(node.value)
    if isinstance(node, ast.JoinedStr):
        return "".join(str(part.value) if isinstance(part, ast.Constant) else "{x}" for part in node.values)
    if isinstance(node, ast.Call):
        return _written(node.func.value if isinstance(node.func, ast.Attribute) else node.args[0] if node.args else None)
    return ""


def _resource_replies(name: str) -> Iterator[tuple[str, Any]]:
    """(path, type of the reply or of an event) of an SDK whose resources call self._get(path, cast_to=...)."""
    root = Path(str(importlib.import_module(name).__file__)).parent
    for file in sorted((root / "resources").rglob("*.py")):
        module = vars(importlib.import_module(".".join([name, *file.relative_to(root).with_suffix("").parts])))
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _CALLS):
                continue
            path = _written(node.args[0] if node.args else None).partition("?")[0]
            for said in node.keywords:
                source = ast.unparse(said.value)
                if not path or said.arg not in ("cast_to", "page", "stream_cls") or "Async" in source or "response_format" in source:
                    continue
                for model, _ in _models(eval(source, dict(module))):  # nosec B307: the source of an installed SDK
                    if set(model.model_fields) == {"data", "event"}:  # Assistants: `event` is the event's name in the stream
                        yield from ((path, data) for data, _ in _models(model.model_fields["data"].annotation))
                    else:
                        yield path, model


# google-genai: the resource names that a module puts into a path that is only a variable.
_NAMES = {
    "caches": ["cachedContents/c"], "documents": ["fileSearchStores/s/documents/d"], "file_search_stores": ["fileSearchStores/s"],
    "models": ["models/m", "tunedModels/t"], "tunings": ["tunedModels/t"], "batches": ["models/m"],
}
_OPERATIONS = ("models/m/operations/o", "fileSearchStores/s/operations/o", "operations/o")
_VERTEX = re.compile("batchPredictionJobs|tuningJobs|fetchPredictOperation|:predict$|computeTokens")  # another service


def _gemini_replies(genai: Any) -> Iterator[tuple[str, Any]]:
    types = genai.types
    for name in (*_NAMES, "files", "tokens", "operations"):
        module = importlib.import_module(f"google.genai.{name}")
        for method in ast.walk(ast.parse(inspect.getsource(module))):
            if not isinstance(method, ast.FunctionDef):
                continue
            nodes = list(ast.walk(method))
            paths = {_written(n.value) for n in nodes if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "path"}
            made = {n.value.attr for n in nodes if isinstance(n, ast.Attribute) and n.attr == "_from_response" and isinstance(n.value, ast.Attribute)}
            for path in sorted(path for path in paths if path and not path.startswith("{x}") and not _VERTEX.search(path)):
                path = path.partition("?")[0].replace("{{api_version}}", "v1beta").replace("{api_version}", "v1beta")
                path = path if path.startswith("upload/") else f"v1beta/{path}"
                for resource in _NAMES.get(name, ["files/f"]):
                    filled = re.sub(r"/\{(name|model|models_url|parent|file_search_store_name)\}", f"/{resource}", path)
                    yield from ((f"/{filled}", getattr(types, reply)) for reply in made)
    # Two replies the SDK takes apart by hand: the state of an operation, and an uploaded file.
    for path in _OPERATIONS:
        for reply in (types.GenerateVideosOperation, types.ImportFileOperation, types.UploadToFileSearchStoreOperation):
            yield f"/v1beta/{path}", reply
    yield "/upload/v1beta/files", pydantic.create_model("Uploaded", file=(types.File, ...))


def _gemini_wire(model: Any) -> Iterator[tuple[list[str], Any]]:
    """(keys on the wire, type) of each field: from the SDK's converter where it has one, else the alias."""
    converter = None
    for name in ("_operations_converters", *_NAMES, "files"):
        converter = converter or getattr(importlib.import_module(f"google.genai.{name}"), f"_{model.__name__}_from_mldev", None)
    if converter is None:
        yield from (([field.alias or key], field.annotation) for key, field in model.model_fields.items())
        return
    for node in ast.walk(ast.parse(inspect.getsource(converter))):
        if isinstance(node, ast.If):
            [sent, *_] = [ast.literal_eval(n.args[1]) for n in ast.walk(node.test) if isinstance(n, ast.Call) and ast.unparse(n.func) == "getv"]
            [[to, *_], *_] = [ast.literal_eval(n.args[1]) for n in ast.walk(node) if isinstance(n, ast.Call) and ast.unparse(n.func) == "setv"]
            whole = [["models"], ["tunedModels"]] if to == "models" else []  # `_self`: the SDK cuts it out of the whole reply
            for keys in whole if sent == ["_self"] else [sent]:
                yield keys, model.model_fields[to].annotation


def id_fields(name: str) -> list[IdField]:
    """The id fields of `openai`, `anthropic` or `gemini`, each once for a path."""
    if name == "gemini":
        replies: Any = _gemini_replies(importlib.import_module("google.genai"))
        wire: Any = _gemini_wire
    else:
        replies = _resource_replies(name)

        def wire(model: Any) -> Iterator[tuple[list[str], Any]]:
            return (([field.serialization_alias or field.alias or key], field.annotation) for key, field in model.model_fields.items())

    def is_id(model: Any, key: str) -> bool:
        credential = key in ("value", "token") and _CREDENTIAL.search(model.__name__)
        return bool(_NAMED_LIKE_AN_ID.search(key) or credential) or (name == "gemini" and key == "name")

    found = {IdField(re.sub(r"\{\w+\}", "x1", path), steps) for path, model in replies for steps in _fields(model, wire, is_id)}
    return sorted(found, key=lambda field: (field.path, field.name, repr(field)))
