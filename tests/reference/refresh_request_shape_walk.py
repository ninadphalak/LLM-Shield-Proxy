"""Writes tests/reference/request_shape_walk.py: a copy of the request shape walk.

The walk is copied, word for word, from llm_shield_proxy/engines/pii_engine.py as it is at
one git commit: the PIIEngine methods named in WALK_METHODS and the module-level tables and
helpers named in WALK_MODULE_NAMES, each with the comment lines right above it. Detection is
not copied: every other name the copy uses is imported from the live modules, and the
detectors are reached through the live engine (LIVE_ENGINE_ATTRIBUTES).

    python tests/reference/refresh_request_shape_walk.py --check   # is the copy what its commit gives?
    python tests/reference/refresh_request_shape_walk.py --commit X # write it from commit X

The written module names the commit and the git blob of the source in its header. Without
--commit the script uses that commit. The shape walk no longer exists in pii_engine.py (the
table-driven walk in engines/request_walk.py replaced it), so the copy is frozen at its
commit: tests/test_request_walk_matches_reference.py pins its content hash, and this script is
kept to show how the copy was made and to reproduce it from that commit. The shadow and the
tests also read the name lists below.
"""

from __future__ import annotations

import argparse
import ast
import builtins
import hashlib
import subprocess  # nosec B404 - runs git on this repository only
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

SOURCE_PATH = "llm_shield_proxy/engines/pii_engine.py"
SOURCE_MODULE = "llm_shield_proxy.engines.pii_engine"
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "tests" / "reference" / "request_shape_walk.py"

# The PIIEngine methods that make up the request shape walk.
WALK_METHODS: Tuple[str, ...] = (
    "redact_payload",
    "_redact_payload",
    "_redact_number",
    "_redact_reference",
    "_reference_spans",
    "_redact_reference_field",
    "_redact_bytes_text",
    "_redact_media",
    "_redact_key",
    "_rename_pii_keys",
    "_redact_unexpected",
    "_redact_function_object",
    "_redact_tool_call",
    "_redact_message_block",
    "_redact_remaining_fields",
    "_deep_redact",
    "_redact_data_uri",
    "_handle_unmapped_blob",
    "_redact_nested_content",
    "_redact_text_blocks",
    "_redact_input_item",
    "_redact_interpreter_output",
    "_redact_prompt_object",
    "_redact_document_block",
    "_redact_tool_input",
)

# The module-level tables and helpers that only the walk uses.
WALK_MODULE_NAMES: Tuple[str, ...] = (
    "BLOB_BOUNDARY_SCAN_CHARS",
    "INDIRECT_PROMPT_INJECTION_PATTERN",
    "_TARGETED_PAYLOAD_KEYS",
    "_PROVIDER_TEXT_KEYS",
    "_ONE_WAY_PROVIDER_TEXT_KEYS",
    "_PRIVILEGED_ROLES",
    "_is_privileged_role",
    "_PATH_SEGMENT",
    "_path_scans_numbers",
    "_NUMERIC_SETTING_KEYS",
    "_TOKEN_ID_KEYS",
    "_TOKEN_ID_PATH",
    "_is_numeric_setting",
    "_TOOL_DEFINITION_KEYS",
    "_END_USER_ID_KEYS",
    "_TOOL_PROSE_KEYS",
    "_SCHEMA_NAME_MAPS",
    "_SCHEMA_VALUE_KEYWORDS",
    "_OPAQUE_MESSAGE_KEYS",
    "_MEDIA_SHAPES",
    "_INLINE_MEDIA_KEYS",
    "_MEDIA_SOURCE_NEEDS",
    "_MEDIA_URL_PREFIXES",
    "_BASE64_PAYLOAD",
    "_looks_like_media_bytes",
    "_MEDIA_BYTES_KEYS",
    "_NESTED_REFERENCE_KEYS",
    "_BYTES_KEYS",
    "_REFERENCE_HANDLED_KEYS",
    "_URL_QUERY_PAIR",
    "_UUID_IN_ID",
    "_reference_memo",
    "_request_explicit_keys",
    "_CLEAN_REFERENCES",
    "_CLEAN_REFERENCE_LIMIT",
    "_CLEAN_REFERENCE_LISTS",
    "_MEDIA_FIELD_PATTERNS",
    "_is_media_value",
    "_is_media_field",
    "_REPLAYED_TEXT_KEYS",
    "_MESSAGE_HANDLED_KEYS",
    "_TEXT_VALUED_HANDLED_KEYS",
    "_TOOL_CALL_HANDLED_KEYS",
    "_CUSTOM_TOOL_CALL_HANDLED_KEYS",
    "_FUNCTION_HANDLED_KEYS",
    "_INTERPRETER_OUTPUT_HANDLED_KEYS",
    "_DOCUMENT_SOURCE_HANDLED_KEYS",
    "_BLOCK_HANDLED_KEYS",
    "_TEXT_BLOCK_HANDLED_KEYS",
    "_INPUT_ITEM_HANDLED_KEYS",
    "_block_handled_keys",
    "_protected_inside_schema_data",
    "_skips_whole_value",
    "_explicit_keys",
    "_is_named_structure",
    "_BASE64_DATA_URI",
    "_BASE64_STANDARD",
    "_BASE64_URLSAFE",
    "_HAS_UPPER",
    "_HAS_LOWER",
    "_DIGIT_BYTES",
    "_MAX_BLOB_DIGIT_SHARE",
    "_MIN_BLOB_LINE_LENGTH",
    "_BLOB_SAMPLE_CHARS",
    "_MAX_BLOB_PRINTABLE_SHARE",
    "_PRINTABLE_BYTES",
    "_is_base64_data_uri",
    "_base64_alphabet",
    "_data_uri_payload",
    "_is_binary_data_uri",
    "_FILE_SIGNATURES",
    "_FILE_HEAD_CHARS",
    "_starts_with_file_signature",
    "_FILE_SCAN_BYTES",
    "_PRINTABLE_RUN",
    "_FILE_TEXT_PHONE",
    "_FILE_TEXT_IPV4",
    "_FILE_TEXT_CARD",
    "_file_text",
    "_FILE_TEXT_IGNORED_ENTITIES",
    "_file_text_span_counts",
    "_decode_base64",
    "_declares_text",
    "_classify_data_uri",
    "_uniform_lines",
    "_encodes_binary",
    "_MIN_BINARY_CHARS",
    "is_binary",
    "_is_blob",
    "_encodes_binary_run",
    "_policy_skip_keys",
)

# What the copied methods may reach on the live engine: the detectors, the token minting
# they do, and the default profile. Anything else they ask the engine for is an error.
LIVE_ENGINE_ATTRIBUTES: Tuple[str, ...] = (
    "_global_strict_profile",
    "detect_number",
    "detect_spans",
    "entity_types",
    "redact_key_text",
    "redact_text",
    "redact_text_counted",
)

# Names the copy defines for itself instead of importing them.
LOCAL_NAMES: Tuple[str, ...] = ("logger",)


def git(*args: str) -> str:
    return subprocess.run(  # nosec B603 B607 - fixed git commands on this repository
        ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True, encoding="utf-8"
    ).stdout


def blob_id(text: str) -> str:
    """The git blob id of `text` as git stores it (LF line ends)."""
    data = text.replace("\r\n", "\n").encode("utf-8")
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def source_at(commit: str) -> Tuple[str, str]:
    """(full commit id, pii_engine.py at that commit)."""
    full = git("rev-parse", "--verify", f"{commit}^{{commit}}").strip()
    return full, git("show", f"{full}:{SOURCE_PATH}")


def _segment(lines: List[str], node: ast.AST) -> str:
    """The node's source lines, with the comment lines right above it."""
    first = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])  # type: ignore[attr-defined]
    start = first
    while start > 1 and lines[start - 2].strip().startswith("#"):
        start -= 1
    return "\n".join(lines[start - 1 : node.end_lineno])  # type: ignore[attr-defined]


def _bound_names(node: ast.stmt) -> List[str]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return [node.name]
    if isinstance(node, ast.Assign):
        return [t.id for t in node.targets if isinstance(t, ast.Name)]
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return [node.target.id]
    return []


def _used_names(tree: ast.AST) -> Tuple[Set[str], Set[str]]:
    """(names `tree` reads and does not bind itself, attributes read on `self`)."""
    bound = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)}
    bound |= {a.arg for n in ast.walk(tree) if isinstance(n, ast.arguments) for a in ast.walk(n) if isinstance(a, ast.arg)}
    if isinstance(tree, (ast.Assign, ast.AnnAssign)):
        bound -= set(_bound_names(tree))
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)} - bound
    on_self = {
        n.attr
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self"
    }
    return names, on_self


def _import_lines(imports: Dict[str, Tuple[Optional[str], str]]) -> List[str]:
    """Import statements for {local name: (module of a from-import or None, imported name)}."""
    plain = sorted(name for name, (module, _) in imports.items() if module is None)
    grouped: Dict[str, List[str]] = {}
    for name, (module, original) in imports.items():
        if module is not None:
            grouped.setdefault(module, []).append(original if original == name else f"{original} as {name}")
    stdlib = set(sys.stdlib_module_names)
    sections: List[List[str]] = [[], [], []]  # stdlib, third party, first party

    def section(module: str) -> int:
        top = module.split(".")[0]
        return 0 if top in stdlib else 2 if top == "llm_shield_proxy" else 1

    for name in plain:
        sections[section(name)].append(f"import {name}")
    for module in sorted(grouped):
        members = sorted(grouped[module], key=lambda m: m.lower())
        line = f"from {module} import {', '.join(members)}"
        if len(line) > 110:
            line = f"from {module} import (\n" + "".join(f"    {m},\n" for m in members) + ")"
        sections[section(module)].append(line)
    out: List[str] = []
    for lines in sections:
        if lines:
            out.extend(lines)
            out.append("")
    return out


def generate(source: str, commit: str) -> str:
    """The reference module for `source`, the text of pii_engine.py at `commit`."""
    source = source.replace("\r\n", "\n")
    lines = source.split("\n")
    tree = ast.parse(source)

    top: Dict[str, ast.stmt] = {}
    imported: Dict[str, Tuple[Optional[str], str]] = {}
    for node in tree.body:
        for name in _bound_names(node):
            top[name] = node
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported[alias.asname or alias.name] = (None, alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module and node.module != "__future__":
            for alias in node.names:
                imported[alias.asname or alias.name] = (node.module, alias.name)
    engine = top.get("PIIEngine")
    if not isinstance(engine, ast.ClassDef):
        raise SystemExit("PIIEngine not found in the source")
    methods = {m.name: m for m in engine.body if isinstance(m, ast.FunctionDef)}

    missing = [n for n in WALK_METHODS if n not in methods] + [n for n in WALK_MODULE_NAMES if n not in top]
    if missing:
        raise SystemExit(f"not in the source: {', '.join(missing)}")

    copied_nodes = [node for node in tree.body if set(_bound_names(node)) & set(WALK_MODULE_NAMES)]
    method_nodes = [m for m in engine.body if isinstance(m, ast.FunctionDef) and m.name in WALK_METHODS]

    used: Set[str] = set()
    on_self: Set[str] = set()
    for node in copied_nodes + method_nodes:
        names, attrs = _used_names(node)
        used |= names
        on_self |= attrs
    unknown_self = sorted(on_self - set(WALK_METHODS) - set(LIVE_ENGINE_ATTRIBUTES))
    if unknown_self:
        raise SystemExit(f"the walk uses engine attributes that are neither copied nor allowed: {unknown_self}")

    copied = set(WALK_MODULE_NAMES)
    imports: Dict[str, Tuple[Optional[str], str]] = {"logging": (None, "logging")}
    for name in sorted(used - copied - set(LOCAL_NAMES)):
        if name in imported:
            imports[name] = imported[name]
        elif name in top:
            imports[name] = (SOURCE_MODULE, name)
        elif not hasattr(builtins, name) and name not in {"self"}:
            # A local variable or parameter; it is bound where it is used.
            continue
    imports.setdefault("Any", ("typing", "Any"))
    imports.setdefault("FrozenSet", ("typing", "FrozenSet"))

    out: List[str] = [
        f'"""The request shape walk of {SOURCE_PATH} at commit {commit}.',
        "",
        "GENERATED by tests/reference/refresh_request_shape_walk.py. Do not edit: run the script",
        "again (see its docstring). tests/test_request_walk_matches_reference.py checks that this",
        "file is what the script writes for the commit below.",
        "",
        "The walk's methods, tables and helpers are copied word for word. Detection is not: the",
        "copy imports every other name from the live modules and reaches the detectors through",
        "the live engine it is given (RequestShapeWalk), so both walks use the same detectors.",
        '"""',
        "",
        f"# source-commit: {commit}",
        f"# source-blob: {blob_id(source)}",
        "# ruff: noqa: I001",
        "",
        "from __future__ import annotations",
        "",
        *_import_lines(imports),
        "",
        "logger = logging.getLogger(__name__)",
        "",
        "# What the copied methods read from the live engine; see RequestShapeWalk.",
        "_LIVE_ENGINE_ATTRIBUTES: FrozenSet[str] = frozenset(",
        "    {" + ", ".join(f'"{n}"' for n in LIVE_ENGINE_ATTRIBUTES) + "}",
        ")",
    ]
    for node in copied_nodes:
        out += ["", "", _segment(lines, node)]
    out += [
        "",
        "",
        "class RequestShapeWalk:",
        '    """The copied walk, run on a live PIIEngine\'s detectors.',
        "",
        "    Holds the engine and reads from it only the names in _LIVE_ENGINE_ATTRIBUTES, so a",
        "    walk method missing from the copy fails here instead of running the live one.",
        '    """',
        "",
        "    def __init__(self, engine: Any) -> None:",
        "        self._engine = engine",
        "",
        "    def __getattr__(self, name: str) -> Any:",
        "        if name in _LIVE_ENGINE_ATTRIBUTES:",
        "            return getattr(self._engine, name)",
        '        raise AttributeError(f"{name} is neither copied into the reference walk nor read from the live engine")',
    ]
    for node in method_nodes:
        out += ["", _segment(lines, node)]
    return "\n".join(out) + "\n"


def header_values(text: str) -> Tuple[Optional[str], Optional[str]]:
    """(source commit, source blob) named in a generated module."""
    commit = blob = None
    for line in text.splitlines()[:40]:
        if line.startswith("# source-commit: "):
            commit = line.split(": ", 1)[1].strip()
        elif line.startswith("# source-blob: "):
            blob = line.split(": ", 1)[1].strip()
    return commit, blob


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--commit", default=None, help="the commit to copy the walk from (default: the copy's own)")
    parser.add_argument("--check", action="store_true", help="only say whether the file is current")
    args = parser.parse_args(argv)
    if args.commit is None:
        args.commit = header_values(OUTPUT.read_text(encoding="utf-8"))[0] if OUTPUT.exists() else None
        if args.commit is None:
            parser.error("--commit is needed: the copy names no source commit")
    commit, source = source_at(args.commit)
    text = generate(source, commit)
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8").replace("\r\n", "\n") if OUTPUT.exists() else ""
        print("current" if current == text else "differs")
        return 0 if current == text else 1
    OUTPUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT.relative_to(ROOT)} from {commit}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
