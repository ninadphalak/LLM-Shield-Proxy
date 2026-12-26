"""How request, reply and stream JSON is read and written (llm_shield_proxy/core/jsonio.py)."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

import llm_shield_proxy
from llm_shield_proxy.core import jsonio


@pytest.mark.parametrize(
    "text",
    [
        b"", b"  ", b"\xef\xbb\xbf{}", '{"a": 1}'.encode("utf-16"), b'"\xff"', b'"\xed\xa0\x80"', b'"\\ud800"',
        b'{"\\udc00": 1}', b"NaN", b'{"a": Infinity}', b"[-Infinity]", b"1e999", b"-1e999", b"9" * 5000, b"01",
        b"[1,]", b'"\x01"', b"1 2", b"[1]\x00", '"\ud800"', None,
    ],
)
def test_what_is_not_strict_json_is_a_decode_error(text):
    with pytest.raises(jsonio.JSONDecodeError):
        jsonio.loads(text)


@pytest.mark.parametrize("open_, close", [("[", "]"), ('{"a":', "}")])
def test_nesting_is_bounded_and_never_a_recursion_error(open_, close):
    assert jsonio.loads(open_ * 800 + "1" + close * 800)
    for depth in (jsonio.MAX_DEPTH + 1, 100_000):
        with pytest.raises(jsonio.JSONDecodeError):
            jsonio.loads(open_ * depth + "1" + close * depth)


def test_many_brackets_side_by_side_are_not_deep():
    assert len(jsonio.loads("[" + ",".join(["[{}]"] * 5000) + "]")) == 5000


@pytest.mark.parametrize(
    "value, written",
    [
        ({"b": 1, "a": [1.0, -0.0, 1e22, True, None]}, b'{"b":1,"a":[1.0,-0.0,1e+22,true,null]}'),
        ("\u00e9\U0001f600/<\x7f\n\x1f", '"\u00e9\U0001f600/<\x7f\\n\\u001f"'.encode()),
        ((1, 2**70), b"[1,1180591620717411303424]"),
        ({"a": [float("nan"), (float("inf"),)]}, b'{"a":[null,[null]]}'),
    ],
)
def test_written_bytes(value, written):
    assert jsonio.dumps(value) == written


def test_keys_are_sorted_only_when_asked():
    assert jsonio.dumps({"b": 1, "a": 2}, sort_keys=True) == b'{"a":2,"b":1}'


def test_what_json_cannot_hold_is_a_type_error():
    ring: list = []
    ring.append(ring)
    for value in ({1, 2}, b"x", object(), "\ud800", ring):
        with pytest.raises(TypeError):
            jsonio.dumps(value)


def test_errors_do_not_quote_the_body():
    for bad in (b'{"mail": "lee@corp.example"', b'"lee@corp.example\xff"', b'["lee@corp.example", NaN]'):
        with pytest.raises(jsonio.JSONDecodeError) as caught:
            jsonio.loads(bad)
        assert "lee" not in str(caught.value)


def test_no_module_of_the_package_imports_another_json_library():
    others = {"orjson", "ujson", "simplejson", "rapidjson", "msgspec"}
    for path in Path(llm_shield_proxy.__file__).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            names += [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            assert not others & {name.split(".")[0] for name in names}, path


def test_a_text_reads_back_as_python_reads_it():
    text = json.dumps({"k": ["\U0001f600", "\\ud800", 1.5, -3, "x" * 5000]})
    assert jsonio.loads(text) == jsonio.loads(text.encode()) == json.loads(text)


def _as_decode_reads_it(data):
    """The reading rules of `jsonio.loads`, written with `JSONDecoder.decode` alone."""
    text = data if isinstance(data, str) else str(data, "utf-8")
    text.encode("utf-8")
    value = jsonio._DECODER.decode(text)
    if "\\ud" in text or "\\uD" in text:
        jsonio.dumps(value)
    if jsonio._too_deep(value):
        raise ValueError("too deep")
    return value


ODD_VALUES = [
    "1", "-0", "1.0", "1e3", "1e999", "NaN", "Infinity", "-Infinity", "123456789012345678901234567890", "9" * 5000,
    "true", "null", '""', '"\u00e9"', '"\\u00e9"', '"\\ud83d\\ude00"', '"\\ud800"', '"\\uDC00"', '"\ud800"', '"\\\\ud800"',
    '"\x01"', '{"a":1,"a":2}', '{"a":{"b":1,"b":[]},"a":0}', "{}", "[]", "[1,]", '{"a":1,}', '{"a"}', "{", "[", "]", "",
    "[" * 1023 + "]" * 1023, "[" * 1024 + "]" * 1024, "[" * 1025 + "]" * 1025, "[" * 511 + "]" * 511, "[" * 512 + "]" * 512,
    '{"a":' * 1100 + "1" + "}" * 1100,
]


@pytest.mark.parametrize("around", ["{}", "[{}]", '{{"k":{}}}', '[{{"k":[{}]}}]'])
@pytest.mark.parametrize("before, after", [("", ""), (" ", ""), ("", " \t\r\n"), ("\n", "\n"), ("\ufeff", ""), ("", "\ufeff"), ("", " 1"), ("", "{}"), ("", "\x0b"), ("", "\u00a0"), ("\u00a0", ""), ("", "\x00")])
def test_every_text_is_read_as_the_decoder_reads_it(around, before, after):
    for odd in ODD_VALUES:
        text = before + around.format(odd) + after
        texts = [text] if "\ud800" in text else [text, text.encode()]
        for data in texts:
            try:
                expected = repr(_as_decode_reads_it(data))
            except (ValueError, TypeError, RecursionError) as exc:
                with pytest.raises(jsonio.JSONDecodeError) as caught:
                    jsonio.loads(data)
                if isinstance(exc, jsonio.JSONDecodeError):
                    assert (caught.value.msg, caught.value.pos) == (exc.msg, exc.pos)
            else:
                assert repr(jsonio.loads(data)) == expected
