"""Property tests for the URL and header scans: an email address in a path segment, a query
value or a header value is replaced in what is forwarded and in what is logged, however the
rest of the URL or the other headers look and however the address is percent-encoded."""

from __future__ import annotations

from urllib.parse import quote, quote_plus, unquote, unquote_plus

from hypothesis import given
from hypothesis import strategies as st

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import header_scan, url_scan

EMAIL = "bob.smith@example.com"
ENCODINGS = {
    "as written": EMAIL,
    "percent-encoded": quote(EMAIL, safe=""),
    "form-encoded": quote_plus(EMAIL),
    "only the @ encoded": EMAIL.replace("@", "%40"),
}
_segment = st.text(alphabet=st.characters(codec="utf-8", exclude_categories=("Cs",)), max_size=12)
_printable = st.characters(min_codepoint=32, max_codepoint=126)
_header_name = st.from_regex(r"[A-Za-z][A-Za-z0-9-]{0,15}", fullmatch=True)


@given(
    st.lists(_segment, max_size=4),
    st.lists(st.tuples(_segment, _segment), max_size=4),
    st.integers(0, 8),
    st.sampled_from(sorted(ENCODINGS)),
    st.booleans(),
)
def test_an_email_in_the_url_is_replaced_in_what_is_sent_and_logged(monkeypatch, segments, pairs, where, encoding, in_query):
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", "redact")
    value = ENCODINGS[encoding]
    segments = [quote(segment, safe="") for segment in segments]
    pairs = [(quote_plus(name), quote_plus(item)) for name, item in pairs]
    if in_query:
        pairs.insert(where % (len(pairs) + 1), ("q", value))
    else:
        segments.insert(where % (len(segments) + 1), value)
    path = "/" + "/".join(segments)
    query = "&".join(f"{name}={item}" for name, item in pairs) if pairs else None
    try:
        result = url_scan.scan_url("/v1/chat/completions", path, query, None, "key", "request")
    except url_scan.UrlRefused:
        return
    assert EMAIL not in unquote(result.path)
    assert result.query is None or EMAIL not in unquote_plus(result.query)
    assert EMAIL not in unquote_plus(result.logged)


@given(
    st.dictionaries(_header_name, st.text(alphabet=_printable, max_size=40), max_size=5),
    _header_name,
    st.text(alphabet=_printable, max_size=10),
)
def test_an_email_in_a_header_value_is_not_forwarded(headers, name, before):
    headers = dict(headers)
    headers[name] = f"{before} {EMAIL}"
    try:
        result = header_scan.scan_request_headers(headers)
    except ValueError:
        return
    assert all(EMAIL not in str(value) for value in dict(result.headers).values())
