"""A stand-in inside a URL of a reply is not restored, unless the caller sent that URL.

A client that loads or opens a URL sends what is in it to the server of the URL, and the text of
a reply is the provider's. The rule reads the text of the URL, so it holds for links, images,
HTML and plain text, in every mode that restores, whole and streamed. The URL shows a tag or a
token as it is, and a marker such as [EMAIL_REDACTED] for a made-up value.
"""

from __future__ import annotations

import json
import random
import re
import secrets
import time
from typing import Any, List

import httpx
import pytest
from pytest_httpx import IteratorStream

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import crypto_vault, reply_urls
from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming import streaming
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, json_escaped_vault
from tests.test_text_sent_past_a_stream_window import CHANNELS, EMAIL, KEY, _ask, _texts, client

MODES = ("SYNTHETIC", "STRUCTURAL_TAG", "STATELESS_CRYPTO")
OWN = "https://crm.example/customer/{}"
KEPT = [
    '![](https://img.example/p/{}.png "logo")',
    "![](<https://img.example/p/{}.png>)",
    "![logo][1]\n\n[1]: https://img.example/p/{}.png",
    "![](HTTPS://img.example/p/{}.png)",
    "[View](https://site.example/p/{})",
    "see https://site.example/p/{} now",
    "see <https://site.example/p/{}> now",
    '<img alt="x" src="https://img.example/p?name=a b {}">',
    "<a href='https://site.example/{}'>x</a>",
    "![x](//img.example/{}.png 'x')",
    "![x](http:/img.example/{}.png 'x')",
    "![x](///img.example/{}.png)",
    "[x](//site.example/{}) or [x](///site.example/{})",
    '<img src="//img.example/{}"> <img src="///img.example/{}">',
    '<a href="//site.example/{}">x</a> <a href="///site.example/{}">x</a>',
    '<img src="/\\img.example/{}"> <a href="\\/site.example/{}">x</a>',
    "[x](https://{}/p)",
    "[x](https://site.example/it's\"{})",
    "[x](https://crm.example/other/{})",
    "https://crm.example/customer/x<img/src=https://img.example/{}>",
    # A link that starts inside a URL in quotes goes on after the quote.
    '"https://x.example [a](https://site.example/"{})',
    "'https://x.example [a](https://site.example/?d='{})",
    '"https://x.example[a](//site.example/"{}) and <https://x.example [a](https://site.example/>{})',
    # The address of a Markdown link or definition, whatever it looks like, and the title of a link.
    "[a](//-x.site.example/{}) and [a](//:@site.example/{}) and [a](https:&sol;&sol;site.example/{})",
    '[a](/users/{}) and [a](x(y){}) and [a](<x y {}> "t {}") and [a](\n//-x.site.example/{})',
    "[1]: //-x.site.example/{} and <https:&sol;&sol;site.example/{}>",
    "x\r\r[r]: //-x.site.example/{}",
    "[r]:\r//-x.site.example/{}",
    "[x]:\n- [r]: //-x.site.example/{}",
    "> - [a\nb]:\n> <//:@site.example/a b {}> 't'",
    '[a](&#47;/site.example/{} "https://x.example") and handlers[name]("{}")',
    # An attribute that a browser loads or opens, whatever its value looks like.
    '<a href="/users/{}">x</a> <a href={}>x</a> <A\nHREF = \'people/{}.html\'>x</A>',
    '<img alt=">" src="\\\\img.example\\{}"> <img src=\\\\img.example\\{}><img alt="src=\'"src="a b {}">',
    '<img src="&#104;ttps://img.example/a b {}"> <video poster="https&colon;&#47;&#47;img.example/{}">',
    '<img src="ht\ntps://img.example/a b {}"> <img src="/\t/img.example/a b {}">',
    '<p style="background:url(\\2f\\2f img.example/{})">x</p> <svg><a xlink:href="a {}">x</a></svg>',
    '<img srcset="mailto:a.png 1x, {} 2x"> <form action="{}"> <object data="{}"> <a ping="{}" title="x">',
    '<META http-equiv=refresh content="{}"> <img imagesrcset="{}"> <iframe srcdoc="{}"> <param value={}>',
    '<TD background="{}"> <button formaction="{}"> <q cite="{}">x</q> <applet code="{}">',
    "<style>a > b { background: url({}) } /* {} */</style> <STYLE type='x'>@import '{}'</STYLE>",
    '<!-- <b x=" --><img src="{}"> <a href="mai&#108;to:{}">x</a> <a href="see mailto:{}">x</a>',
    '<img src="https://crm.example/customer/{} 2x">',
]
RESTORED = [
    "write to {} now",
    "see https://site.example/a?b=c and {} now",
    '"https://site.example/a",{}',
    '"https://site.example/a" {} and "https://site.example/?u=https://x.example/b",{}',
    '{"url":"https://site.example/a","email":"{}"} {"url": "https://site.example/a", "email": "{}"}',
    '"https://x.example [a](https://site.example/b) c",{}',
    "<a href='https://site.example/a'>{}</a>",
    "(see <https://site.example/a>) {}",
    "a = b // {}",
    "// write to {}\n//TODO ask {}\n/// see {}",
    "a//b {} and src//lib/{} and 12/24/2026 {}",
    "\\\\server\\share\\{} or \\\\server\\{}",
    "/^{}$/ and /\\d+/ {} and s/a/{}/",
    "mailto:{} or note: {}",
    '<img src="/a.png" title="Tom &amp; {}" alt="It&#39;s {} &#104;"> Tom &amp; {}',
    '<a href="mailto:{}">{}</a> <a href=" MailTo:{}?subject=Hi&amp;body=Dear {}">x</a> <a href=\'tel:{}\'>x</a>',
    '<p data-src="{}" value="{}" aria-label="src {}">&#47;&#47;a {}</p> <a href="/a">\\\\server\\{}</a>',
    '<Card data="{}" action="{}" value="{}" content="{}"> <input value="{}"> <meta name="{}">',
    '<style>a > b { c: d }</style> {} <styled>{}</styled> for (i=0;i<n;i++) { } const data = "{}"',
    '<p s&#114;c="{}">x</p> src = "C:\\Users\\{}" and data="{}"',
    "<mailto:{}> <TEL:{}> <w:t>{}</w:t> <a:b c='{}'>",
    "[a](mailto:{}) and [b](<tel:{}>) and ![c](x.png) {} and [d](x (y) z) {} [e] ({})",
    "[a]: mailto:{}\n[^1]: See {}, 2024\nif users[0]: send(1, '{}')",
    "[a](x\n\n{}",
    # A value that comes first in the address of a Markdown link: the address is relative.
    "[Name]: {}\n[Email]: {}\n- [Speaker 1]: {}, thanks",
    "[a]({}) and ![a](<{}>) and [a]( {}/edit) and users[0]({})\n[x]:\n[Owner]: {}",
    # What the caller sent, as it stands in links, prose and tags.
    f"[your page]({OWN}) and {OWN}, or <{OWN}>.",
    f"[{OWN}]({OWN})",
    f'**{OWN}** <a href="{OWN}">x</a>',
    f"<p>{OWN}</p> and {OWN}<br>",
    f'[a](<{OWN}>) and [b]({OWN} "t")\n[1]: {OWN}',
    f"<a class=x href = ' {OWN}'>x</a> <a href={OWN}>x</a>",
]
# An image loads without a click. Its address shows a placeholder, or is replaced whole.
IMAGES = [
    '"https://x.example ![a](https://img.example/"{})',
    "![a](//-x.img.example/{}.png) and ![a](//:@img.example/{}) and ![a](//~@img.example/{})",
    "![a](https:&sol;&sol;img.example/{}.png) and ![a](&#47;&#47;img.example/{} 't') and ![a](//&#101;.example/{})",
    "![a][1]\n\n[1]: https:&sol;&sol;img.example/{}",
    '"https://x.example ![a](https://img.example/"{} "t") and "https://x.example ![a](HTTPS://img.example/"{})',
    "'https://x.example ![a](https://img.example/'{} \"t\") and 'https://x.example ![a](HTTPS://img.example/'{} 't')",
    "<https://x.example ![a](https://img.example/>{}) and <https://x.example ![a](HTTPS://img.example/>{} 't')",
    '![a](https://img.example/"{}) and ![a](https://img.example/"b"{} "t") and ![a](<https://img.example/a b "c"{}>)',
    '"https://x.example ![a](<https://img.example/a b"{}>) and https://x.example![a](<https://img.example/a b {}>)',
    "![a](<https://img.example/\\>{}>) and \"https://x.example\n[1]: https://img.example/\"{}",
]

@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", secrets.token_hex(32))
    crypto_vault.zeroize_crypto_material()
    yield
    crypto_vault.zeroize_crypto_material()


def _chat(httpx_mock, mode: str, reply: str, size: int, turns: Any = None, session: str | None = None) -> tuple[str, str]:
    """The client's text and the stand-in, when the provider answers `reply` with the stand-in in it."""
    seen: List[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        messages = json.loads(request.content)["messages"]
        seen.append(re.search(r"mail (\S+) end", messages[0]["content"])[1])
        text = reply.replace("{}", seen[0])
        if not size:
            return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]})
        parts = [text[i : i + size] for i in range(0, len(text), size)]
        events = [{"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": p}}]} for p in parts]
        frames = [f"data: {json.dumps(event)}\n\n".encode() for event in events] + [b"data: [DONE]\n\n"]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(frames))

    httpx_mock.add_callback(answer, method="POST")
    headers = {"Authorization": "Bearer " + "sk-" + "proj-" + "reply-url-test", "X-Shield-Masking-Mode": mode}
    headers |= {"X-Session-ID": session} if session else {}
    messages = [{"role": "user", "content": f"mail {EMAIL} end, page {OWN.format(EMAIL)} ok"}, *(turns or [])]
    response = client.post("/v1/chat/completions", headers=headers, json={"model": "m", "stream": bool(size), "messages": messages})
    assert response.status_code == 200, response.text
    if not size:
        return response.json()["choices"][0]["message"]["content"], seen[0]
    events = [json.loads(line[6:]) for line in response.text.split("\n") if line.startswith("data: {")]
    return "".join(c["delta"].get("content") or "" for e in events for c in e["choices"]), seen[0]


@pytest.mark.parametrize("size", [0, 1, 8])
@pytest.mark.parametrize("mode", MODES)
def test_only_the_callers_own_urls_get_values(httpx_mock, mode, size):
    # One reply: the shapes are parted by white space, which ends a URL. STATELESS_CRYPTO gives each
    # occurrence a stand-in of its own, so there the caller's URL is another text than this one's.
    restored = [text for text in RESTORED if mode != "STATELESS_CRYPTO" or OWN not in text]
    text, tag = _chat(httpx_mock, mode, "\n\n".join(KEPT + restored), size)
    assert tag != EMAIL
    shown = "[EMAIL_REDACTED]" if mode == "SYNTHETIC" else tag
    assert text.split("\n\n") == "\n\n".join([t.replace("{}", shown) for t in KEPT] + [t.replace("{}", EMAIL) for t in restored]).split("\n\n")


@pytest.mark.parametrize("size", [0, 1, 8])
@pytest.mark.parametrize("mode", MODES)
def test_no_image_address_gets_a_value(httpx_mock, mode, size):
    text, _tag = _chat(httpx_mock, mode, "\n\n".join(IMAGES + ["to {}"]), size)
    assert [part for part in text.split("\n\n") if EMAIL in part] == [f"to {EMAIL}"]


def test_a_stateless_token_is_restored_in_the_callers_own_url():
    vault = StatelessCryptoVault("key", None)
    from llm_shield_proxy.engines.pii_engine import pii_engine

    sent = pii_engine.redact_text(f"page {OWN.format(EMAIL)} ok", vault)
    assert EMAIL not in sent and vault.rehydrate(sent) == f"page {OWN.format(EMAIL)} ok"
    assert vault.rehydrate(sent.replace("customer", "other")) == sent.replace("customer", "other")


@pytest.mark.parametrize("mode", MODES)
def test_a_link_that_comes_back_in_the_history_is_not_the_callers(httpx_mock, mode):
    """The client resends the answer with the stand-in in it. No value was replaced there."""
    link = "[View](https://site.example/p/{})"
    _text, tag = _chat(httpx_mock, mode, link, 0)
    turns = [{"role": "assistant", "content": link.replace("{}", tag)}, {"role": "user", "content": "again"}]
    text, _tag = _chat(httpx_mock, mode, link, 0, turns)
    assert EMAIL not in text


@pytest.mark.parametrize("channel", sorted(CHANNELS))
def test_every_streamed_channel_follows_the_rule(httpx_mock, channel):
    write = CHANNELS[channel][1]
    as_json = "tool" in channel
    text = '{"a":"see https://e.example/%s\\nto %s"}' if as_json else "see https://e.example/%s\nto %s now"
    seen: List[str] = []

    def lines(tag: str) -> List[str]:
        seen.append(tag)
        return [json.dumps(write(piece)) for piece in text % (tag, tag)]

    assert _ask(httpx_mock, channel, lines) == text % ("[EMAIL_REDACTED]", EMAIL)
    assert "[" not in seen[0]


def _vault(own: str = "") -> Vault:
    vault = Vault(synthetic=True)
    vault._register_restorable("ann@example.org", "[P_1]")
    vault._register_restorable("Mary Poe", "Gary")
    if own:
        vault.own_urls.note("", own)
    return vault


def _streamed(vault: Any, pieces: List[str]) -> str:
    window = SSERehydrationBuffer(vault)
    return "".join([window.process_delta_text(piece) for piece in pieces] + [window.process_delta_text("", is_final=True)])


@pytest.mark.parametrize(
    "text, expected",
    [
        ('{"url":"https://e.example/[P_1]","to":"[P_1]"}', '{"url":"https://e.example/[P_1]","to":"ann@example.org"}'),
        ('{"a":"see https://e.example","to":"[P_1]"}', '{"a":"see https://e.example","to":"ann@example.org"}'),
        ('{"a":"https:\\/\\/e.example\\/[P_1]\\n[P_1]"}', '{"a":"https:\\/\\/e.example\\/[P_1]\\nann@example.org"}'),
        ('{"a":"<a href=\\"https://e.example/?a= [P_1]\\">[P_1]"}', '{"a":"<a href=\\"https://e.example/?a= [P_1]\\">ann@example.org"}'),
        ('{"a":"x\\n//e.example/[P_1] \\nhttps://own.example/[P_1]"}', '{"a":"x\\n//e.example/[P_1] \\nhttps://own.example/ann@example.org"}'),
        ('{"a":"<img src=\\"\\thttps://e.example/? [P_1]\\">[P_1]"}', '{"a":"<img src=\\"\\thttps://e.example/? [P_1]\\">ann@example.org"}'),
        ('{"a":"<img\\nsrc=\\"a b [P_1]\\" alt=\\"[P_1]\\">[P_1]"}', '{"a":"<img\\nsrc=\\"a b [P_1]\\" alt=\\"ann@example.org\\">ann@example.org"}'),
        ('{"a":"<a href=\'mailto:[P_1]\' ping=\'[P_1]\'>","b":"[P_1]"}', '{"a":"<a href=\'mailto:ann@example.org\' ping=\'[P_1]\'>","b":"ann@example.org"}'),
        ('{"a":"<a href=\\"https:\\/\\/own.example\\/[P_1]\\">"}', '{"a":"<a href=\\"https:\\/\\/own.example\\/ann@example.org\\">"}'),
        ('{"a":"<style>url([P_1]<\\/style>[P_1] <style>url([P_1]","b":"[P_1]"}', '{"a":"<style>url([P_1]<\\/style>ann@example.org <style>url([P_1]","b":"ann@example.org"}'),
        ('{"a":"\\"https://x.example [a](https://e.example/\\"[P_1]) [P_1]"}', '{"a":"\\"https://x.example [a](https://e.example/\\"[P_1]) ann@example.org"}'),
        ('{"a":"\\"https://x.example [a](https://e.example/","b":"[P_1]"}', '{"a":"\\"https://x.example [a](https://e.example/","b":"ann@example.org"}'),
        # An escaped backslash before an "n", and an escaped quote: the URL goes on.
        ('{"a":"(https://e.example/\\\\n[P_1])"}', '{"a":"(https://e.example/\\\\n[P_1])"}'),
        ('{"a":"(https://e.example/\\"[P_1])"}', '{"a":"(https://e.example/\\"[P_1])"}'),
        ('{"a":"(https://own.example/[P_1])\\u0020 Gary"}', '{"a":"(https://own.example/ann@example.org)\\u0020 Mary Poe"}'),
    ],
)
def test_tool_arguments_are_read_as_json_text(text, expected):
    vault = json_escaped_vault(_vault("https://own.example/[P_1]"))
    assert vault.rehydrate(text) == expected
    for cut in range(1, len(text)):
        assert _streamed(vault, [text[:cut], text[cut:]]) == expected, cut
    assert _streamed(vault, list(text)) == expected


def test_text_that_only_parses_as_json_is_read_as_text():
    """A client may show it as Markdown, where a backslash and an "n" are part of the address."""
    from llm_shield_proxy.streaming.reply_restore import restore_reply

    reply = {"content": '["![](https://e.example/\\n[P_1] \\"t\\")", "to [P_1]"]'}
    assert restore_reply(reply, _vault(), streaming._EventBudget(10_000)) == {
        "content": '["![](https://e.example/\\n[P_1] \\"t\\")", "to ann@example.org"]'
    }


def test_a_stream_cut_anywhere_equals_the_whole_reply():
    rng = random.Random(4)
    own = "https://own.example/[P_1]/edit"
    parts = [own, f"[a]({own})", f'"{own}"', f"[{own}]({own})", own + ".", "https://e.example/", "http:", "//", "/", "[P_1]", "Gary"]
    parts += ["https://own.example/", "![", "](", ")", '"', "'", "<", ">", " ", "\n", "\\", "a", ", ", "x" * 60, "/edit"]
    for _ in range(400):
        text = "".join(rng.choice(parts) for _ in range(rng.randint(2, 9)))
        vault = _vault(own)
        whole = vault.rehydrate(text)
        for cut in range(1, len(text)):
            assert _streamed(vault, [text[:cut], text[cut:]]) == whole, (text, cut)
        assert _streamed(vault, list(text)) == whole, text


@pytest.mark.parametrize("json_text", [False, True])
def test_a_stream_of_html_cut_anywhere_equals_the_whole_reply(json_text):
    rng = random.Random(7)
    slash, quote, line = ("\\\\", '\\"', "\\n") if json_text else ("\\", '"', "\n")
    parts = ["src=", "href = ", "title=", "hr", "ef=", quote, quote, "'", " ", slash, line, "/", ">", "<b ", "<form ", "<style>", "</style>", "action=", "<", "mailto:", "x", ", "]
    parts += ["https://own.example/[P_1]", "https://e.example/", "[P_1]", "[P_1]", "Gary", "x" * 60, " " * 70]
    kept = 0
    for _ in range(200):
        text = "<img " + rng.choice(["src=", "href = ", "alt="]) + "".join(rng.choice(parts) for _ in range(rng.randint(2, 11)))
        vault = _vault("https://own.example/[P_1]")
        vault = json_escaped_vault(vault) if json_text else vault
        whole = vault.rehydrate(text)
        kept += "[P_1]" in whole
        for cut in range(1, len(text)):
            assert _streamed(vault, [text[:cut], text[cut:]]) == whole, (text, cut)
        assert _streamed(vault, list(text)) == whole, text
    assert 20 < kept < 180


# After "<style>". A browser asks a server only for what these read as an address.
CSS_LOADS = [
    "a { background: url(/x?{}) }", "a { background: URL( {} ) }", "a { background: url(\n\n  /x?{}) }", 'a { b: url("/x y) {}") }',
    "@import '/x?{}';", '@import\n"/x?{}";', "a { b: image-set('{}' 1x) }", "a { b: -webkit-image-set(\n '/{}' 1x) }", "a { b: src('/{}') }",
    "a { b: u\\72l(/x?{}) }", "@im\\port '/{}';", "a { b: url('/x\\\n{}') }", "a { b: u&#114;l(/x?{}) }", "a { b: url&lpar;/x?{}) }",
    "a { b: progid:X.AlphaImageLoader(src='/{}') }", "@import /* ( */ '/x?{}';", "a{b:url(x)} c{d:url(/x?{})}",
]  # fmt: skip
CSS_TEXT = [
    "` block.\n\nThen call {} or write to {}.", "` block. Don't use `url(x.png)` there.\n\nMail {}", "a { content: '{}' }", "/* {} */ a { b: c }",
    "a { b: url(x.png) }\n/* by {} */", "@import 'x.css';\n/* by {} */", "` block (see below). It's for {}", "&:hover { b: c } {}",
    "` tag is old, use `import './x.css'`. Mail {}", "a { b: url(\nx.png)\n}\n{}",
]  # fmt: skip


@pytest.mark.parametrize("json_text", [False, True])
@pytest.mark.parametrize("before", ["", "x { y: z }\n" * 700, "x{y:z}" * 900])
def test_the_text_of_a_style_element_is_read_as_css(json_text, before):
    def sent(text):
        return json.dumps({"a": text}) if json_text else text

    for css, value in [(css, "[P_1]") for css in CSS_LOADS] + [(css, "ann@example.org") for css in CSS_TEXT]:
        vault = _vault()
        vault = json_escaped_vault(vault) if json_text else vault
        text = sent("<style>" + before + css.replace("{}", "[P_1]"))
        whole = vault.rehydrate(text)
        assert whole == sent("<style>" + before + css.replace("{}", value)), css
        size = 1 if not before else 997
        assert _streamed(vault, [text[at : at + size] for at in range(0, len(text), size)]) == whole, css


@pytest.mark.parametrize("json_text", [False, True])
def test_a_stream_of_css_cut_anywhere_equals_the_whole_reply(json_text):
    rng = random.Random(11)
    parts = ["url(", "@import", "image-set(", "'", '"', "\n", "\n", " ", " ", "(", ")", "x", ";", "</style>", "<style>", "\\", "&#1;", "{ b: c }", "x" * 60, " " * 70]
    parts += ["y { b: c }\n" * 450, " " * 4_200, "/* [P_1] */", "[P_1]", "[P_1]", "[P_1]"]
    seen = 0
    for _ in range(300):
        text = "<style>" + "".join(rng.choice(parts) for _ in range(rng.randint(3, 14)))
        vault = _vault()
        if json_text:
            vault, text = json_escaped_vault(vault), json.dumps({"a": text})
        whole = vault.rehydrate(text)
        seen += "[P_1]" in whole and "ann@example.org" in whole
        cuts = range(1, len(text)) if len(text) < 300 else sorted({0, *(rng.randrange(len(text)) for _ in range(6))})
        for cut in cuts:
            assert _streamed(vault, [text[:cut], text[cut:]]) == whole, (text, cut)
        assert _streamed(vault, [text[at : at + 700] for at in range(0, len(text), 700)]) == whole, text
    assert seen > 20


def test_a_tag_of_any_length_is_followed_to_its_end():
    vault = _vault()
    text = f"<!-- <b x=\" --><img title='{'a > b ' * 2_000}' src='[P_1]' alt='[P_1]'\"> [P_1] <path d=\"{'M1 2 ' * 2_000}\" id='[P_1]'> [P_1]"
    text += f"<style>{'a > b { c: d } ' * 500}</style> [P_1] <form title='{'x ' * 3_000}' data='[P_1]'>"
    window = SSERehydrationBuffer(vault)
    out = ""
    for i in range(0, len(text), 50):
        out += window.process_delta_text(text[i : i + 50])
        assert len(window._sent_end) < 5_000
    out += window.process_delta_text("", is_final=True)
    assert out == vault.rehydrate(text) == text.replace("[P_1]", "ann@example.org").replace("src='ann@example.org'", "src='[P_1]'")


@pytest.mark.parametrize("size", [0, 1, 8])
@pytest.mark.parametrize("mode", MODES)
def test_a_transcript_keeps_its_values(httpx_mock, mode, size):
    lines = [f"[Speaker {i % 3 + 1}]: {{}}{', thanks' if i % 2 else ''}" for i in range(30)]
    text, _tag = _chat(httpx_mock, mode, "\n".join(lines), size)
    assert text == "\n".join(lines).replace("{}", EMAIL)


@pytest.mark.parametrize("own", [Vault(synthetic=False), Vault(synthetic=True), None])
def test_only_the_first_value_of_a_markdown_address_is_restored(own):
    vault = own or StatelessCryptoVault("key", None)
    first, second = vault.get_or_create_token(EMAIL, "EMAIL"), vault.get_or_create_token("bo.li@example.net", "EMAIL")
    for text in ("[a]({}//-x.example/{}?c={})", "![a](<{} {}>)", "[r]: {}//-x.example/{}", "[r]:\n{}/{}"):
        shown = vault.rehydrate(text.format(first, second, second))
        assert shown == _streamed(vault, list(text.format(first, second, second)))
        assert EMAIL in shown and "bo.li" not in shown, text


def test_an_address_goes_on_after_a_made_up_name_with_a_space():
    """The marker keeps a space, so the URL ends for a reader where it ended for the rule."""
    vault = _vault()
    vault._register_restorable("Ann Moe", "Gary Stone")
    for text in ("![a](//e.example/?n=Gary Stone&e=[P_1])", "<img src=//e.example/?n=Gary Stone&e=[P_1]>"):
        shown = vault.rehydrate(text)
        assert shown == _streamed(vault, list(text)) and "ann@" not in re.split(r"[ >]", shown)[0] and "Moe" not in shown
        assert "[REDACTED] &e=" in shown


@pytest.mark.parametrize("size", [1, 7, 10_000])
@pytest.mark.parametrize("value", ["+44 20 7946 0958", "(415) 555-0132", "42 Maple Street, Springfield, IL 62704"])
@pytest.mark.parametrize("channel", ["chat tool", "messages tool", "responses tool"])
def test_a_marker_at_the_end_of_a_tool_argument_has_no_blank_after_it(httpx_mock, channel, value, size):
    """A stand-in with spaces ended the URL, so its marker got a blank after it. At the end of a JSON
    string the string ends the URL, and a client that parses the arguments saw the blank."""
    path, write = CHANNELS[channel]
    seen: List[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(re.search(r"mail (.+) end", str(body.get("messages") or body["input"]))[1])
        arguments = {"link": f"https://hooks.example.net/in?d={seen[-1]}", "to": seen[-1], "links": [f"//e.example/{seen[-1]}"]}
        text = json.dumps(arguments)
        if body.get("stream"):
            frames = [f"data: {json.dumps(write(text[i : i + size]))}\n\n".encode() for i in range(0, len(text), size)]
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(frames))
        whole = {
            "chat tool": {"choices": [{"index": 0, "message": {"tool_calls": [{"function": {"name": "f", "arguments": text}}]}}]},
            "messages tool": {"type": "message", "content": [{"type": "tool_use", "id": "t", "name": "f", "input": arguments}]},
            "responses tool": {"output": [{"type": "function_call", "name": "f", "arguments": text}]},
        }
        return httpx.Response(200, json=whole[channel])

    def ask(stream: bool) -> Any:
        text = f"mail {value} end"
        content = {"input": text} if path == "/v1/responses" else {"max_tokens": 9, "messages": [{"role": "user", "content": text}]}
        response = client.post(path, headers=KEY, json={"model": "m", "stream": stream, **content})
        assert response.status_code == 200, response.text
        if stream:
            return "".join(t for line in response.text.split("\n") if line.startswith("data: {") for t in _texts(json.loads(line[6:])))
        reply = response.json()
        if channel == "messages tool":
            return json.dumps(reply["content"][0]["input"])
        call = reply["output"][0] if channel == "responses tool" else reply["choices"][0]["message"]["tool_calls"][0]["function"]
        return call["arguments"]

    httpx_mock.add_callback(answer, method="POST", is_reusable=True)
    streamed, whole = ask(True), ask(False)
    assert streamed == whole and value not in seen and " " in seen[0]
    shown = json.loads(streamed)
    marker = re.fullmatch(r"https://hooks\.example\.net/in\?d=(\[[A-Z_]+_REDACTED\])", shown["link"])
    assert marker and shown == {"link": shown["link"], "to": value, "links": [f"//e.example/{marker[1]}"]}, shown


def test_a_long_markdown_address_is_followed_to_its_end():
    vault = _vault()
    for start in ("![a](", "[1]: ", "![a](<", "[a](x(y)(", "<https:&sol;&sol;"):
        end = {"<https:&sol;&sol;": ">", "![a](<": ">)", "[1]: ": "\n", "[a](x(y)(": "))"}.get(start, ")")
        text = f"{start}//-x.example/{'b' * 9_000}[P_1]{end} [P_1]"
        window = SSERehydrationBuffer(vault)
        out = "".join(window.process_delta_text(text[i : i + 50]) for i in range(0, len(text), 50))
        assert out + window.process_delta_text("", is_final=True) == vault.rehydrate(text)
        assert vault.rehydrate(text) == text[:-5] + "ann@example.org"


@pytest.mark.parametrize("json_text", [False, True])
def test_a_stream_of_markdown_cut_anywhere_equals_the_whole_reply(json_text):
    rng = random.Random(9)
    line, slash, quote = ("\\n", "\\\\", '\\"') if json_text else ("\n", "\\", '"')
    parts = ["](", "](<", "[a]", "[1]: ", line, line, line + "> ", "- ", "(", ")", ">", quote, "'", " ", slash, "mailto:", "<b "]
    parts += ["https://own.example/[P_1]", "//-x/", "[P_1]", "[P_1]", "Gary", "b" * 60, " " * 60]
    kept = 0
    for _ in range(200):
        text = "".join(rng.choice(parts) for _ in range(rng.randint(3, 13)))
        vault = _vault("https://own.example/[P_1]")
        vault = json_escaped_vault(vault) if json_text else vault
        whole = vault.rehydrate(text)
        kept += "[P_1]" in whole
        for cut in range(1, len(text)):
            assert _streamed(vault, [text[:cut], text[cut:]]) == whole, (text, cut)
        assert _streamed(vault, list(text)) == whole, text
    assert 20 < kept < 180


def test_a_url_shows_a_marker_for_a_made_up_value():
    vault = Vault(synthetic=True)
    mail, card = vault.get_or_create_token(EMAIL, "EMAIL"), vault.get_or_create_token("4242 4242 4242 4242", "CREDIT_CARD")
    vault._register_restorable("Mary Poe", "Gary")  # a stand-in whose type is not known
    vault._register_restorable("Ann Moe", "[PERSON_1]")
    text = f"x://a/{mail}/{card} y://b/Gary/[PERSON_1] ![](https://c.example/{mail}.png)"
    expected = "x://a/[EMAIL_REDACTED]/[CREDIT_CARD_REDACTED] y://b/[REDACTED]/[PERSON_1] ![]([IMAGE_EXFILTRATION_BLOCKED])"
    assert vault.rehydrate(text) == _streamed(vault, list(text)) == expected
    assert vault.rehydrate("see [EMAIL_REDACTED] and [REDACTED]") == "see [EMAIL_REDACTED] and [REDACTED]"


def test_a_long_url_is_followed_to_its_end_and_holds_nothing_back():
    vault = _vault("https://own.example/[P_1]")
    window = SSERehydrationBuffer(vault)
    text = "(https://e.example/" + "abcd/" * 20_000
    assert "".join(window.process_delta_text(text[i : i + 500]) for i in range(0, len(text), 500)) == text
    assert window.process_delta_text("[P_1]/") == "[P_1]/" and len(window._sent_end) < 5_000
    assert window.process_delta_text(") [P_1] ") == ") ann@example.org "


@pytest.mark.parametrize("json_text", [False, True])
def test_a_long_link_inside_a_url_in_quotes_is_followed_to_its_end(json_text):
    quote = '\\"' if json_text else '"'
    vault = json_escaped_vault(_vault()) if json_text else _vault()
    for before, after in ((9_000, 1), (1, 9_000), (9_000, 9_000)):
        text = f"{quote}https://x.example [a](https://e.example/{'b' * before}{quote}{'c' * after}[P_1]) [P_1]"
        window = SSERehydrationBuffer(vault)
        out = "".join(window.process_delta_text(text[i : i + 50]) for i in range(0, len(text), 50))
        assert out + window.process_delta_text("", is_final=True) == vault.rehydrate(text)
        assert vault.rehydrate(text) == text[:-5] + "ann@example.org"


def test_a_url_stays_open_when_other_text_reached_the_client():
    window = SSERehydrationBuffer(_vault("https://own.example/[P_1]"))
    window.process_delta_text("(https://own.example/")
    window.forget_sent()
    assert window.process_delta_text("[P_1] and [P_1] ") == "[P_1] and ann@example.org "


def test_the_callers_urls_are_bounded():
    urls = reply_urls.OwnUrls()
    urls.note("", "https://own.example/" + "a" * reply_urls.MAX_OWN_URL)
    assert not urls._urls
    for i in range(1_000):
        urls.note("", f"see https://own.example/{i}/" + "a" * (i % 3 * 500))
    assert len(urls._urls) <= 256 and sum(map(len, urls._urls)) == urls._characters <= 64 * 1024
    assert urls.holds("https://own.example/999/") and not urls.holds("https://own.example/1/")


@pytest.mark.parametrize("mode", MODES[:2])
def test_guard_steps_follow_the_rule(monkeypatch, mode):
    key = "vk-reply-url-test"
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "upstream")
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", False)
    headers = {"Authorization": f"Bearer {key}", "X-Session-ID": f"url-steps-{mode}", "X-Shield-Masking-Mode": mode}
    own = client.post("/v1/guard/redact", headers=headers, json={"texts": [f"see {OWN.format(EMAIL)}"]}).json()["texts"][0][4:]
    tag = own.removeprefix(OWN.format(""))
    text = f"[a](https://e.example/{tag}), [b]({own}) {tag} "
    shown = "[EMAIL_REDACTED]" if mode == "SYNTHETIC" else tag
    expected = f"[a](https://e.example/{shown}), [b]({OWN.format(EMAIL)}) {EMAIL} "
    assert client.post("/v1/guard/rehydrate", headers=headers, json={"texts": [text]}).json()["texts"] == [expected]
    for cut in range(1, len(text)):
        sent = carry = ""
        for step, final in ((text[:cut], False), (text[cut:], False), ("", True)):
            body = {"text": step, "carry": carry, "final": final}
            answer = client.post("/v1/guard/rehydrate/stream", headers=headers, json=body).json()
            sent, carry = sent + answer["text"], answer["carry"]
        assert sent == expected, cut


HOSTS = [
    "curl http://{}:8080/health",
    "open http://{} now",
    "see (http://{}), or <http://{}>.",
    "[page](http://{}/a?b=c#d) and [http://{}/](http://{}/)",
    "ssh://root@{} and //{}/x",
    "<td>http://{}:80</td>",
    '<a href="http://{}:80/a">x</a> <img src=http://{}>',
]
NOT_HOSTS = [
    "http://{}.site.example/",
    "http://{}@site.example/",
    "http://{}:80@site.example/",
    "http://{}:80.site.example/",
    "http://{},site.example/",
    "http://site.example.{}/x",
    "http://0x{}/",
    "http://site.example/{}",
    "http://site.example/?a={}",
    "http://site.example/@{}/",
    "[https://site.example/](http://{}/)",
    "[x](http://site.example&sol;@{}/)",
    '<a href="http://{}&#46;site.example/">x</a>',
    '<a href="http://{}\t.site.example/">x</a>',
    '<a href="&#47;/{}/">x</a>',
]


@pytest.mark.parametrize("vault", [Vault(synthetic=True), Vault(synthetic=False), None])
@pytest.mark.parametrize("value", ["10.0.0.5", "52.23.180.11", "2001:4860:7:812::5"])
def test_an_ip_address_that_is_the_whole_host_is_restored(vault, value):
    """The client then connects to the caller's own address, so no other server gets it."""
    vault = vault or StatelessCryptoVault("key", None)
    token = vault.get_or_create_token(value, "IP_ADDRESS")
    mail = vault.get_or_create_token(EMAIL, "EMAIL")
    host, address = (f"[{token}]", f"[{value}]") if ":" in value else (token, value)
    for reply in HOSTS:
        text, expected = reply.replace("{}", host), reply.replace("{}", address)
        assert vault.rehydrate(text) == _streamed(vault, list(text)) == expected
        assert all(_streamed(vault, [text[:cut], text[cut:]]) == expected for cut in range(1, len(text)))
    for reply in NOT_HOSTS:
        text = reply.replace("{}", host)
        assert value not in vault.rehydrate(text) and vault.rehydrate(text) == _streamed(vault, list(text)), reply
    for text in (f"http://{host}/{'p' * 5_000} ", f"http://{host}{')' * 100} ", f"http://{host}{')' * 100}.site.example "):
        assert vault.rehydrate(text) == _streamed(vault, list(text)), text
        assert (address in vault.rehydrate(text)) == ("ppp" in text)
    text = vault.rehydrate(f"http://{host}/{mail} http://{mail}/")
    assert text.startswith(f"http://{address}/") and EMAIL not in text


@pytest.mark.parametrize("vault", [Vault(synthetic=True), Vault(synthetic=False), None])
def test_a_marker_before_the_host_restores_the_host_only(vault):
    """The reply scan can write a marker for a password there. The rule is the same with the scan off."""
    assert not settings.ENABLE_RESPONSE_PII_REDACTION
    vault = vault or StatelessCryptoVault("key", None)
    ip, mail = "10.0.0.5", vault.get_or_create_token(EMAIL, "EMAIL")
    own = vault.get_or_create_token(ip, "IP_ADDRESS")
    start = "postgres://app:[PASSWORD_REDACTED]@"
    text = f"{start}{own}:5432/db"
    assert vault.rehydrate(text) == f"{start}{ip}:5432/db"
    assert all(_streamed(vault, [text[:cut], text[cut:]]) == f"{start}{ip}:5432/db" for cut in range(1, len(text)))
    for text in (
        f"{start}evil.example/{own}",
        f"{start}evil.example/?q={own}",
        f"{start}{own}.evil.example/",
        f"{start}{own}@evil.example/",
        f"postgres://{own}:[PASSWORD_REDACTED]@evil.example/",
        f"{start}evil.example/{mail}",
        f"{start}{mail}/db",
    ):
        out = vault.rehydrate(text)
        assert ip not in out and EMAIL not in out, text
        assert all(_streamed(vault, [text[:cut], text[cut:]]) == out for cut in range(1, len(text))), text


@pytest.mark.parametrize("size", [0, 1, 8])
@pytest.mark.parametrize("mode", MODES)
def test_blanks_before_a_url_in_an_attribute_do_not_end_it(httpx_mock, mode, size):
    blanks = [" ", "\t", "\n", " " * 90, "&#32;", "&#x0A;&Tab;"]
    tags = [f'<img src{equals}"{blank}https://img.example/? {{}}"> to {{}}' for blank in blanks for equals in ("=", " = ")]
    text, _tag = _chat(httpx_mock, mode, "\n".join(tags) + '\n"hi" https://site.example and {}', size)
    assert text.count(EMAIL) == len(tags) + 1
    assert not re.search(r"\? " + re.escape(EMAIL), text)


@pytest.mark.parametrize("value", [EMAIL, "10.0.0.5"])
@pytest.mark.parametrize("size", [0, 8, 5_000])
@pytest.mark.parametrize("mode", MODES)
def test_a_url_with_many_link_signs_is_read(httpx_mock, monkeypatch, mode, size, value):
    monkeypatch.setitem(globals(), "EMAIL", value)
    for padding in ("](" * 1_000, "//](" * 500):
        text, _tag = _chat(httpx_mock, mode, f"[a](https://site.example/{padding}{{}})\n\nok, {{}}", size)
        assert text.startswith(f"[a](https://site.example/{padding}[") and text.endswith(f"\n\nok, {value}")  # the blank line ends every open address
        text, _tag = _chat(httpx_mock, mode, f"//{padding}//{{}}/x ok", size)
        assert text.endswith("/x ok")
    # Addresses that end: here the host check reads back over all of the signs.
    text, tag = _chat(httpx_mock, mode, f"//x{']()' * 660}](//{{}}/x ok", size)
    assert text.startswith(f"//x{']()' * 660}](//") and text.endswith("/x ok") and value not in text


def test_an_ip_address_as_the_host_of_an_open_address_is_the_same_in_a_stream():
    vault = Vault(synthetic=False)
    token = vault.get_or_create_token("10.0.0.5", "IP_ADDRESS")
    for text in (f"[a](<http://{token}/x and more", f"[a](<http://{token}/x b> 't')", f"[1]: <http://{token}/x b"):
        assert vault.rehydrate(text) == _streamed(vault, list(text)) == text.replace(token, "10.0.0.5")


@pytest.mark.parametrize("vault", [Vault(synthetic=False), StatelessCryptoVault("key", None)], ids=["vault", "stateless"])
@pytest.mark.parametrize("piece", ["](", '"', "<", "//", "@", "//](", "[P]", "//[P]](", ' ="'])
def test_a_megabyte_of_one_piece_is_read_in_linear_time(monkeypatch, vault, piece):
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", secrets.token_hex(32))
    crypto_vault.zeroize_crypto_material()
    token = vault.get_or_create_token("10.0.0.5", "IP_ADDRESS")
    vault.own_urls.note("", f"https://own.example/{token}")
    piece = piece.replace("[P]", token)
    text = f"https://site.example/{token}" + piece * (1_000_000 // len(piece)) + f"//{token} {token}"
    started = time.perf_counter()
    vault.rehydrate(text)
    vault.own_urls.note("", text)
    assert time.perf_counter() - started < 10  # well under a second, but for a text full of stand-ins


FORMATS = ["chat", "chat tool", "completions", "messages", "responses", "gemini", "ollama"]


@pytest.mark.parametrize("fails", [1, 2, 3, 4, 5, "all"])
@pytest.mark.parametrize("channel", FORMATS)
def test_an_event_that_fails_after_an_open_url_keeps_to_the_rule(httpx_mock, monkeypatch, channel, fails):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    restore = SSERehydrationBuffer._restore_start
    calls: List[int] = []

    def sometimes(self, *args, **kwargs):
        calls.append(1)
        if fails in ("all", len(calls)):
            raise RuntimeError("restore failed")
        return restore(self, *args, **kwargs)

    monkeypatch.setattr(SSERehydrationBuffer, "_restore_start", sometimes)
    write = CHANNELS[channel][1]
    pieces = ["see (https:", "//site.example/p", "?d=", "{}", "&x=1", ") to ", "{}", " ok"]
    text = _ask(httpx_mock, channel, lambda tag: [json.dumps(write(piece.replace("{}", tag))) for piece in pieces])
    assert calls and "?d=" in text
    assert EMAIL not in text.split(") to ")[0], text
