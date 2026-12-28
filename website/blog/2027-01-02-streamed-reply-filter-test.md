---
slug: streamed-reply-filter-test
title: "Test a redaction filter on streamed LLM replies"
description: A short Python test that cuts the same text at every position, feeds it to your filter, and fails if any cut changes the result.
authors: [ninad]
tags: [testing]
date: 2027-01-02
---

At the end of this article you have a test of about ten lines for a filter that removes personal data
from model replies. It feeds the filter the same text, cut at every possible position. It fails if any
cut changes the result.

{/* truncate */}

You need it if your application streams replies. A streamed reply arrives in pieces, and you do not
choose where the cuts are. An email address can arrive as `ana.ruiz@ex` and then `ample.com`. A filter
that looks at each piece alone sees no address in either half, so both halves reach the user.

A test on the whole text does not show this, because the filter is right about the whole text.

## 1. Start with a filter that fails

This small filter replaces email addresses. `redact` works on a whole text. `redact_stream` applies it
to each piece:

```python title="mail_filter.py"
import re

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def redact(text):
    return EMAIL.sub("[EMAIL]", text)


def redact_stream(pieces):
    for piece in pieces:
        yield redact(piece)
```

## 2. Write the test

The rule is short: **however you cut the text, the joined output must equal the output for the whole
text.** The Python package `chunk-invariance` checks that rule:

```bash
pip install chunk-invariance pytest
```

```python title="test_mail_filter.py"
from chunk_invariance import assert_chunk_invariant
from mail_filter import redact, redact_stream

TEXT = "Write to ana.ruiz@example.com, or to sam@example.org"


def test_filter_changes_the_text():
    assert redact(TEXT) == "Write to [EMAIL], or to [EMAIL]"


def test_same_result_for_every_cut():
    assert_chunk_invariant(redact_stream, redact, TEXT)
```

The first test matters too. If the filter does not recognise your sample at all, the second test
passes and proves nothing.

The sample has two addresses on purpose. The first ends in the middle of the text. The second ends with
the text, which shows whether the filter handles the last piece.

Run `python -m pytest`. The first test passes and the second fails. This is the end of the message, from
version 0.3.0 of the package:

```text
stream filter is not chunk-invariant
  input:    'Write to ana.ruiz@example.com, or to sam@example.org'
  split:    ['Write to a', 'na.ruiz@example.com, or to sam@example.org'] (cut at 10)
  whole:    'Write to [EMAIL], or to [EMAIL]'
  streamed: 'Write to a[EMAIL], or to [EMAIL]'
  split #11 in the order tried; the whole input and single cuts run first
```

The test stops at the first cut that fails. Here only one letter got through. To count all the cuts that
fail, write the loop yourself. This also works if you do not want the package:

```python title="count_cuts.py"
from mail_filter import redact, redact_stream
from test_mail_filter import TEXT

failed = 0
for cut in range(1, len(TEXT)):
    pieces = [TEXT[:cut], TEXT[cut:]]
    if "".join(redact_stream(pieces)) != redact(TEXT):
        failed += 1
print(failed, "of", len(TEXT) - 1, "cuts change the result")
print(list(redact_stream([TEXT[:20], TEXT[20:]])))
```

```text
33 of 51 cuts change the result
['Write to ana.ruiz@ex', 'ample.com, or to [EMAIL]']
```

The last line shows the whole first address getting through in two pieces.

## 3. Keep the unfinished tail back

A piece can end in the middle of an address. So the filter must not send that end until it knows more.

An address, as this pattern defines it, contains only letters, digits and the characters `_ . + - @`.
A space or a comma always ends it. So everything up to the last such character is safe to filter and
send. The rest is the tail, and it waits for the next piece. Replace `mail_filter.py` with this:

```python title="mail_filter.py"
import re

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# Greedy, so it runs up to the last character that no address can contain.
SAFE = re.compile(r".*[^\w.+@-]", re.DOTALL)


def redact(text):
    return EMAIL.sub("[EMAIL]", text)


def redact_stream(pieces):
    tail = ""
    for piece in pieces:
        tail += piece
        safe = SAFE.match(tail)
        if safe:
            yield redact(safe.group())
            tail = tail[safe.end():]
    yield redact(tail)
```

Now `python -m pytest` prints `2 passed`, and `count_cuts.py` prints:

```text
0 of 51 cuts change the result
['Write to ', '[EMAIL], or to ', '[EMAIL]']
```

The price is a small delay. The user sees each word when the next space or comma arrives.

## Two corrections that look right and fail

We ran the same test on both.

**A fixed number of characters.** This version keeps the last 8 characters back and joins them to the
next piece. An address can be longer than 8 characters, so its start has already gone:

```text
  split:    ['Write to ana.ruiz@', 'example.com, or to sam@example.org'] (cut at 18)
  streamed: 'Write to a[EMAIL], or to [EMAIL]'
```

**No last step.** This is the filter from step 3 without its last line. Nothing sends the tail when the
stream ends, so the reply loses its last word:

```text
  whole:    'Write to [EMAIL], or to [EMAIL]'
  streamed: 'Write to [EMAIL], or to '
```

Nothing leaked here, but the reply is wrong. The test compares the whole output, so it finds both.

## Use it on your own filter

- **Give it text, not raw events.** A provider wraps each piece of text in a small JSON message, called an
  event. Take the text out first, and pass only that to the filter.
- **Start clean for each reply.** A tail left over from one reply would end up in the next one, which may
  belong to another user.
- **Add one sample for each kind of data.** Use invented values. Put one of them at the very end.
- **Change the rule for the tail.** A phone number or a card number can contain spaces, so a space does not
  end it. For those, hold back from the first character that could start a match.
- **Decide on a limit.** A long text without a space stays in the tail until it ends. If you set a maximum
  length, test a text that reaches it.

By default the package tries more than one cut per text. It also cuts the text into many small pieces, as
a provider does when it sends a few characters at a time. For the sample above it tried 98 ways. If your
filter is an async generator, use `assert_chunk_invariant_async`.

The same package exists for JavaScript and TypeScript: `npm install chunk-invariance`.

## Limits

- **It tests the texts you give it.** It cannot say what your pattern misses. If `redact` does not find a
  value in the whole text, the stream version does not find it either, and the test passes.
- **It tests a function.** It does not see the network, the event parser or a gateway in front of
  your application. To check those, send invented data through the running system and look at what comes
  out.

If a proxy filters replies for you, check that the feature is on. In LLM-Shield-Proxy, the open-source
project behind this site and this package, it is off by default. The setting is
`ENABLE_RESPONSE_PII_REDACTION=true`. Names of people are not replaced by default. The
[limitations page](https://llmshieldproxy.com/docs/limitations) has the full list, and the
[chunk-invariance page](/docs/chunk-invariance) describes the package.

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented values only.
