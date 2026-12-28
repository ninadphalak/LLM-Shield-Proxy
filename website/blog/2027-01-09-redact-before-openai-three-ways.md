---
slug: redact-before-openai-three-ways
title: "Three ways to remove personal data before you call the OpenAI API"
description: Regular expressions, Presidio and a proxy for PII, run on the same text, with what each one catches and what your user sees in the reply.
authors: [ninad]
tags: [python]
date: 2027-01-09
---

At the end of this article you know which of three ways to remove personal data fits your Python
application: your own regular expressions, a detection library, or a proxy. You have code for each, and
you see what each one did to the same text.

{/* truncate */}

We make one of the three, the proxy. For many applications way 1 or way 2 is enough, and this article
says when.

This is the invented test text. It holds a name, an email address, a phone number, a card number and a
cloud key:

```text
Ana Ruiz (ana.ruiz@example.com, 415-555-0123) was charged twice on card 4111 1111 1111 1111. Her key is AKIAIOSFODNN7EXAMPLE.
```

We sent it with the OpenAI Python SDK 3.76.1 to a small local server in place of OpenAI. That server
saves what it receives and repeats it in its reply.

## First, decide what your user should see

Removing a value is half of the work. If you send `[EMAIL_1]`, the model writes `[EMAIL_1]` in its
answer. If nobody reads that answer, or the reader does not need the value, you are done.

If your user needs the real value, you must keep a list and swap it back. Ways 1 and 2 share this class
for that:

```python title="swap.py"
class Swap:
    def __init__(self):
        self.real = {}

    def hide(self, kind, value):
        for name, known in self.real.items():
            if known == value:
                return name
        name = f"[{kind}_{len(self.real) + 1}]"
        self.real[name] = value
        return name

    def restore(self, text):
        for name, value in self.real.items():
            text = text.replace(name, value)
        return text

    def restore_stream(self, pieces):
        held = ""
        for piece in pieces:
            held = self.restore(held + piece)
            cut = held.rfind("[")
            if cut == -1 or "]" in held[cut:]:
                cut = len(held)
            yield held[:cut]
            held = held[cut:]
        yield held
```

A streamed reply arrives in small pieces, and a placeholder can be split between two of them. In our
test, with pieces of four characters, `restore` on each piece alone found nothing, and the user saw
`[EMAIL_1]`. `restore_stream` waits for the closing bracket, and the user saw the real address.

Use one `Swap` for each conversation. If two users share one, a reply can show one of them the other's
values.

## Way 1: regular expressions

```python title="way1.py"
import re

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def is_card(text):
    digits = [int(c) for c in reversed(text) if c.isdigit()]
    return sum(d if i % 2 == 0 else sum(divmod(2 * d, 10)) for i, d in enumerate(digits)) % 10 == 0


def redact(text, swap):
    text = EMAIL.sub(lambda m: swap.hide("EMAIL", m[0]), text)
    return CARD.sub(lambda m: swap.hide("CARD", m[0]) if is_card(m[0]) else m[0], text)
```

The card rule also checks the check digit, so most order numbers of that length are left alone.

You call it like this. Way 2 is called the same way:

```python title="app.py"
from openai import OpenAI
from swap import Swap
from way1 import redact

text = input("Text: ")
swap = Swap()
reply = OpenAI().chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": redact(text, swap)}],
)
print(swap.restore(reply.choices[0].message.content))
```

**Where it stops working.** It finds only the shapes you wrote down. A name has no shape. Each new kind,
such as phone numbers from several countries, is another pattern to write and test. You must also call
`redact` on every path that reaches the model, including tool results and retrieved documents.

## Way 2: a detection library

[Presidio](https://presidio.dataprivacystack.org/) is a well-known open-source library for this. It
started at Microsoft and is now an
[independent community project](https://presidio.dataprivacystack.org/project_transition/). Its documentation says that it combines named entity
recognition, regular expressions, rules and checksums. It lists [many kinds of data](https://presidio.dataprivacystack.org/supported_entities/),
for several countries, and lets you add your own. It can also redact text in images.

```bash
pip install presidio_analyzer presidio_anonymizer
python -m spacy download en_core_web_lg
```

```python title="way2.py"
from functools import partial

from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

analyzer = AnalyzerEngine()
anonymizer = AnonymizerEngine()


def redact(text, swap):
    found = analyzer.analyze(text=text, language="en")
    operators = {
        item.entity_type: OperatorConfig("custom", {"lambda": partial(swap.hide, item.entity_type)})
        for item in found
    }
    return anonymizer.anonymize(text=text, analyzer_results=found, operators=operators).text
```

We used Presidio 2.2.366 with `en_core_web_lg`, its default language model, a download of about 400 MB.
With the much smaller `en_core_web_sm`, the name in our text was not found.

Without the `operators` argument, Presidio writes `<PERSON>` and keeps no list. That is all you need when
nothing has to come back. Its documentation also has a
[sample for numbered placeholders](https://github.com/data-privacy-stack/presidio/blob/main/docs/samples/python/pseudonymization.ipynb).

**Where it stops working.** Its list of kinds has none for keys and passwords, so you add patterns for
those. Its [front page](https://presidio.dataprivacystack.org/) says that there is no guarantee it finds
everything. As in way 1, restoring, streaming and calling it on every path are your code.

## Way 3: a proxy

The proxy is a separate program between your application and the provider. LLM-Shield-Proxy is the one we
make, and we ran version 1.15.0:

```bash
pip install "llm-shield-proxy==1.15.0"
export VALID_VIRTUAL_KEYS=sk-my-client-key
export OPENAI_API_KEY=your-openai-key
llm-shield-proxy --host 127.0.0.1 --port 8000
```

In the application, only the address and the key change:

```python
client = OpenAI(api_key="sk-my-client-key", base_url="http://127.0.0.1:8000/v1")
```

It sends made-up values instead of placeholders and puts the real ones back in the reply. In our test the
real values came back in the normal reply and in the streamed one, with no code for either. For the test we set
`UPSTREAM_BASE_URL` and `UPSTREAM_API_KEY` to our local server, in place of `OPENAI_API_KEY`.

**Where it stops working.** It does not replace names of people by default. You can add a
[name model or your own Presidio service](/docs/features/data-protection-pii-redaction/bring-your-own-name-model).
A made-up value that the model shortens or rewrites may not turn back into the real one. It is also one more
service to run: when it is down, your model calls fail.

## The three results

This is what the local server received:

```text title="Way 1: regular expressions"
Ana Ruiz ([EMAIL_1], 415-555-0123) was charged twice on card [CARD_2]. Her key is AKIAIOSFODNN7EXAMPLE.
```

```text title="Way 2: Presidio"
[PERSON_4] ([EMAIL_ADDRESS_3], [PHONE_NUMBER_2]) was charged twice on card [CREDIT_CARD_1]. Her key is AKIAIOSFODNN7EXAMPLE.
```

```text title="Way 3: proxy (the key is shortened here)"
Ana Ruiz (dmendoza@example.org, 246-657-9162) was charged twice on card 585042960716. Her key is AKIA<16 made-up characters>.
```

| | Way 1 | Way 2 | Way 3 |
| --- | --- | --- | --- |
| Name | sent | replaced | sent |
| Email | replaced | replaced | replaced |
| Phone | sent | replaced | replaced |
| Card | replaced | replaced | replaced |
| Cloud key | sent | sent | replaced |
| Real values in the reply | your code | your code | built in |
| Streamed reply | your code | your code | built in |

One sentence is an example, not a measurement. The [detection scorecard](/docs/features/detection-scorecard)
compares Presidio and the proxy on 1,159 short texts. Each does better on some kinds.

## Which one to choose

| Choose | When |
| --- | --- |
| Way 1 | You have one or two kinds with a fixed shape, and one place in the code that calls the model. You do not need the other two. |
| Way 2 | Names matter, or you clean text outside model calls too, such as files or tables. If nothing has to come back in a reply, a proxy adds little. |
| Way 3 | Several applications or a framework make the calls, replies are streamed, or keys and passwords can be in the text. |

You can combine them. The proxy can ask a Presidio service for the names.

## Limits

- None of the three finds everything. Test with invented values in the formats that your users write.
- A placeholder is not anonymous data. The rest of the text can still say who the person is.
- What the model writes on its own is a separate question. This article covers only what you send.
- The proxy's own gaps are on the [limitations page](https://llmshieldproxy.com/docs/limitations).

To see what your application sends today, before you choose, [record its
requests](/articles/see-what-your-app-sends-to-the-model).

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented data only.
