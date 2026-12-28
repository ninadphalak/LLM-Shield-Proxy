---
slug: personal-data-in-retrieved-documents
title: "Keep personal data in retrieved documents away from the model provider"
description: A small RAG script that shows the three calls where document text leaves, and two places to act, with what each one costs you.
authors: [ninad]
tags: [python]
date: 2027-01-12
---

At the end of this article you have a small retrieval script and a recording of what it sends to the
model provider. You also know the two places where you can stop personal data, and what you lose at each.

{/* truncate */}

A retrieval application (RAG) sends document text out more than once:

1. When you index, the documents go to an embedding model.
2. When a user asks something, the question goes to the same embedding model.
3. The documents that were found go to the chat model, together with the question.

If you protect only the chat call, the provider already has the documents from step 1.

The commands are for bash on Linux or macOS. On Windows, use Git Bash. We ran everything with version
3.76.1 of the OpenAI Python SDK, invented data and no real provider.

## 1. Start a stand-in provider

This server answers both kinds of call and prints the text it receives. Its embedding only marks which
words a text holds, which is enough for this test.

```python title="provider.py"
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from zlib import crc32


def vector(text):
    numbers = [0.0] * 256
    for word in set(re.findall(r"[a-z]+", text.lower())):
        numbers[crc32(word.encode()) % 256] = 1.0
    return numbers


class Provider(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.endswith("/embeddings"):
            sent = body["input"]
            reply = {"object": "list", "model": "stub", "data": [
                {"object": "embedding", "index": i, "embedding": vector(text)}
                for i, text in enumerate(sent)]}
        else:
            sent = [message["content"] for message in body["messages"]]
            answer = {"role": "assistant", "content": "I was given: " + sent[-1].splitlines()[1]}
            reply = {"id": "stub", "object": "chat.completion", "created": 0, "model": "stub",
                     "choices": [{"index": 0, "finish_reason": "stop", "message": answer}]}
        print(f"\n{self.path}", *sent, sep="\n", flush=True)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(reply).encode())


HTTPServer(("127.0.0.1", 8160), Provider).serve_forever()
```

In the first terminal, run `python provider.py` and leave it running.

## 2. Run a small retrieval script

The vector store here is a list, and the search is a dot product. Each document has personal data in its
text and in its metadata. The script joins the two before it embeds them. Frameworks do this too: the
[LlamaIndex documentation](https://developers.llamaindex.ai/python/framework/module_guides/loading/documents_and_nodes/usage_documents/)
says that metadata is added to the text for both embedding and model calls by default, and shows how to
exclude a key.

```python title="rag.py"
import sys

from openai import OpenAI

client = OpenAI()

DOCUMENTS = [
    {"text": "Ana Ruiz wrote that her parcel is lost. Call her on 415-555-0123.",
     "metadata": {"customer_email": "ana.ruiz@example.com", "ticket": "5521"}},
    {"text": "Tom Berg asked for a refund of a broken lamp.",
     "metadata": {"customer_email": "tom.berg@example.com", "ticket": "5522"}},
]


def as_text(document):
    lines = [f"{key}: {value}" for key, value in document["metadata"].items()]
    return " | ".join([*lines, document["text"]])


def embed(texts):
    reply = client.embeddings.create(model="text-embedding-3-small", input=texts)
    return [item.embedding for item in reply.data]


# 1. Index the documents
texts = [as_text(document) for document in DOCUMENTS]
store = list(zip(texts, embed(texts)))

# 2. Embed the question and find the nearest document
question = sys.argv[1]
[wanted] = embed([question])
best = max(store, key=lambda row: sum(a * b for a, b in zip(row[1], wanted)))[0]

# 3. Ask the model
reply = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[
        {"role": "system", "content": "Answer from the context only."},
        {"role": "user", "content": f"Context:\n{best}\nQuestion: {question}"},
    ],
)
print("Store: ", store[0][0])
print("Answer:", reply.choices[0].message.content)
```

In a second terminal:

```bash
pip install openai
export OPENAI_BASE_URL=http://127.0.0.1:8160/v1
export OPENAI_API_KEY=not-a-real-key
python rag.py "Where is the lost parcel of ana.ruiz@example.com?"
```

The first terminal shows the three calls (we left out the server's own log lines):

```text
/v1/embeddings
customer_email: ana.ruiz@example.com | ticket: 5521 | Ana Ruiz wrote that her parcel is lost. Call her on 415-555-0123.
customer_email: tom.berg@example.com | ticket: 5522 | Tom Berg asked for a refund of a broken lamp.

/v1/embeddings
Where is the lost parcel of ana.ruiz@example.com?

/v1/chat/completions
Answer from the context only.
Context:
customer_email: ana.ruiz@example.com | ticket: 5521 | Ana Ruiz wrote that her parcel is lost. Call her on 415-555-0123.
Question: Where is the lost parcel of ana.ruiz@example.com?
```

Tom Berg's address left as well, although nobody asked about him. Indexing sends every document.

## Place 1: redact before you index

Put this in `redact.py`:

```python title="redact.py"
import re

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
PHONE = re.compile(r"\b\d{3}-\d{3}-\d{4}\b")


def redact(text):
    return PHONE.sub("[PHONE]", EMAIL.sub("[EMAIL]", text))
```

Then change two lines in `rag.py`, and add `from redact import redact` at the top:

```python
texts = [redact(as_text(document)) for document in DOCUMENTS]
question = redact(sys.argv[1])
```

Your own terminal now prints this:

```text
Store:  customer_email: [EMAIL] | ticket: 5521 | Ana Ruiz wrote that her parcel is lost. Call her on [PHONE].
Answer: I was given: customer_email: [EMAIL] | ticket: 5521 | Ana Ruiz wrote that her parcel is lost. Call her on [PHONE].
```

All three calls held `[EMAIL]` and `[PHONE]`.

- **What you gain:** the store never holds these values, so a copy of it does not either.
- **What it costs:** answers lose them for good. "What is Ana's number?" has no answer any more. Both
  customers are `[EMAIL]` now, so a search by address finds nothing useful.

Choose this when answers do not need the values. Keep the ticket number, so that your application can
look up the customer in its own database.

## Place 2: replace at send time

Here the store keeps the real data, and a proxy replaces values on the way out. LLM-Shield-Proxy is the
open-source project behind this site. Undo the changes to `rag.py`. In a third terminal:

```bash
pip install "llm-shield-proxy==1.15.0"
export SHIELD_ENCRYPTION_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
export VALID_VIRTUAL_KEYS=sk-local-test
export UPSTREAM_BASE_URL=http://127.0.0.1:8160
export UPSTREAM_API_KEY=not-a-real-key
llm-shield-proxy --host 127.0.0.1 --port 8161
```

In the second terminal:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8161/v1
export OPENAI_API_KEY=sk-local-test
python rag.py "Where is the lost parcel of ana.ruiz@example.com?"
```

The provider received this. The made-up values will be others for you:

```text
/v1/embeddings
customer_email: alexander60@example.org | ticket: 5521 | Ana Ruiz wrote that her parcel is lost. Call her on 345-980-0714.
customer_email: kelly49@example.com | ticket: 5522 | Tom Berg asked for a refund of a broken lamp.

/v1/embeddings
Where is the lost parcel of alexander60@example.org?

/v1/chat/completions
Answer from the context only.
Context:
customer_email: alexander60@example.org | ticket: 5521 | Ana Ruiz wrote that her parcel is lost. Call her on 345-980-0714.
Question: Where is the lost parcel of alexander60@example.org?
```

Your terminal shows the real values, in the store and in the answer:

```text
Store:  customer_email: ana.ruiz@example.com | ticket: 5521 | Ana Ruiz wrote that her parcel is lost. Call her on 415-555-0123.
Answer: I was given: customer_email: ana.ruiz@example.com | ticket: 5521 | Ana Ruiz wrote that her parcel is lost. Call her on 415-555-0123.
```

What it costs, and what to watch:

- **The vector store is not cleaned.** The proxy never sees it. Access rights, backups and deletion
  requests for the store are still your work.
- **Keep the encryption key.** An address gets the same stand-in while the key is the same, so the
  question matches the index. Without `SHIELD_ENCRYPTION_KEY`, each proxy process makes its own
  stand-ins. After a restart the question then holds another address than your index.
- **Index again when you switch.** Your old vectors were made from the real values.
- **Put documents in a user message.** Values in a system prompt are replaced but
  [not restored by default](/docs/features/data-protection-pii-redaction/request-field-coverage#values-of-a-system-prompt).
  When we moved the context there, the answer held the made-up address.
- **Send embeddings as text.** The [coverage page](/docs/features/data-protection-pii-redaction/request-field-coverage)
  lists `input` as a string or a list of strings as scanned, and token ids as sent unchanged. In
  LangChain, `OpenAIEmbeddings` needs `check_embedding_ctx_length=False` to send text, as our
  [LangChain recipe](/docs/openwebui-langchain-recipe) says.
- **Point both clients at the proxy.** Many frameworks set the address of the embedding model apart from
  that of the chat model.

## Which one

| | Before indexing | At send time |
| --- | --- | --- |
| Provider sees the found values | No | No |
| Store holds them | No | Yes |
| Answer can show them | No | Yes |
| Extra service to run | No | Yes |

You can combine them. Drop the fields that no answer needs before you index, and replace the rest at
send time.

## Limits

"Ana Ruiz" and "Tom Berg" reached the provider both times. Our two patterns do not look for names, and the
proxy does not replace names by default. A [name model](/docs/features/data-protection-pii-redaction/bring-your-own-name-model)
can be added. Text without a fixed shape, such as a description of an illness, also passes. A reranking service or a
hosted vector store can receive the text too, so list them and test them the same way. More is on the
[limitations page](https://llmshieldproxy.com/docs/limitations).

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented data only.
