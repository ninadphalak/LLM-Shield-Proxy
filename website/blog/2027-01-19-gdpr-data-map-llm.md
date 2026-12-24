---
slug: gdpr-data-map-llm
title: "GDPR data mapping for an LLM feature: a template and a test"
description: A table to fill in for each place a prompt goes, and a test with invented data that shows what the model provider really receives.
authors: [ninad]
tags: [gdpr]
date: 2027-01-19
---

At the end of this article you have one page that says what personal data your LLM feature sends and to
whom, and a test that shows what the model provider really receives. An engineer can make both, and a
data protection officer can use them.

{/* truncate */}

The code usually says only "the user's message". That does not answer the question, because users type
anything into a text box.

This is not legal advice. Your data protection officer or lawyer decides what the law asks of you.

The commands use LLM-Shield-Proxy 1.13.0, the open-source project behind this site. It replaces the
personal data that it recognises before a request reaches the model provider.

## 1. List every place the text goes

Take one feature. Follow one request through it and write down each system that receives the text: your
service, the model provider, the error tracker, the tracing tool, the evaluation data, the backups. Tool
results and retrieved documents count too, because they are often sent in the same request.

## 2. Fill in one row for each place

The items below follow [Article 30](https://gdpr-info.eu/art-30-gdpr/) of the GDPR, which says what a
record of processing contains. "Proof" is our addition. It says how you know. Article 30 also asks for
names and contact details, such as those of your company, which you write once at the top of the page.

| Item | Example for the model provider |
| --- | --- |
| Purpose | Draft a reply to a support ticket |
| People | Customers who write to support |
| Kinds of data | Name, email, phone, address, anything in the ticket |
| Recipient | [Provider], as processor, agreement of [date] |
| Country | [Where it is processed, and the basis for the transfer] |
| Deleted after | [From the provider's page, with the date you read it] |
| Protection | Recognised values are replaced before sending |
| Proof | Planted-value test, step 4 |

Add a line if a ticket can hold health data, religion or another special category from [Article
9](https://gdpr-info.eu/art-9-gdpr/). Tell your data protection officer about that line first.

## 3. Find the kinds of data you forgot

People guess the "kinds of data" row badly. Count it instead. Export a sample of real requests as a file
with one JSON object per line, keep it on a machine that is allowed to hold it, and run:

```bash
pip install "llm-shield-proxy>=1.13.0"
llm-shield-proxy assess --input sample.jsonl --out data-map
```

The command calls no model. It writes `data-map/assessment.json`, which holds counts and none of the
matched values. For a made-up file with three requests, it contained:

```json
"entity_counts": {
  "CREDIT_CARD": 1,
  "DATE_OF_BIRTH": 1,
  "EMAIL": 2,
  "PHONE": 1,
  "POSTAL_ADDRESS": 1,
  "SSN": 1
}
```

Every type in the list belongs in your table, unless you find that it is a false alarm. A type that is
missing may still be in the data. Read some of the requests yourself, and delete the sample when you are
done.

## 4. Test what the provider receives

Now prove the "Protection" row. Put a small server in the place of the provider and let it save what
arrives:

```python title="capture.py"
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Capture(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        with open("captured.jsonl", "ab") as file:
            file.write(body.replace(b"\n", b" ") + b"\n")
        reply = json.dumps({"id": "stub", "choices": []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


HTTPServer(("127.0.0.1", 9100), Capture).serve_forever()
```

Run `python capture.py` in one terminal and the proxy in a second:

```bash
export VALID_VIRTUAL_KEYS=sk-local-test
export UPSTREAM_BASE_URL=http://127.0.0.1:9100
export UPSTREAM_API_KEY=not-a-real-key
llm-shield-proxy --host 127.0.0.1 --port 8000
```

In a third terminal, send a ticket with invented data:

```bash
curl -s http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer sk-local-test" \
  -H "Content-Type: application/json" \
  -d '{"model": "test-model", "messages": [{"role": "user", "content": "Ticket from Ana Ruiz, ana@example.com, phone 415-555-0123, DOB: 1980-03-12, 12 Oak Street, Springfield, IL 62704. She was off work with a broken leg."}]}'
```

The text in `captured.jsonl` is what the provider would have received. The made-up values differ on each run:

```text
Ticket from Ana Ruiz, ynorton@example.com, phone 939-788-4548, DOB: 1984-08-04, 03705 April View. She was off work with a broken leg.
```

The email, the phone number, the date of birth and the address are made up now. The name and the
broken leg are real. Both go into the table as "sent as written".

Then point your application at `http://127.0.0.1:8000/v1` and repeat the test through the real feature.
That shows whether a second code path calls the provider directly.

## 5. Decide about the rest

For each kind of data that still reaches the provider, choose one:

- **Do not send it.** If your code adds a field that the model does not need, remove the field.
- **Detect it.** Names need a [name model](/docs/features/data-protection-pii-redaction/bring-your-own-name-model)
  that you run yourself. It is off by default. Run the test again after you turn it on.
- **Accept it and say so.** No built-in rule of the proxy finds "a broken leg". Write it in the map, and let
  your data protection officer decide.

## 6. Keep the map true

A map is out of date after the next release. Put its file next to the code, run step 4 in CI with your
own planted values, and repeat step 3 every quarter. Update the map when you change the provider, the
model or the prompt.

## Limits

- **Treat replaced data as personal data.** You can still link a stand-in to a person, and the GDPR calls
  this pseudonymisation, in [Article 4(5)](https://gdpr-info.eu/art-4-gdpr/). Whether it is also personal
  data for the provider is a question for your lawyer.
- **The proxy has its own row.** With a session id it keeps the real values for `SESSION_TTL_SECONDS`
  after the last use, 3600 by default, in memory or in your Redis.
- **Planted values prove little about others.** The test shows that these values were caught in this
  format. Images are not read, and PDF and Word files are read only when you turn that on.
- **A map is one document.** It does not give you a legal basis, answer a request for deletion, or replace
  an impact assessment.

More on this is on the [GDPR page](/docs/compliance/gdpr) and the [limitations page](/docs/limitations).

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented data only.
