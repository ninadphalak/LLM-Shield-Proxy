# PDF and Word Documents

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does

A client can send a document inside a request: an Anthropic `document` block with a base64
source, an OpenAI `file` part, a Responses API `input_file`, a Gemini `inlineData` part, or a
Bedrock Converse `document` block with `bytes`.
Without this feature the proxy sends such a document to the provider as it is, because its
bytes are binary: no detector can read text inside a compressed PDF stream or a zipped Word
file.

With `DOCUMENT_SCAN` on, the proxy reads the text of each PDF and Word (`.docx`) document a
request carries and scans it like message text. It is **off by default**: turn it on for the
clients that send documents, or for all of them.

```bash
DOCUMENT_SCAN=redact        # or block; off is the default
```

The setting can also be set for one virtual key in `policies.yaml`, like any other setting.

## What Happens to a Document

| What the scan finds | `DOCUMENT_SCAN=redact` | `DOCUMENT_SCAN=block` |
| --- | --- | --- |
| Nothing | The document goes out byte for byte. | The document goes out byte for byte. |
| Personal data | The document is replaced by its text, with each value replaced as in message text. | The request is refused with `HTTP 400` (`document_refused`), naming the entity types, never a value. |
| The text cannot be read in full | Refused with `HTTP 400` (`document_refused`), or sent as it is under `DOCUMENT_SCAN_UNREADABLE=forward`. | The same. |

### Why the document is replaced by its text

A PDF or Word file cannot be edited with its values replaced and stay the same file. A value
can be split across several text runs, drawn one glyph at a time, kept in the file's metadata,
or kept in a tracked change that is no longer shown. Covering it with a black box on the page
leaves the text underneath. So a document with personal data in it is sent as its redacted
text, or not sent at all.

The text keeps the request's shape:

* An Anthropic `document` block keeps its `title`, `context`, `citations` and `cache_control`;
  only its `source` becomes a plain-text source (`{"type": "text", "media_type": "text/plain"}`).
* An OpenAI `file` part becomes a `text` part, and a Responses `input_file` an `input_text` part.
  The text starts with `File: <file name>`.
* A Gemini `inlineData` part becomes a `text` part.
* A Bedrock Converse `document` block becomes a `text` block. The text starts with the
  document's `context`, when it has one, then `File: <name>.<format>`.

The values in that text are replaced by the request walk, as any message text is: the same
stand-ins, the same session vault, and the reply gets the original values back. The layout,
pictures and fonts of that one document do not reach the provider. A document in which nothing
is found keeps all of them.

## What Is Read

The proxy recognises a document by its bytes and by what the client says it is:

* A file is read as a PDF when its first 1024 bytes hold a PDF header, or when it has no
  picture signature and holds PDF structure (`startxref`, `/Root`). A PDF whose header is
  damaged, late or missing is still read, because readers such as pypdf read it.
* A file is read as a Word file when it is a zip archive, found by its directory at the end
  as zip readers find it, whose members include a `word/` folder or whose
  `[Content_Types].xml` names a Word main part. Bytes in front of the zip do not hide it, and
  the main part is read wherever the package puts it.
* A file that is both (a PDF with a zip appended, for example) is read as both.
* A Word file with two members of the same name is unreadable, because two readers can pick
  different members.
* A part whose media type or file name says PDF or Word, but which cannot be read as one, is
  unreadable rather than forwarded as plain text.

* **PDF:** the text of every page, comments and notes on a page, form field values, and the
  title, author, subject, keywords and creator in its metadata. A PDF encrypted with an empty
  password (common, to set permissions) is read. Reading uses
  [pypdf](https://pypi.org/project/pypdf/).
* **Word:** the body, headers, footers, footnotes, endnotes, comments, tracked deletions, field
  codes, building blocks, chart labels and values, SmartArt text, data bound to content
  controls, the addresses the document links to (a `mailto:` link names a person) and the
  document properties (author, last saved by, company). Read with the Python standard library; an XML
  part that declares a DTD is refused, so no entity is ever expanded.

## What Is Not Read

* **Text in pictures.** There is no OCR. A PDF page with no text that draws a picture (a
  scanned page) makes the whole document unreadable, and so does a PDF with no text at all. A
  picture on a page that also has text is not looked at: a photo of an ID card next to a
  paragraph goes out unread if the text is clean.
* **Text that does not match the page.** A PDF font with no character map gives glyph
  numbers instead of the letters shown. When more than 5 percent of a PDF's characters are
  control, private-use or replacement characters, the document is unreadable; a font whose
  glyph numbers happen to be ordinary letters is not caught, and its values are not found.
* **Other formats.** Spreadsheets, slides, legacy `.doc` files and other files are handled as
  before (see `UNMAPPED_BLOB_POLICY` and `REFERENCE_FIELD_SCAN`). A PDF with attached files or a Word
  file with embedded files (an embedded spreadsheet, for example) is unreadable.
* **Documents sent by reference.** A `file_id`, URL or `s3Location` source names a file the provider already
  has; its content never passes through the proxy. File uploads (multipart, and Gemini's upload
  API) are refused by the proxy.
* **The stateless JSON-RPC branch** (`"jsonrpc": "2.0"` bodies) does not read documents.

## Unreadable Documents and Limits

A document is unreadable when it is encrypted with a password, larger than
`DOCUMENT_SCAN_MAX_BYTES` (10 MiB after base64 decoding by default), has more pages than
`DOCUMENT_SCAN_MAX_PAGES` (500), takes longer than `DOCUMENT_SCAN_TIMEOUT_SECONDS` (10 s,
checked between pages) to read, has a page that is only a picture, has text whose characters
cannot be told, holds attached or embedded files, or does not parse. With `DOCUMENT_SCAN_UNREADABLE=refuse` (the default) the request is refused and
nothing is sent; with `forward` the document is sent as it is and a warning is logged with its
JSON path.

The extracted text counts toward `PAYLOAD_MAX_SCAN_CHARS`, twice for a document with personal
data in it (once to decide, once when its text is redacted).

## Cost

Only requests that carry a PDF or Word document pay anything. Reading takes a few milliseconds
for a short document and grows with its pages. A chat client sends the same document again on
every turn of a conversation, and it is read again each time.

## Install

The container image includes pypdf. For a `pip` install:

```bash
pip install "llm-shield-proxy[documents]"
```

The proxy refuses to start with `DOCUMENT_SCAN` on and pypdf missing, rather than send
documents unread. That includes a role in `policies.yaml` that turns it on. If a reloaded
`policies.yaml` turns it on later, that key's requests with a PDF are refused, whatever
`DOCUMENT_SCAN_UNREADABLE` says.

## Audit and Metrics

* A refused request writes a `DOCUMENT_REFUSED` audit record: the JSON path, `pdf` or `docx`,
  `pii` with the entity types, or `unreadable` with the reason. Never a value.
* `llm_shield_documents_scanned_total{kind, outcome}` counts documents read, by format and by
  outcome: `clean`, `redacted`, `refused_pii`, `unreadable_refused`, `unreadable_forwarded`.
* The start-up summary has a line that says what happens to PDF and Word documents.
