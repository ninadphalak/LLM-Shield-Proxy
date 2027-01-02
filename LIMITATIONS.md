# Limitations and assurance boundaries

This document is the consolidated boundary statement for LLM-Shield-Proxy. Feature pages and
reports may add narrower constraints; none should imply a broader assurance than this document.

## Detection is not complete

- Regex, entropy heuristics, and optional NER models can produce false positives and false
  negatives. No population-level recall, precision, F1, or coverage rate applies without a
  labeled, representative corpus and a pinned configuration. The
  [detection scorecard](website/docs/features/detection-scorecard.md) gives recall and precision
  per data type on one labeled synthetic test set, which says how the detectors do on those
  formats, not on your traffic.
- The standard detector does not inspect pixels. Base64 inspection is bounded to documented
  text-sized candidates; large encoded bodies, arbitrary attachments, images, and unsupported
  provider fields can remain uninspected. PDF and Word documents are read only with
  `DOCUMENT_SCAN` on (off by default), and then text in their pictures is not read: a picture on
  a page that also has text goes out unread when the text is clean. Of base64 that encodes binary, longer than
  `PAYLOAD_MAX_REDACT_STRING_LENGTH` outside a known media field, only the first and last 256
  characters are inspected; a value base64-encoded inside such a binary file is not found. Text is scanned in full whatever its length, up to
  `PAYLOAD_MAX_SCAN_CHARS` per request; past that the request is refused, not forwarded.
- The local name model (`ONNX_MODEL_PATH`) reads a text up to `ONNX_MAX_WINDOWS_PER_TEXT` windows
  of 512 tokens. A request with a longer text is refused under `FAIL_CLOSED`. Under `FAIL_OPEN`,
  names past that point are forwarded and a WARNING is logged. The default holds 28,608 tokens:
  about 128,000 characters of English, but only about 28,600 of Chinese. Each window takes a model
  run, so a long text is slow to scan. The limit is for each text, not for the request: many long
  texts in one request are each read up to it. In a `/v1/mcp` batch the limit is met call by call:
  a call over it refuses the batch, but calls before it, already redacted, may have been forwarded.
- The local name model does not read the inside of an unbroken run of more than 8,192 letters,
  digits, `+`, `/`, `-` and `_`, only its first and last 256 characters. The entropy detector treats
  such a run the same way. It can label only part of a word, and then the rest is sent on.
- The local name model that CI tests finds almost no name written in lower case and fewer than half of those in
  capitals, in English and in six other European languages. It can leave a part of a name, such as `von`.
  It also replaces most companies and places, and often a word next to a name.
  [Names in European languages](website/docs/features/data-protection-pii-redaction/names-in-european-languages.md)
  has the figures.
- The proxy switches off ONNX Runtime's usage reporting in its own process, when it loads the local
  name model. If your own code imports `onnxruntime`, or you run 1.12.0 or earlier with the `ner`
  extra, set `ORT_DISABLE_TELEMETRY=1` in the environment yourself.
- Name detection in replies (`ENABLE_RESPONSE_PII_REDACTION`) never refuses. In a streamed reply,
  one piece of text is read up to one window of the local name model, and a longer piece logs a
  WARNING. If the model fails on a reply, the reply goes on without name redaction and a WARNING is
  logged, under `FAIL_CLOSED` too.
- When the reply scan itself fails (`ENABLE_RESPONSE_PII_REDACTION`), `FAIL_CLOSED` answers a whole
  reply with `HTTP 502` and ends a stream with an error event. Text the stream sent before the failure
  stays with the client. `/v1/guard/rehydrate/stream` answers `HTTP 500`. Under `FAIL_OPEN` the text
  goes out not scanned, and a WARNING is logged.
- Under `FAIL_CLOSED`, when restoring the caller's values in the last held text of a stream fails after
  the provider's stream has ended, the connection to the client breaks, with no error event.
- The variable names of a Responses `prompt` object are sent as written; their values are scanned.
- UTF-16 text without a byte order mark, sent as a base64 file, is not recognised as text, so a value
  in it is not found, whatever its file name.
- `UNMAPPED_BLOB_POLICY=block` does not refuse every long file: one whose sampled bytes are mostly
  printable, as in many PDFs, is not a blob and goes out when no value is found at its start or end.
- A JSON number is checked for one thing, a card number. Other identifiers sent as a number (an SSN, a
  phone number) are not found. A card number sent as a number is not replaced at the places where the request
  format of the route defines a setting, a token id or a schema: a setting such as `seed` or `max_tokens`; the
  `prompt` of a completions request and the `input` of an embeddings request, or a list of numbers there;
  anywhere in the `tools` and `functions` definitions, which includes data such as the `value` of a file
  search filter and the numbers in Anthropic `input_examples`; below a bound, `default`, `const`, `enum` or
  example of a response schema or another tool schema. The
  [exact places](website/docs/features/data-protection-pii-redaction/request-field-coverage.md#numbers-that-are-sent-as-they-are)
  are listed per route. A key you list in `PAYLOAD_PROTECTED_KEYS` or `payload_skip_keys` is not checked, and
  `/v1/mcp` does not check numbers at all.
- About 3.3% of random ids of 13 to 19 digits pass the card check. Such an id sent as a number is replaced by a
  string anywhere else, also a `seed` under another provider's path (`options.seed` on the chat route).
- In a [JSON-RPC message](website/docs/features/data-protection-pii-redaction/request-field-coverage.md#json-rpc-messages-on-the-provider-routes)
  on a provider route, the `id` and the `method` name are sent as written in the restorable masking modes, whatever they
  hold: the reply has to carry the same id. The scan of a message does not read files or documents, does not know a
  password or a key by the name of its field, does not look for the names of participants in a conversation, and
  does not use a role's own detection profile.
- With `ENABLE_DEEP_PAYLOAD_REDACTION=false`, tool definitions a Bedrock Converse request carries
  in `additionalModelRequestFields` are not scanned; those in `toolConfig` are.
- Tier 1 needs a boundary around a value. A value glued to letters or digits (`ID219-09-9999`,
  `4111111111111111abc`) or written back to back with another one is not found, because
  matching inside longer words and numbers is what turns hashes and ids into false positives.
  An underscore counts as a letter here, so a value joined to a word by an underscore
  (`w2_219-09-1000.pdf`, `customer_4556737586899855`) is not found either, and neither is an
  SSN split by a line break.
  A JSON escape written as text (`\n`, `\t`, `\u00e9`) counts as a boundary, with any number of
  backslashes before the letter, as in source code inside a tool call. A value that could also
  start on the escape letter, such as an email, leaves a `\n`, `\r` or `\t` in place, but is replaced
  together with any other escape, and with the letter after a drive, a network share or a domain
  name in capitals (`CORP\nancy@example.com`).
  `tests/test_detector_coverage_table.py` lists every such case it checks.
- An email address with letters outside ASCII is found whole, in the name (`müller@example.com`) and in the
  domain (`info@müller.de`). Two forms are not. A domain in a script that writes no spaces between words
  (Chinese, Japanese, Korean, Thai, Lao, Khmer, Burmese, Tibetan) is sent as written, with the name before it. And
  when a word in such a script stands directly before a name that has letters outside ASCII, the word is replaced
  with the address. Letters of any other script right before a name in ASCII, however many and of however many
  scripts, are read as the word before the address and are sent, as before. Hebrew and Arabic write "to" and
  "and" that way (`לnancy@example.com`). An accent sent as a character of its own comes back joined to its letter
  when it is in the address (see the NFKC item below).
- Since 1.13.0, in request text, some numbers that only look like a detected type are sent
  unchanged unless a word near them on their line says what they are (`REDACT_LOOKALIKES=false`,
  the default): an ordinary number of 7 to 13 digits (`1204500`, `200 1534`, `Order 857436502`),
  two groups of four digits standing alone, and a card-shaped number that starts no known issuer
  prefix and fails Luhn. So these reach the provider when no SSN, tax, phone or card word is near
  them: an SSN written without dashes (`536228147`), a phone number of seven, eight or nine
  digits, `555 0132`, a Hong Kong or Singapore local number (`2345 6789`), an international number
  in one run with no `+` (`31612345678`), and a mistyped store card. Mobile numbers in one run with
  the country code of India, the United Kingdom, Germany (12 digits), France, Spain, Italy or China
  are replaced with no word. The end of a date with an offset from UTC, as `git log` and `diff -u` write
  it (`01:47:30 2026 -0600`), is sent whatever word is near it.

  Where a word counts, for a number that is not two groups of four digits:
  - near it: on the same line, in the 48 characters before it or the 24 after it;
  - as the heading of its column, in a CSV, a tab-separated or a Markdown table. Columns lined up
    with spaces have no heading. Each table of a message is read under its own headings. Where tables
    of as many columns follow each other, two things differ. The headings of the earlier ones count
    too, so a phone heading in the first of three tables can reach ordinary numbers in the third. And
    a later heading row is not seen as one when it has a cell of digits and no letter
    (`name,ssn,2024`, `name,ssn,2024-01`) or an empty cell between two others (`name,,ssn`), so a bare
    SSN under it can be sent. A row that holds only words counts as headings too, also inside a table:
    below `Cy,none,call back`, a number in the column of `call back` is replaced;
  - as a short label on the line above, for the number that starts the next line, and with a colon
    at its end (`Phones:`) for the first number of the next line (`Ana 5550132`);
  - as the name of its JSON field in a parsed tool input, or of the field around `value`, `number`,
    `raw`, `formatted` or `digits`, for a string. A JSON number there is not read as a phone;
  - in the last message of the model before it, for a short answer of the user: "What is your
    Social Security number?", then `536228147`. Short is up to 60 characters. Only the sentences that
    ask count ("Your phone plan is active. How many minutes did you use?" asks for no phone number).
    The heading of a table in the model's message, such as `name,ssn`, can count as a question too, so
    a number in the next short message of the user may be replaced (`LIMIT = 219886720`).
    Not caught: a question that names no kind of number ("What's your number?"), a list after a
    request (`Please provide:`) whose lines have no `-`, `*` or number in front, an answer that
    comes after the model has said something else, the requests of a batch, and a conversation sent
    as one string.

  A date such as `2026-01-01` is read apart from the numbers beside it (`5835 2026-01-01 08:44` in a listing of files).
  Two groups of four digits right after a date or an offset from UTC (`2026-01-01 2345 6789`) are sent unless a phone word is near.

  Nine digits may be an SSN or a tax id, so for them `tax`, `payment`, `billing`, `charge` and the
  like count in all of these places: `536228147` under a `Tax` heading is replaced, and so is a
  nine-digit amount there. For a number of another length these words do not count (`Tax 1204500`).

  Two groups of four digits need the word near them or in that question. Two years (`2019-2023`) need it right before them (`Tel: 2019-2023`). A range
  of numbers (`500-1000 words`, `pages 245-1310`, `$800-1200`, `100-1500`) is sent when it counts something, a currency
  or a word such as `pages` stands before it, both numbers are round, or no US phone number starts like it: so the local
  number `450-1200` is sent when no phone word is near. A number that a word gave
  away is replaced in every text of the request and in later requests of the session, where it is
  written the same and stands alone. With no session and no labelled place in the request, it is
  sent, unless it answers a question as above. A phone or card
  number split over a line break, or a card split over table cells, is sent when no word is near.
  `REDACT_LOOKALIKES=true` covers all of these as 1.12.0 did.

  With such a word, a national number in groups is found too when it starts with 0 and has 9 to 12
  digits (`Tel: 01 42 68 53 07`, `Tel. 030 901820`, `Mobile: 0412 345 678`). In groups of other
  sizes than a US number's it is sent when no word goes with it, but for the forms of six
  European countries (see the entry on national phone numbers below).

  In the other direction, these ordinary numbers are still replaced: a bare number of 10 digits that
  fits a US or Canadian phone number (`4155550132`), so some large amounts and ids; a column of
  counts under a word of the lists (a `Mobile` column of visits, a `customer_id` column); a number
  right after `M:`, `T:`, `P:` or `F:`, which are read as labels in a signature (`T: 1700000000`);
  and some numbers separated by single spaces that stand in the groups of a card and pass its checks. Numbers
  in other groups, such as the columns of `df`, are sent with no card word near them. So is a card that
  somebody wrote in such groups (`411111 1111111111`).

  Three or more years in a row (`2021 2022 2023 2024`) are sent, and so are five or more four-digit numbers
  in a row, unless a card stands among them or a card word is near.

  A card with other digits before or after it is still replaced when all of this holds: it is a valid Visa, Mastercard, American Express, Diners
  Club, JCB, Discover, UnionPay, Maestro, Mir, RuPay or Switch card, at a length its network uses;
  it is written in one run, or in its usual groups (such as 4-4-4-4 or 4-6-5) joined by one space
  or one hyphen; and the other digits are separate groups, or one to four digits glued to its start
  or to its end, not to both. Any other card with digits next to it can be sent, in part or whole:
  - a card of another network, such as UATP, which starts with 1;
  - a card with digits glued to both ends, or with more than four digits glued to one end;
  - a card whose own groups are not joined by one space or one hyphen: a space and a hyphen
    together, two spaces, an en dash or another dash, a dot, a comma, a slash, a colon, a tab, a
    line break or a no-break space. A card after a date, in groups joined by one dash other than
    the hyphen, is replaced whole or in part: its last groups can be sent.

  `REDACT_LOOKALIKES=true` replaces what 1.12.0 replaced. For a card with its groups joined
  in one of these other ways, that can be a part of the card or nothing.
- A French social security number (`FR_NIR`, from 1.18.0) is found with no label only when it has its key
  and the key is right. NOT found: one with no key or with a mistyped digit that no label right before it,
  heading, JSON field name or question names, one written as a JSON number, and one in a single run of
  digits whose first digit is not 1 or 2 or whose month is over 12 when no label is near it. The formula of
  the key is the one in wide use; we found no official text that states it. A number of 15 digits that
  starts with 34 or 37 and passes the card check is read as a card.
- Since 1.13.0 `SYNTAX_HASHES` defaults to `keep`: a hash written in its own syntax
  (`sha256:<hex>`, `commit <hex>` in a sentence, `sha256 of the file: <hex>`) with no key-like
  word or credential label near it is sent unchanged, and that includes a password hash written
  that way. `SYNTAX_HASHES=redact` replaces them.
- An Italian codice fiscale (`IT_CODICE_FISCALE`) and a Spanish DNI or NIE (`ES_DNI`), from 1.18.0, are
  found with no label only when the check letter is right, and a DNI or NIE only in capitals. NOT found: a
  mistyped one that no label right before it, heading, JSON field name or question names, a DNI with no
  letter that nothing names, a DNI with a space before its letter that nothing names, and a codice fiscale
  with a letter in place of a digit of the year. One part number in 23 that is eight digits and a capital
  letter (`10485760K` too) is replaced. The stand-in of a DNI written with no letter is eight digits, and
  those can be a real person's.
- IPv6 addresses are found in text values and replies since 1.10.0, not in JSON keys, headers
  (an IPv6 address in a client-IP header is forwarded as before) or decoded text. An address with
  no group of three or four hex digits (`1:2:3:4:5:6:7:8`, `10::1`) is not found, nor is one with
  no decimal digit (`dead::beef`), nor is `::` with one or two groups of decimal digits only
  (`2001::1`, `::1000`): such short forms are scope operators, slices (`[::100]`), passwd
  records and ratios in code far more often than addresses. `::` and `::1` are left as they are. A zone id, a prefix
  length and a port stay outside the stand-in.
  Since 1.11.0 an address followed by a dot and a port, as tcpdump and BSD netstat print it
  (`2001:db8::1.443`), is found, and the dot and the port stay as written, except where the phone
  rule reads the port and the digits next to it as one number. It does after a last group of three
  or four decimal digits and a four-digit port (`2001:db8::100.8080`), and in netstat lines where a
  four-digit port is followed by a space and an address that starts with four decimal digits
  (`2001:db8::5.8080 2001:db8::9.443`). There the port is replaced as `PHONE`, the port of the
  next address goes into that address's stand-in, and `REDACTION_ALLOW_VALUES` cannot keep an
  address the phone match runs into. With an IPv4 tail
  (`::ffff:192.0.2.1.443`) the port is replaced too, as the IPv4 rule did before. Two addresses
  joined by a single colon or dot (`2001:db8::1:2001:db8::2`) are found and replaced together, as
  one value. Still not found: an address followed by a dot and anything but one port number up to
  65535 (`2001:db8::1.70000`, `2001:db8::1.2.3`), or by a service name as tcpdump and netstat print
  it without `-n` (`2001:db8::1.https`); an address whose last groups read as the start of an IPv4
  tail (`2001:db8::ffff:1.443`); two joined addresses followed by a port
  (`2001:db8::1:2001:db8::2.443`); and a run of hex digits, colons and dots longer than 46
  characters (two addresses written with all eight groups of four digits). The run must parse as one
  address, as an address and a port, or as two addresses; that rule is what keeps fingerprints and
  hex dumps from being read as addresses.
- A password a person chose is short and low in entropy, so the entropy check does not find it.
  A password is found inside a URL with a user part (`scheme://user:PASSWORD@host`, type
  `PASSWORD`, since 1.12.0) and after a label (`DB_PASS=Winter2025!`, `password: hunter2`,
  `--password X`, `?password=` in a query string, `Password=` in a connection string, a JSON
  field named `password`); a key or token after a label (`API_KEY=`, `client_secret:`,
  `GITHUB_TOKEN=`, `--token`, `Authorization: Bearer`) is found as `SECRET_KEY`. Only the value is
  replaced. A password in Oracle's `user/password@host` form, or after a label that is not a password or
  key word (`DB_CRED=`, `login:`) is NOT found.
  From 1.18.0 a password is also found in a sentence ("my password is hunter2X9!", "Passwort für den
  Router: ...", also in French, Spanish, Portuguese, Italian, Dutch and Polish), alone on the line below
  `Password:`, and in a table row that starts with the word. It must look like a password: six characters or more
  with a digit or, when it has large and small letters, a sign such as `#` or `!` inside. NOT found in a sentence: a password of
  letters only ("my password is sunshine"), one of fewer than six characters, one with a space in it, one
  more than nine words behind the word for it, and one that reads as a technical name, a file, a measure
  or a numbered thing (`sha256x`, `app2.py`, `24hours`; `field2` right behind the word).
  A password is also found on the command line of `mysql` and `mariadb` tools, `curl -u`, `wget`, `sshpass`,
  `redis-cli`, `docker`, `podman`, `helm`, `az` and `oc login`, `mongosh`, `sqlcmd`, `smbclient`, `lftp`,
  `ldapsearch`, `keytool`, `zip`, `7z` and a few more, in `echo ... | sudo -S` and `chpasswd`, `net user`, SQL
  (`IDENTIFIED BY '...'`, `WITH PASSWORD '...'`), `requirepass` and `.netrc`. Other programs are NOT known, and the
  passwords such programs are tried out with (`root`, `test`, `postgres`) are sent.
  A secret that only its field name gives away (such as `password` or `api_key`) is also found when the
  JSON stands as a string inside other JSON, with or without a space after the colon.
  After a label, a value is left alone when it is a variable or a call in code
  (`password = user_password`, `connect(password=pw)`, `settings.DB_PASSWORD`, `os.getenv(`), a
  template or placeholder (`${DB_PASS}`, `{{ pw }}`, `<your-password>`, `your_token_here`,
  `changeme`, `****`), the name of a secret (`refresh_token`, `db_password`, `ACME_API_KEY`), a file path, a reference to a secret store (`arn:`, `vault:`, `op://`,
  `ENC[`, and LiteLLM's `os.environ/OPENAI_API_KEY`), a YAML tag, a TypeScript type (`password: string`), a word or name after a colon when
  more text follows on the line (`Password: see below`), or a value with no letters or digits
  only; a value of letters only that starts with `my`, `your` or `enter` reads as a placeholder too.
  A text for people or code is left alone after such a label too, so that a model can translate an app or change
  its sign-up page. That is a text with the word for a password, a key or a token beside other words, in many
  languages (`"new_password": "Neues Passwort"`), or that word alone with a capital (`"Password"`); a text with a
  capital at its start, when most of the entries around it are texts and next to none is a setting, as in a language
  file; eight words or more with a capital at the start and a full stop, question mark or colon at the end; what a form
  says about a field (`is too short`, `This field is required`), with two such words or one beside a small word; a list
  of rules for a form (`required|min:8`); a cast (`(string) $token`); and a method of a class
  (`Hash::make($request->password)`), where a password in quotes (`Hash::make('Winter2025!')`) is still replaced.
  So a password that reads like such a text is NOT found: `"My secret horse"` under `token`, `"my horse is strong"`, or, inside a language
  file, `"Correct horse battery staple"`. Anywhere else in quotes that one is replaced, and so is
  `"correct horse battery staple"` everywhere. `REDACT_LOOKALIKES=true` goes on replacing all of them.
  After a comma in a list of settings, a password or key without quotes, made only of letters and
  digits, is replaced when it has at least 8 characters and either two or more digits or a digit right
  before a small letter (`host=db1, user=app, password=hunter2pass, port=5432`). These are usually
  taken for a variable and are NOT replaced: letters only (`letmeinnow`); one digit that no small
  letter follows (`letmein1`, `Hunter2Pass`); fewer than 8 characters (`hunter2`); an underscore
  (`blue_horse_77`); a word that names a secret with fewer than three digits at the end
  (`Password12`); a technical name, or a status word with a number (`passwordSha256`, `k8sadmin2025`,
  `expired30d`); spaces around the `=`; and the first setting of a list in round brackets or with
  colons (`(password=hunter2pass, host=db1)`, `password: hunter2pass, user: app`).
  Words joined by a dot (`Password=Summer.Sun25;`, `password: blue.summer`) are a password and are
  replaced, unless they read as code. They read as code, and are left alone, when the last word is a
  password or key word or a type (`settings.DB_PASSWORD`, `Sequelize.STRING`), also with a number
  behind it after one of the words listed below (`this.password2`). With no digit in them they also
  read as code when the first word is a single letter or a word used only in code (`self`, `this`,
  `cls`, `super`, `process`, `os`, `sys`, `env`, `environ`, `config`, `conf`, `cfg`, `settings`,
  `opts`, `args`, `kwargs`, `params`, `props`, `req`, `resp`, `res`, `ctx`); when the last is a word
  such as `value` or `name`; when spaces stand around the `=` (`password = blue.summer`) or in the
  arguments of a call; and after a key or token label. When the first word is an ordinary noun that
  code uses too (`account`, `app`, `client`, `configuration`, `context`, `credentials`, `creds`,
  `data`, `event`, `form`, `input`, `local`, `module`, `options`, `request`, `response`, `secrets`,
  `session`, `state`, `user`, `values`, `var`, `vault`), they read as code only if the last word has
  an underscore or a capital after its first letter (`user.password_hash`, `user.passwordHash`):
  `password: account.summer` is replaced. So a password such as `summer.token`, `config.summer` or
  `account.blueSummer`, written without quotes, is NOT found. Without quotes, a value that starts
  with a name and `(` or `[` (`Blue(77`) reads as a call and is not found either. The rule for more text after a colon holds here too: the password in
  `password: Summer.Sun25 for the test server` is NOT found. Two more are NOT found: with spaces
  around the `=`, one whose last word is a password or key word and a number
  (`password = Blue.Pass77`), and after a colon, one that starts with a capital letter and has
  `pass`, `pw`, `secret`, `token`, `key` or `auth` anywhere in it (`Password: Monkey.Sun77`, for the
  `key` in `Monkey`). In quotes all of these are replaced.
  Some code is replaced as if it were a password: a name before a closing bracket and `:` or a method
  call (`def connect(host, password=fallback):`, `Client(api_key=key_name).chat()`), a dotted name with a digit in it whose password
  word is not the last word, or ends in a version such as `_v2` (`password=form.password1.data`,
  `secret=self.secret_v2`), and one of the nouns above with a plain last
  word (`password: account.hash`). `REDACTION_ALLOW_VALUES=form.password1.data` keeps such a name
  after a password label; after a key or token label no value can be kept.
  A bare value that is the rest of its line, as in a `.env` file or in YAML, goes to the end of the line
  (`DB_PASSWORD=aB3&x;9`, `password: aB3<x`). Elsewhere, or when `;` or `&` and the next setting follow
  (`Password=aB3;Server=db`), it stops at a space, a quote, `&`, `<`, `>`, `;` or `, `, and what follows is sent as written. It
  also stops at a closing bracket that it did not
  open when that bracket ends it or only punctuation or a method call follows (`):`, `).chat(`). Before
  such a bracket `None`, `null`, `true`, `false` and, after a colon only, a plain type word
  (`password: str):`) are sent as written; any other name is replaced and the bracket stays.
  A bare value that is, whole, the start of code is sent as written too: `(` with a name of letters and
  `:` (`hashPassword = (password: string)`), the parameters of an arrow function up to `=>`
  (`(token:string)=>`), `(` with a word that is no secret by itself (`(password or default)`), an empty
  or truth value with `:` (`lambda user, password=None: user`), and a plain type with `):` and a plain
  result type. So a password written without quotes as `(sunshine:` is NOT found; `(sunshine)` and
  `(hunter2:` are replaced. Other brackets in code are still replaced: a name alone in brackets
  (`resetPassword = (email) =>`), a name before `or` (`password = (user or guest)`), and a list taken
  apart (`resetPassword = ([first, second]) =>`). A value
  in YAML's `'it''s'` form is cut at the doubled quote. A value in quotes ends at the first quote that is not
  escaped. A letter, a digit or `_` right after that quote is read as more of the value. After a space or
  another sign, the rest of the line is not, and is sent. A password must be 3 to 256 characters, a key 8 to 256. The label
  of a JSON field (`{"password": "..."}` as an object, not as text) is read in requests, not in
  replies, and not in JSON keys, headers, identifiers or decoded text. With
  `ENABLE_RESPONSE_PII_REDACTION` on, a streamed reply is read with the 128 characters before a value
  and at least `RESPONSE_PII_SCAN_WINDOW` characters after its start. In a stream, a password can be
  shown when its label is further away, or when it is written again without a label, or before its
  label. Part of a value longer than `RESPONSE_PII_SCAN_WINDOW` (64 by default) can be shown: with the
  default, the start of a quoted password, the end of an unquoted password longer than about 128
  characters, or the header or another part of a JWT. A private key gets more
  than one marker; parts of its lines, and its last line, `-----END ...-----`, can stay. A reply that is not
  streamed has none of these limits. `/v1/guard/rehydrate/stream` knows only the `carry` and the `text`
  of the step: a password or key found by its label is replaced when the label is on the same line and
  starts at most `RESPONSE_PII_SCAN_WINDOW` less 8 characters before the value (56 by default), and never
  more than 72. The gateway must send the `carry` back unchanged. Labels in names such as `max_tokens`,
  `page_token`, `next_token`, `eos_token`, `public_key` and `sort_key` are not secret labels. In a URL a `/`, `?`,
  `#` or space in the password must be percent-encoded, as the URL standard requires; written
  raw, the password is not found. It is also not found when it holds a raw `'`, `"`, `<`, `>`,
  `` ` ``, `\`, `{` or `]`, starts with `$` or `[`, holds a `%` not followed by two hex digits,
  or is longer than 256 characters, nor when the host after the `@` does not start with a letter, a digit or `[`
  (`${DB_HOST}`, `{{ host }}`, `%s`, `_db`). A
  variable, a template (`${DB_PASS}`, `{{ pw }}`, `%s`), a masked value (`****`, `xxxx`) and the
  word `password` are left alone. When the host name holds a dot followed by two or more letters
  (`db.example.com`, `db.internal`) and the password ends in a letter, a digit or `.`, `_`, `%`,
  `+` or `-` (`postgres://app:Win!ter2025@db.example.com`), the `EMAIL` rule reads that end of the
  password and the host as an address, so the host is replaced too, as before. A password made
  only of those characters is then replaced whole, with the host, as `EMAIL`. A password that is also an IP address, a phone
  number, a key or a token keeps that type. In `https://host:443,ops@example.com` the text between the colon and the `@` (`443,ops`) is replaced as a URL password and the rest of the address as `EMAIL`: no part of the address is sent, and the reply gets the original text back. In tags and stateless crypto mode the stand-in is
  written in brackets, which Python's `urllib.parse` refuses in a URL; synthetic mode gives plain
  URL text.
- In settings files and code a `PASSWORD` or a key is also found where another sign ties it to its name: a
  second field that is called the value (`name: DB_PASSWORD` and `value: ...`, in YAML, JSON, Terraform and
  XML attributes), an XML element (`<password>...</password>`), the next argument of a call
  (`getenv("DB_PASSWORD", "...")`), a fallback (`process.env.DB_PASSWORD || "..."`), a setter
  (`setPassword("...")`), a space after `ENV` or `SetEnv`, the heading of a column (CSV, tabs, Markdown), a
  line of `.pgpass`, and `password = ...` alone in its line. What `cat -n`, `grep`, a patch or a
  mail writes before each line does not hide it. NOT found there: a value with a space in it, a
  value that comes before its name (`value="..." name="password"`), a heading that is no single name
  (`Initial password`), a table of fixed width or without a heading, and, where the sign does not say that a
  value follows (the text of `<string name="db_password">`, a Markdown table, a lower-case name before `||`, a
  function that only names a password), a value of letters only. `password = sunshine` is found under a
  `[section]` of an ini file only, because in code it names a variable.
- A password, key, date of birth, address, phone, SSN or card number that is found by what
  stands beside it (a label, a heading, the name of its JSON field) is also replaced where the
  same value of 4 characters or more stands alone in any other text of the request, and in later
  requests of the same session (`DB_PASS=Winter2025!` and later `log in with Winter2025!`). The
  other place must have the value exactly as it was found: `555 0132` is not `5550132`. NOT
  replaced in other messages: a value of letters only, or of words of letters joined by one
  space, dot, comma, apostrophe, slash or hyphen (`password: summer`), a day without a year, a
  number of fewer than six digits (a year, or a PIN such as `4821` repeated without its label), and a
  value inside a longer word or number. A number in a typed JSON field (`"id": 5550132` in an
  Anthropic tool input) is checked for a card only. In JSON that is text, such as the arguments of
  an OpenAI tool call, a known number is replaced like any other, and the text stays valid JSON. In the
  same text a password, key, date or address of 8 characters or more is replaced also when it
  is one of these. A password that is a plain word is not, when the same text names an image, a user or a
  database with that word (`image: postgres:16`, `POSTGRES_PASSWORD: postgres`): there only the labelled one
  is replaced. A password such as `482913` is replaced also where 482913 is a count. A request
  body with `"jsonrpc": "2.0"` on a provider route is read one string at a time. The text
  inside an attached base64 file is not such other text: a password with no label there is sent,
  also when a label elsewhere in the same request gives it away.
- A date of birth is found only right after a label that says what it is (`DOB:`, `date of
  birth`, `birthdate`, `born on`, type `DATE_OF_BIRTH`), in English and, from 1.18.0, in German, French,
  Italian, Spanish, Dutch and Polish; in other languages it is NOT found, nor after a word for "birthday" in
  French, Italian, Spanish, Dutch or Polish. Its synthetic stand-in is written the US way
  (`04/25/1970`) or as an ISO date, whatever the language. A label that starts a line in JSON text that is
  itself inside JSON text (`\\nDOB: 03/12/1980`) is not read. A date before its label
  (`1980-03-12 (DOB)`), on the line after it, in a table cell under a `DOB` heading, or as the
  value of a JSON field named `dob` that is not itself inside text is NOT found, nor are other dates
  about a person (admission, discharge, death). A labelled date that is not a date of birth
  (`Born on: 2019-01-01` for a project) is replaced.
- A date of birth typed as an answer to a question is sent. The question before an answer is read
  for numbers only. When an assistant message asks "What is your date of birth?" and the user's
  message holds only the date (`03/12/1980`), the date reaches the provider. It is replaced when the
  label stands in the same message (`DOB: 03/12/1980`), or when the same date was replaced elsewhere
  in the request or earlier in the session.
- A postal address (type `POSTAL_ADDRESS`) is found in the US shape: house number, capitalised
  street name, street type, then a unit and a US city, state and ZIP code when they follow, and a
  PO box. From 1.18.0 it is also found as it is written in Germany, France, Italy, Spain, the
  Netherlands and Poland, in text values and replies. There a street needs a word that names one
  (`Lindenstraße 12`, `12 rue de la Paix`, `ul. Lipowa 12`). One with no such word (`Finkenschlag 22`,
  `Norwida 14`, `Klonowa 12`: usual in Poland) is found only with its postcode and town right after it,
  a label (`Adresse:`), the heading of its column or the name of its JSON field. NOT found: a street and a
  house number in two JSON fields, a postcode and a town apart from the street (in a field, a column or a
  labelled line of their own), a street in small letters with no postcode (but for the commonest), a
  number in words, a kilometre, most Mannheim squares (`Q7, 24`), a Postfach, and a floor described in
  words after the street. Of 180 everyday texts written by someone who had not seen the patterns, 167 had
  the street and number replaced whole (24 of 30 in Polish), and none of 320 ordinary ones was changed. In
  some 80,000 sentences of news and Wikipedia text, four things that are no address were replaced. A game,
  a product or a road named like a street (`Plaza Mayor 2`) is replaced. In synthetic mode the provider sees
  the country; the floor is left out of the stand-in. Each line of an address is replaced on its own, a US one too, so the line
  breaks stay.
  Other countries' orders, a street with no house number, a misspelt street type, and a
  city, state or ZIP code on its own are NOT found. A title-case phrase with an address's shape
  (`Page 3 Section Lane`, `the 4 Main St matches`) is replaced.
- A VAT number (type `VAT_NUMBER`, from 1.18.0) is found for Germany, France, Italy, Spain, the
  Netherlands and Poland only. NOT found: a number with no country code that no label, heading, JSON field
  name or question names (`Acme, 01234567890`), a German, French, Italian or Polish number with a mistyped
  digit that nothing names, a number in small letters that nothing names, and a number written as a JSON
  number. When the label is not right before the number (`the VAT number of Acme is 01234567890`), the check
  digit has to be right here too. France and Spain do not publish the check rule of their VAT numbers, so of
  a French number only the SIREN is checked and of a Spanish company's number only the shape. A part number
  that is written like one (`DE` and nine digits) is replaced in about one case in ten, where the check digit
  is right by chance. In synthetic mode the provider sees the country and gets a number with a wrong check
  digit.
- The Tier 1 formats added in 1.9.0 are found in text values. JSON object keys, request
  headers, session ids, MCP tool names and JSON paths are read with the 1.8.0 formats. The
  identifiers, type tags, model names, signatures and media fields of a request body are read
  with the Tier 1 formats only, without the entropy tier: a key that text finds only by its
  entropy is forwarded there. Google API keys (`AIza`), Stripe secret, restricted and webhook keys
  (`sk_live_`, `sk_test_`, `rk_`, `whsec_`), Hugging Face tokens (`hf_`, `api_org_`) and GitLab
  tokens (`glpat-` and the other `gl..-` prefixes) are found by their prefix since this release, in
  text values and replies only, like other formats added after 1.8.0. There
  a phone number, an IP address, a URL password or a digit run that is not a card number is not
  replaced (an id is not a phone number). A card number written as a bare digit run counts there only as the
  whole value, so `ref-4111111111111111` in an id is forwarded. A value glued to a word by
  `_` (`call_<SSN>`) is not found, as in text.
  Base64, percent-encoded and HTML-entity text is decoded and checked for the 1.8.0 formats
  only, and the edge check of an attachment counts the 1.8.0 formats only.
- A German Steuer-ID (`DE_TAX_ID`), a Dutch BSN (`NL_BSN`), a Polish PESEL (`PL_PESEL`) and a Polish NIP
  (`VAT_NUMBER`), from 1.18.0, are found only where a word names them: right before the number, in the
  heading, the JSON field name or the question, or a few words away when the check digit is right. NOT
  found: one that nothing names, one named only by a word in another language ("tax ID", which still makes
  many of them a `PHONE`), a mistyped one a few words from its label, the older German Steuernummer, and one
  written as a JSON number.
- A run of encoded text longer than 8,192 characters (base64, percent-encoded or HTML-entity) is not
  decoded as a whole. Only its first 256 and last 256 characters are decoded and checked. A value in the
  middle of such a run is not found by the decoders.
- With synthetic masking, when two detected values touch each other and a letter or digit
  follows directly (a key glued to a private-key header glued to a word), the reply may keep
  the stand-in: it reads as part of a longer word. With `ENABLE_RESPONSE_PII_REDACTION` on, a
  streamed reply may keep a bracket tag there too. Both values are still replaced in the
  request.
- With synthetic masking, a stand-in in a reply is restored only where it is no part of a longer
  word. A stand-in that holds a digit, an `@` or a `_` (a card, a phone number, an e-mail address, a
  key) stays when an ASCII letter, a digit `0` to `9` or `_` touches it. A stand-in that is a plain
  word (a name) stays also beside a Latin letter with an accent or a digit of any script. Beside a
  letter of another script both are restored: `для Peterа`, `คุณPeterครับ`. So a word that mixes Latin and
  another script and starts or ends with a stand-in name (`Peterетинг`) gets the real name in that place.
  A key stand-in that happens to hold no digit (about 5 in 1,000) is read as a plain word.
- Phone numbers written the national way in Germany, France, Italy, Spain, the Netherlands and Poland (from 1.18.0)
  are found by their groups when these are rare elsewhere (`06 12 34 56 78`, `612 34 56 78`, `(030) 901820`), and
  otherwise only with a word near them that says it is a phone number. Of 120 texts written by someone who had not
  seen the patterns, 105 had the number replaced whole (53 before this version): 85 of 90 with such a word near the
  number, 20 of 30 with none. Of 150 texts with other numbers, 11 had one replaced as a phone, 10 before. NOT found:
  nine digits in threes or in one run with no such word (`Dani 649 123 456`: usual in Spain and Poland), a German or
  Italian landline with none (`0228 123456`), short service numbers (`0900-1234`), and a word that is not in the
  lists. Other countries' national forms are not read. A line that holds only five pairs of digits, the first with a
  0, or four groups of three, two, two and two digits, is replaced. In a reply (`ENABLE_RESPONSE_PII_REDACTION`) only
  the first kind is found, and a word before it that says it is another number is not read.
- A synthetic stand-in for a phone number is written like the number, so the provider sees that form:
  the number of digits in each group, the brackets and a `+`, which can tell the country. A country
  code of one digit after a `+` or before a separator is drawn from the only two there are, `1` and
  `7`. A US number in one run with its `1` and no `+` (`14155550132`) gets a stand-in that starts with
  `1`, `336` or `346`. An international number with eight digits in its last group, and some with seven
  (`+49 151 50211750`, `+353 87 1234567`), is found as two values, each with its own stand-in, so the
  two together are not written like the number. A mobile number with its
  country code in one run and no `+` (`919876543210`) gets other digits at random. The reply gets the
  number back, but the detector may not read that stand-in as a phone number when a client sends it.
  A number such as `49 151 50211750` is read as a card number and gets a card stand-in.
- The number of a passport or a national identity card (types `PASSPORT_NUMBER` and `ID_CARD_NUMBER`, from 1.18.0)
  is found only where a word names it, in English, German, French, Italian, Spanish, Dutch or Polish. Of 90 texts
  written by someone who had not seen the patterns, 82 had the number replaced, and 2 of 100 texts with no such number
  were changed (both held the Spanish word `soporte`, which now needs `número de` or a colon). NOT found: a number
  with no label, one named only by `document number` or `ID number`, one whose label is more than 48 characters away,
  one in groups other than the usual ones, and, a few words from its label, one that is digits only. Driving licences
  and residence permits are not covered. We found no official text with the form of the numbers of France, Italy and
  Poland; the forms in wide use are read there.
- A synthetic stand-in for an IBAN shows the provider the country and which characters are letters.
  Its check digits are valid, but a bank code or a check digit inside the national part is not. It is
  written without spaces, and a model that writes it in groups of four changes it, so it is not
  restored. An amount or a date after an IBAN with only a space between (`... 500 EUR`) is read as part
  of it: the provider does not see that number, and the reply gets it back with the IBAN.
- A setting whose name does not say password, key or token and whose value is made of words
  (`CMAKE_BUILD_TYPE=RelWithDebInfo`, `AWS_PROFILE=acme-gbl-admin`) is sent, so a passphrase of words with such a name is
  sent too. The digits in a UUID are sent, also next to a word such as `key`; after a label (`api_key: <uuid>`) the whole
  UUID is replaced. `REDACT_LOOKALIKES=true` replaces them as before.
- A synthetic stand-in for a token with a known prefix (`ghp_`, `sk-`, `xoxb-`) shows the provider the
  kind of the token and whether it is made of digits, small letters or capitals. It keeps the public
  prefix and not the length: it is 20 characters long (`sk-ant-api03-...` gets `sk-ant-...`). A JWT, a private
  key and a key with no known prefix that is not plain hex still get a stand-in that looks like an AWS access
  key id.
- The digits right after the point of a decimal number (`0.4111111111111111`) are sent, whatever they look like, in a
  CSV too (`12,0.4111111111111111`), and with a decimal comma in a table with semicolons or tabs (`12;0,4111111111111111`),
  unless they are a valid card with a card word near it. `REDACT_LOOKALIKES=true` replaces them.
- The international phone format also matches a signed amount written in digit groups
  (`+13 985 888 230`, `+516-702-346-110`), which is redacted as `PHONE`. No setting turns off
  this format alone; a policy profile without `PHONE` stops every phone format for the client
  keys mapped to it, and `PAYLOAD_PROTECTED_KEYS` can exempt a field.
- The entry above on the VAT numbers of six countries is about those six only. The numbers of the other 21 EU
  member states (type `VAT_NUMBER`, from 1.18.0) are found too, with their country
  code when the check digit is right, and after a label. Of 105 everyday texts written by someone who had not seen
  the patterns, 94 had the number replaced as `VAT_NUMBER` and 2 more as `PHONE` (3 of 105 were found before this
  version, as another type), and none of 100 texts with other numbers was changed. NOT found: a number with a
  mistyped digit or in small letters that nothing names, one with no country code that nothing names, one named only
  by a word that is not in the list (`tax registration number`), a Romanian number of fewer than six digits that
  nothing names, and one written as a JSON number. We found no official text with the check rule of Bulgaria, Cyprus,
  the Czech Republic, Greece, Latvia, Malta and Romania. The rules in wide use are applied there, so a real number
  that they refuse is found only after a label.
- Custom rules inherit the quality and scope of the supplied patterns.
- A number in exactly four parts is sent as written in request text where the syntax says that it is a version:
  the value of a field whose name ends in `version` (`AssemblyVersion("1.0.0.0")`, `Version=13.0.0.0`,
  `"version": "1.2.3.4"`), a pinned package (`opencv-python==4.9.0.80`), the file name of a wheel or a NuGet
  package, and a browser in a user agent (`Chrome/131.0.0.0`). A real IPv4 address written in such a place is sent
  too. In a sentence (`version 1.2.3.4`) and in a list of packages (`opencv-python 4.9.0.80`) the number is
  replaced as an IP address. `REDACT_LOOKALIKES=true` replaces it everywhere.
- A long hex string that stands alone, such as the output of `git rev-parse HEAD`, is replaced as a
  secret key: many keys look like that. The reply gets the original back, also where the model writes
  only the first seven or more characters. A hash that the same request already sends as
  `commit <hash>` before that place is sent as written. `git log --oneline` shows only the first
  characters, so after it the whole hash is still replaced, and the model can say that the two differ.
- A private network written with its size (`10.0.0.0/16`, `fd00:10:1::/48`, `192.168.4.0 255.255.255.0`) is sent as
  written, so the provider sees how your networks are divided. A single address, a private one too
  (`10.0.0.5`, `10.0.0.5/16`), and a public network are replaced. `REDACT_LOOKALIKES=true` replaces them all. Subnet
  masks, addresses that start with `0.` and `169.254.169.254` name no machine and are always sent.

## The privacy boundary is configured, not universal

- A configured-upstream test observes the serialized request presented to the selected upstream
  client. It is not packet capture and does not establish that other processes, SDKs, routes,
  telemetry, logs, plugins, or direct connections cannot transmit data.
- Traffic must actually be routed through the proxy. Network policy, identity, DNS, ingress,
  service-mesh, and egress controls are required where bypass prevention matters.
- “Zero egress” in project reports means that declared raw protected fixtures were absent at that
  tested boundary. It does not mean the proxy makes no network requests.
- In a role of `policies.yaml`, the names are checked at start-up, and so are the values of settings that
  take one of a fixed set of words, such as `SHIELD_FAILURE_MODE`. Every other value is used as written: a
  number, a list or a text that the global setting would refuse does not stop the start, and `"false"` in
  quotes turns a true or false setting on. A number in quotes can make every request of that role fail:
  with `ENABLE_RATE_LIMITING=true`, `RATE_LIMIT_RPM: "60"` gives `HTTP 500`. Write numbers without quotes.
- Bedrock signing (`BEDROCK_AUTH=sigv4`) has not been tested against a live Bedrock endpoint. Check one
  real call against your models before production.
- The agent loop breaker finds a loop whose conversation grows only in the OpenAI Chat Completions and
  Ollama chat shapes. In the Anthropic Messages, OpenAI Responses, Gemini and Bedrock Converse shapes it
  compares the whole body, so it misses a loop when each step adds to the conversation.

## Storage and memory depend on mode and deployment

- Stateless crypto avoids a mapping database but plaintext still exists in process memory during
  transformation. Keys, crash dumps, swap, observability, and runtime administration remain in
  scope.
- Real values in Redis are in clear text unless `STORED_VALUES_ENCRYPTION_KEYS` is set. With it, stand-ins, the number and
  length of values, session ids and key fingerprints stay readable, and a value in clear text that someone else writes to Redis is still
  read. A value whose key was removed from the list is not restored. In process memory values are never encrypted.
- In-memory mappings live until cleanup, expiry, or process termination. Redis TTL makes keys
  eligible for expiry; it does not prove secure erasure from allocator memory, persistence files,
  replicas, backups, or snapshots.
- The package does not establish “zero data liability” or a universal process-RSS ceiling.
- **The streaming output ceiling is an anti-amplification bound, not an absolute memory cap, and
  two questions about it are open.** A single expanded streaming piece is limited to
  `MAX_PAYLOAD_SIZE_BYTES + MAX_SSE_LINE_LENGTH` (11 MiB by default), which fails closed on
  repeated-token amplification. But (1) that couples the output ceiling to the request-size
  limit, so raising the request limit raises the amplification ceiling with it, and (2) the
  rationale - "at most one accepted request's originals plus one accepted line of framing" -
  assumes every vault original arrived in the accepted request, which is unverified for
  session-scoped or custom vault population. Both are open policy questions, recorded here
  because they bound what the conformance profile's `memory_bounded` check means for this
  implementation. Neither is a known defect; neither has been closed.

- Redis cluster mode does not work. The proxy uses one Redis connection, not a cluster client. Use a
  replication group with cluster mode disabled.

## Cryptography has explicit key and token contracts

- `SHIELD_ENCRYPTION_KEY` is operator-provided key material for supported stateless encryption
  paths. Missing or invalid required key material fails startup or the applicable request path.
- AES-GCM rehydration requires the correct key, associated data, and an intact token. Model or
  middleware transformation can make recovery impossible.
- Application known-answer tests are not FIPS 140-3 module validation. Key generation, custody,
  access, rotation, revocation, backup, and destruction remain deployment responsibilities.

## Rehydration and structured output are conditional

- From 1.18.0, a stand-in in another layout is recognised when all of it is there, and the value comes
  back in the layout the model chose. That holds for phone numbers, card numbers and other numbers of
  seven digits or more (other separators, brackets or none, with or without the country code), IBANs (with
  or without blanks, small letters) and e-mail addresses (capitals, `%40`, a backslash
  before a dot). Not recognised are:
  - A part of a value: the area code, the name or the domain of an e-mail address alone, the first digits
    of a card. The reader sees that part of the made-up value. The last four digits of a card are right:
    a made-up card ends in the same four, so the provider sees them. That holds for a number with a valid
    check digit, written without separators or in the groups of a card.
  - A value in words or changed: "ana at example dot com", a date in another order, the next IP address
    or its network (`/24`), a name in capitals.
  - A number with another number right beside it (`12-415.555.0132`, `4155550132-22`), and one of seven to
    nine digits with any other number beside it. It can be a part of something longer.
- Rehydration covers registered substitutions that survive in the inspected response path.
  Paraphrased, truncated, encoded, or omitted values may not match.
- A real model does rewrite stand-ins, and in `SYNTHETIC` mode the reader can then see a realistic
  value that is not the real one; see
  [what a real model does with stand-ins](website/docs/features/data-protection-pii-redaction/4-mode-per-request-masking-pipeline.md#what-a-real-model-does-with-stand-ins).
- A value that is found is read, kept and restored in its normalized form (Unicode NFKC): a phone
  number in full-width digits comes back in plain ones, and one with no-break spaces with plain
  spaces. The text around it is forwarded as written. In a name of a field and in an identifier
  such as a file name, the text around the value is normalized too.
  Zero-width and other invisible characters are removed from the text values that are scanned as
  text, except the mark (U+FEFF) at the start of a file, a zero-width joiner in an emoji sequence, and a joiner or non-joiner in a word of
  Arabic, Persian, an Indian language, Burmese or Khmer. They are not removed from a base64 `data:` URI in which nothing is found, in the part
  before the comma (a `name=` parameter, for example) or in the decoded text: it is forwarded as
  written. A `data:` URI of binary data, an image for example, is forwarded as written too. If
  something is found in the decoded text, the part before the comma loses them.
- A day, or a day and a time, in one run as the name of a build or a file has them (`v0.0.0-20240606120523-5a60cdf6a761`,
  `app:20240205-244401`) is sent, unless a phone or card word is near it. Another number in such a name can still be
  replaced (`app-2173319757-9rv56`, like a US phone), with the letters after it, and comes back in the reply.
- Identifiers embedded in a URL are redacted like any other span, so a link carrying an email or a
  card-length digit run reaches the provider with that segment replaced. A reply that repeats the
  link exactly gets the original back. A reply that changes it, or that builds a new URL with a
  replaced value, shows a placeholder in the URL (see the next item), and a model asked to act on
  the URL sees the replaced form. There is no URL entity type: hostnames and ordinary path segments are
  never rewritten.
- In a reply, a stand-in inside a URL is not restored, because a client that loads or opens the URL
  sends what is in it to a server the provider chose. What a reader sees there is a placeholder: the
  tag (`[EMAIL_1]`) or the token (`[ENC_v2_...]`) as it is, and in `SYNTHETIC` mode a marker with the
  type (`[EMAIL_REDACTED]`, or `[REDACTED]` when the type is not known) in place of the made-up value,
  so nobody takes that for a real one. The same goes for a made-up value in another layout, such as
  `name%40example.com`. This holds for links, images, HTML and plain text, for
  whole replies and streams, in every mode that restores. No setting turns it off. A URL is read as
  `scheme://...` with any scheme, `http:` or `https:` before a host, or two or more slashes
  before a host (`//host...`, where a backslash next to a slash counts as one), up to the next
  space, line break or tab. One that opens right after a quote or `<` runs to the matching quote or
  `>`, and when a link or image starts inside it, to the end of that one too. So a value written right
  after a URL with no space between them is not restored either, nor is
  one right after a comment sign (`//Name`). A line of a CSV file with a web address and then a name
  or an email is the common case. In tool-call arguments the end of the JSON
  string also ends the URL.
- A value inside a link or image address of an HTML tag shows a placeholder, also in a relative link
  such as `/users/NAME`; `mailto:` and `tel:` links keep the value, and so does an address that is
  wholly a URL the caller sent (see below). The name of the attribute decides: `href`, `src`,
  `srcset` and `style` on any tag, and others on their own tag, such as `action` on `form`, `data` on
  `object` and `content` on `meta`. In the text of a `<style>` element a value in `url(`, `src(`,
  `image(` or `image-set(`, or in a string after one of them or `@import`, shows a placeholder too. Text
  between other tags and attributes such as `title` and `alt` follow the rule above.
- A value inside the address of a Markdown link or image shows a placeholder, also in a relative link
  such as `/users/NAME`, and so does one in the title of the link or in the address of a definition
  (`[1]: address`). `mailto:` and `tel:` links keep the value, and so does an address that is wholly a
  URL the caller sent. A value that comes first in the address is restored too, because the address
  then names no server: a labelled line such as `[Speaker 1]: NAME` keeps its value. Code in which a
  call follows a square bracket at once, as in `handlers[name]` and then `("NAME")`, is written like a
  link, so a value there that something else precedes, here the quote, shows a placeholder.
- The host of a URL is restored when it is an IP address and nothing else, as in
  `http://10.0.0.5:8080/health`: the client then connects to that address and to no other server. The
  rest of such a URL follows the rule above. Host names are never replaced, so they need no exception.
- The other exception is a URL the caller sent, or the address of a link, an image or an HTML tag there, a
  relative one included. The proxy remembers, per session, those of the request in which it replaced a value, as the provider received them: the newest 256, up to 2,048
  characters each and 65,536 in all. A reply gets the values back in exactly such a URL, when a space,
  punctuation, an HTML tag or an escape of source code (`\n`) follows it. Source code in a tool call
  can hold a whole file in one string, with `\n` for its line breaks. There a value in a line after a URL
  is restored when the caller sent a line that starts the same, up to the value: the newest 4,096 are
  remembered. In an answer it shows a placeholder, because a link that a client shows can read on over
  the `\n`. In a stream,
  the rest of the reply waits while a URL can still become one of these. The URLs are kept with
  the session: in Redis with `REDIS_URL`, so every replica knows them, else in the memory of the one
  process. A request without a session id, and `STATELESS_CRYPTO` mode, have no stored session. There
  only the URLs of the same request count (and of the earlier turns that `previous_response_id` names), and `/v1/guard/rehydrate`, which is a request of its own,
  shows a placeholder in every URL. While an earlier version uses the same Redis, a URL that it
  received is not known.
- The rule reads URL text only. An address without a scheme (`www.example.com/...`) or a `mailto:` link
  is not read as a URL, so values in it are restored. A regular expression written between slashes
  with a backslash right after the first slash (`/\bName\b/`) reads as a URL, so a value in it shows
  a placeholder.
  The arguments of a tool call are restored outside URLs, and a tool that sends them somewhere sends
  the values.
- The Envoy `ext_proc` listener reads a streamed reply as events, with the same reader as the HTTP
  proxy. An event in which a value is restored is written again, so the spaces in its JSON can
  differ from the provider's. Any other reply, also a Gemini reply that arrives as one JSON array,
  is held until it is complete and restored as a reply that is not streamed.
- A URL is read within one text field. One that starts in one content block or field of a reply and
  goes on in the next is not seen as one URL.
- AST mutation preserves valid JSON for supported values, but it can change schema types for some
  array leaves. Schema rewriting does not force a model or provider to echo context fields.
- Provider adapters cover documented subsets. Tool calls, structured output, multimodal blocks,
  streaming events, errors, retries, cancellation, and model semantics require pinned integration
  tests.
- The OpenAI-to-Claude conversion (a `chat/completions` request converted into the Anthropic
  Messages format) translates text, system messages and function tools (`tools`, `tool_choice`,
  `parallel_tool_calls`, assistant `tool_calls`, `tool` messages, and the older `functions` and
  `function_call`). It does not translate images, tools of another type (such as `custom` tools,
  which are left out with one warning per process), or settings it does not list, such as `stop`,
  `response_format` or `reasoning_effort`. A tool call whose `arguments` is not a JSON object is
  refused with HTTP 400. A request is converted when it carries `X-Shield-Provider: anthropic`,
  when it is bound for an Anthropic host with a Claude model name, or when
  `DEFAULT_UPSTREAM_PROVIDER` is `anthropic`, so for a gateway that speaks the OpenAI format keep
  that setting at `openai`.
- Values in a system prompt are replaced one way, on purpose. If the model repeats one, the
  client sees the stand-in, not the original. With synthetic stand-ins, the default, that is a
  made-up address or phone number that looks real, so a support address in the prompt reaches the
  customer as another one. List your own contact details in `REDACTION_ALLOW_VALUES`, or set
  `SYSTEM_PROMPT_VALUES=restore`. With `restore`, whoever reads the reply can get any value of the
  system prompt, and a text in a retrieved document can ask the model for one. Use it only
  when the prompt holds no other person's data and no key or password.
- Values in a tool description (every `description` and `title` inside `tools` and `functions`) are
  replaced one way too. `TOOL_DESCRIPTION_VALUES=restore` restores them, with the same exposure:
  whoever reads the reply can get any value of the tool descriptions, a key or password included.
- In a successful JSON reply that is not streamed, values are restored in every string, for
  every provider: Cohere, Bedrock and a provider this proxy does not know included. On a method
  other than POST, the reply is restored only when the request body carried values, as before.
  Sealed values go back exactly as the provider sent them: a thinking `signature`,
  `thoughtSignature`, `encrypted_content`, `redacted_thinking` data, encrypted reasoning, a
  citation's `encrypted_index`, and the `signature` and `redactedContent` of Bedrock reasoning.
  A tool argument with one of these names is the caller's own and is restored. Object keys are
  not restored, except the argument names of a tool call on the Gemini and Ollama native routes.
  A string that is JSON text gets the values escaped for JSON, so it still parses; JSON text
  inside JSON text is escaped once, so the inner text may not parse. With `STATELESS_CRYPTO`,
  a field named `arguments` is not restored, and other JSON text gets the values as they are,
  so a value with a double quote can leave it unparseable. A reply that nests objects or arrays
  more than 48 levels deep is restored as raw text instead, with a warning in the log: every
  value comes back, but a value with a double quote can leave the reply unparseable, and on the
  Gemini and Ollama native routes a value cut across two chunks of an array reply stays cut. An
  error reply (status 400 or above) keeps its stand-ins. A streamed reply is restored in the
  known fields of its format only; the items below list them for the native and Responses routes.
- The streamed reply to a JSON-RPC message on a provider route is read like any other
  stream, line by line. A value is restored only when its ciphertext (`_ctx_hash_<name>`) comes back
  in the same JSON object, in one event; a line that is not JSON leaves with the replacements. With
  `ENABLE_RESPONSE_PII_REDACTION` on, values are not restored in such a stream: the client gets the
  replacement or a `[..._REDACTED]` marker. A reply that is not streamed restores them.
- Log probabilities repeat the reply's text token by token, so where the proxy restores or
  redacts a text it removes the `logprobs` beside it (`logprobsResult` on Gemini), with every list in
  it: `null`, or an empty list on the Responses and Ollama APIs. In a stream this is decided event by event: an event
  whose text is changed, or partly held back, loses its token list and the others keep theirs. With
  `ENABLE_RESPONSE_PII_REDACTION` on, a stream carries no token list at all, because its text is
  always held back, and neither does a Gemini or Ollama reply. A reply on the other routes that is
  not streamed keeps its token list when nothing in it was changed.
- On the Gemini native routes (`:generateContent`, `:streamGenerateContent`) and the Ollama
  native routes (`/api/chat`, `/api/generate`), values are restored in Gemini candidate text and
  thought text, the strings in `functionCall.args` and `functionResponse.response`,
  `executableCode.code` and `codeExecutionResult.output`, and in Ollama `message.content`,
  `message.thinking`, `response`, `thinking` and the strings in `tool_calls[].function.arguments`.
  In a stream, other fields, such as grounding data and citations, are passed
  on as the provider sent them, and so is a Gemini function call streamed in parts
  (`partialArgs`). In a reply that is not streamed, they are restored too. The format is chosen
  by the path the client called; a reply on such a path without that format's own fields is
  restored like a reply on any other route. With `ENABLE_WATERMARKING` on, no watermark is
  added to these replies (1.8.0 appended one to an Ollama stream in a shape the ollama client
  cannot read). An error the proxy answers itself on these
  routes keeps the OpenAI error shape.
- On the Anthropic Messages API, values are restored in text, tool-call input, thinking and
  citations (`cited_text`, `document_title`, `title`, and the `source` of a search result). The
  character offsets of a citation (`start_char_index`, `end_char_index`) are passed on as the
  provider sent them. They count characters of the document the provider saw, so they may not
  match the client's own text when a value in the document was replaced by a stand-in of another
  length. In a stream, the results of server tools (web search, web fetch, code execution), MCP
  tool results, `stop_sequence`, and a citation's `url` and other fields are passed on as the
  provider sent them. In a reply that is not streamed they are restored like every other string
  (not inside a URL, see above), except the sealed `encrypted_index`.
- On the OpenAI Responses API, values are restored in message text, refusals, reasoning
  text, function-call arguments, custom tool input, `local_shell_call` commands and
  `output_text`. In a stream, values in other output items, such as the queries of a web or
  file search call, are passed on as the provider sent them. A streamed delta event with more than 65,536
  characters of text ends the stream with an error event, as on chat completions.
- `/v1/guard/rehydrate/stream` holds nothing between two calls, so a stand-in at the very start of a
  step is read without the text before it: it is restored also when it is the end of a longer word.
- In a reply, the `http://` or `https://` address of an inline Markdown image is replaced with
  `[IMAGE_EXFILTRATION_BLOCKED]` when it holds a value of the session of four characters or more, or
  its stand-in, because a client that shows the image fetches the address. An address that the caller
  sent is shown as it was, when the reply repeats it exactly. So is an address that the provider wrote
  out with a value of plain words in it, and with no stand-in: after `POSTGRES_PASSWORD: test` that is the
  word "test" in the address of a badge, and not the password. The address is read as
  written and in the usual encodings. An address that holds no value is shown, also with a query
  (a chart, a resized photo, a signed storage link). A short number of the session that turns up
  inside a long signature or id does not count. A stream holds the text back from the `![` until
  the address is complete, the line ends or 2,048 characters are held. An image longer than 2,048
  characters, counted with the values restored, is not checked in a stream. Other written forms of
  an image and replies in `STATELESS_CRYPTO` mode do not get this replacement: they show a
  placeholder in the address, as every URL does. The same goes on `/v1/guard/rehydrate/stream` for
  an image cut between its `!` and its `[`.
- `/v1/guard/rehydrate/stream` returns the text of an open image or URL as `carry` until it ends. In
  a step whose `text` and `carry` together have more than 2,048 characters it sends the text, and what
  comes in a later step is not seen as part of that URL.
- In a stream, each `data:` line is read on its own and sent on at once. A line that is not JSON
  is handled as text: every stand-in that is whole in it is restored, and with
  `ENABLE_RESPONSE_PII_REDACTION` on it is scanned. An event written over several `data:` lines,
  none of them JSON by itself, is handled that way line by line. A stand-in cut between two such
  lines stays cut. A value the model cuts between two such lines, with no line break or other text
  in between, loses only its second part; on the native Gemini and Ollama routes it is not found.
  A value cut between such a line and a neighbouring ordinary event is not found. JSON escapes in
  such a line are not decoded for the scan. A line break in a restored value becomes a space
  there, and a restored value with a double quote can leave JSON written over several lines
  unparseable. The event after such a line is read as if nothing came before it.
- In a stream, an event that is a JSON list or string, or a JSON object that cannot be handled,
  ends the stream under `SHIELD_FAILURE_MODE=FAIL_CLOSED`, the default. Under `FAIL_OPEN` it is
  scanned and restored by itself and the stream goes on: a value cut between it and the event
  before or after it is not caught, text held from the event before it can arrive after it, and on the Responses route
  its own text can arrive twice.
  On the native Gemini and Ollama routes a list or string does not end the stream; it is scanned
  and restored by itself in both modes.
- A stream request that the provider answers with content type `application/json` and a body that
  opens a JSON object or array is handled as a reply that is not streamed: the client gets one body,
  with the provider's status and content type, after the whole body has arrived, and
  `MAX_UPSTREAM_RESPONSE_BYTES` applies to it. Newline-delimited JSON sent with that content type is
  therefore delivered at once, at the end; give it `application/x-ndjson` to keep it streaming. The
  Ollama routes always read line by line.
- A line of a stream that is not a `data:` line (a comment, a field name SSE does not define, a line
  of JSON) is restored and, with `ENABLE_RESPONSE_PII_REDACTION` on, scanned by itself. A stand-in
  cut across two such lines stays cut, and a value cut across two loses at most its second part.
  `event:`, `id:` and `retry:` lines are passed on as the provider sent them.
- With `ENABLE_RESPONSE_PII_REDACTION` on, a reply is read with the wider number and hash rules of
  earlier versions. An ordinary number (`Order 857436502`) or a hash that this request sent unchanged is
  left when the reply repeats it as written, whatever the reply says about it (`His SSN is 857436502`).
  It is replaced by a marker when the reply writes it in another way (invisible characters
  in it do not count), or beside another number, and
  when the request did not hold it in a text: a value only an earlier turn held, a bare number in a
  parsed tool input (Messages `tool_use.input`), a JSON-RPC body, or a value past the first 2,000 values
  or 65,536 characters of them in one request. `REDACT_LOOKALIKES=true` with `SYNTAX_HASHES=redact`
  replaces these values in the request too, and then the reply restores them, in a session also later.
- With `ENABLE_RESPONSE_PII_REDACTION` on, in a session that 1.7.3 stored in Redis and that is still
  alive after the upgrade, the reply scan cannot tell a stored name from other stored values, so an
  address that the model writes around such a name can be shown until the session expires (one hour
  without use by default, `SESSION_TTL_SECONDS`).
- With `ENABLE_RESPONSE_PII_REDACTION` on, an address that the model writes around the stand-in of a
  custom rule's kind (for example a rule that defines `LOCATION`) can be shown: only the stand-in of a
  person's name is read as a word.
- With `ENABLE_RESPONSE_PII_REDACTION` on, a `STATELESS_CRYPTO` token longer than 8,192 characters (a
  value of about 6,000) is not restored in a streamed reply.
- With `ENABLE_RESPONSE_PII_REDACTION` on, a marker in the place of a JSON number is written as a JSON
  string when the text is a JSON object or array from its start. JSON inside other text (a code block, a
  sentence before it) or inside a JSON string gets the bare marker. In the text of an MCP answer, and in
  a provider's error text, that is JSON, a marker in the place of a number is a JSON string with every setting.
- With `ENABLE_RESPONSE_PII_REDACTION` on, in a stream field beside the text (a refusal, a field the
  proxy does not know), nothing is held back. When a value is cut over two events, its first characters can
  be sent before it is recognised, and its last characters after its marker. A password of letters
  only that ends its event is shown when its label stood in an earlier event, because it can be the first
  word of ordinary text. A bare date or number after a text that ended with a label such as `password:` can
  get a marker, as it would in the text of a reply. Decoded tool arguments and citations are read alone.
- With `ENABLE_RESPONSE_PII_REDACTION` on, a short constant that repeats in every event of a stream,
  such as `"version":"1.0"` or a bare date, can be read together across events and replaced. A provider
  that repeats the whole answer in every event has it scanned whole each time, which costs time that
  grows with the answer.
- NaN and Infinity, which JSON does not have, are sent as `null` when a stream event is rewritten.
- With `ENABLE_CANARY_TRIPWIRE` on, the canary is added to chat completions and Messages
  requests only, not to a Responses API request.
- Query strings are forwarded in part on the provider routes. With the default `QUERY_FORWARD=allowlist`, a
  parameter reaches the provider only when its name is on the built-in list (for example `alt`,
  `api-version`, `beta`, `limit`, `after`, `pageToken`) or in `QUERY_FORWARD_ALLOW`, and its value is
  at most 256 characters and has the shape its name implies. Every other parameter is dropped. A
  parameter whose value holds personal data or a known key format is dropped too, with a
  `QUERY_PARAMETER_DROPPED` audit record (name and reason, never the value). A random-looking secret in a
  cursor or id cannot be told from a cursor and is forwarded. `QUERY_FORWARD=none` drops the whole
  query, as 1.8.0 did.
- A signed thinking block that a client sends back goes to the provider with the text the provider signed,
  values the model made up included. The proxy knows such a block by a hash, for `NEXT_TURN_VALUES_SECONDS`
  after its last use. A block whose text the client changed, and one the proxy does not know (any more), is
  scanned like any other text. This covers the `thinking` blocks of the Messages API (on Bedrock and Vertex AI
  too), `reasoningText` of Bedrock Converse, and `reasoning_details` and `thinking_blocks` with a signature. A
  summary beside encrypted reasoning (Responses API) and a Gemini thought are scanned.
- A value that only a later message gives away ("the token is abcd1234") is replaced from that turn on. An
  earlier message that holds it and went to the provider before goes out as it did then, so the chat and its
  prompt cache stay as they are. In a history that the proxy has not sent, the value is replaced everywhere.
- After a restart without Redis, or without `SHIELD_ENCRYPTION_KEY`, an earlier message can read otherwise than
  before. Claude's newer models refuse a request then, because their thinking is tied to the text before it.
  The proxy sends such a request once more without the earlier thinking: the chat goes on, but the model no
  longer sees what it thought before. `STATELESS_CRYPTO` and the Envoy listener give a value another stand-in in
  each request. With the first this happens on each turn, and the Envoy listener passes the refusal on.
  Anthropic's own API was not tried: the rule is taken from its documentation.
- `multipart/form-data` requests, such as file uploads, are refused with HTTP 400.
- Websocket requests, such as the Realtime API, are refused with HTTP 426, on the HTTP listener and on the Envoy
  `ext_proc` listener. Envoy itself refuses them, with its own answer, unless `upgrade_configs` allows them.
  That listener does not refuse another kind of upgrade, or a `CONNECT` tunnel, that you allow in Envoy.
- Gemini file uploads are refused with HTTP 400, as multipart uploads are: google-genai
  `files.upload`, any request to an upload path such as `/upload/v1beta/files`, and any
  request with an `x-goog-upload-*` header. Nothing of the request is read or sent to the
  provider. Google answers an upload's first request with an address on its own host, and the
  client sends the file there directly; earlier versions passed that address on, so the file
  reached the provider unscanned.
  The same holds on the Envoy ext_proc listener. No reply passes on `x-goog-upload-url` or
  `x-goog-upload-control-url`. To use a file anyway, upload it with a client that connects to
  Google directly, with an API key of the same Google project as the proxy's key (the file then
  reaches Google as it is), and name its `uri` in the request you send through the proxy.
- [Coding agents](website/docs/coding-agents.md) lists these limits for Claude Code, Codex CLI,
  Aider, Continue and Cline.

## A session id is a secret within a virtual key

- A session vault is found by the caller's virtual key and its `X-Session-ID`. Any caller that
  presents the same key and the same session id gets that session's values restored, through
  `/v1/guard/rehydrate` or in a reply. With `OVERRIDE_CLIENT_AUTH=true` every caller counts as
  the same key.
- Use a session id that no one else can guess or learn: a random value such as a UUID4, new for
  each conversation and never shared between users. Do not use a user name, an email address, a
  counter, or a conversation id that other users can see.
- The same holds for the id of a Responses API reply. For a request without `X-Session-ID` the proxy keeps
  the values under the id of the reply, for `NEXT_TURN_VALUES_SECONDS` after their last use (8 hours). A caller with the same key and the same
  role that names this id in `previous_response_id` can get them restored. Callers who send no key
  are not told apart, so nothing is kept for them. `KEEP_VALUES_FOR_NEXT_TURN=false` turns this off.
- When the values of that earlier turn have expired, or were dropped because the memory was full, a request that names it is refused with HTTP 400
  (`earlier_turn_expired`), unless `EXPIRED_TURN_POLICY=answer`. The proxy knows this from a hash that it keeps for
  30 days (`EXPIRED_TURN_MARKER_SECONDS`). The hash says only that a reply id of this caller once had values.
- When the proxy has neither the values nor that hash (another process without Redis, a restart without Redis, a
  Redis that fails, a turn from before the proxy), the request is answered and stand-ins of that turn are not
  restored. The reply has the header `X-Shield-Previous-Response: unknown`. The proxy
  cannot mark the stand-in in the text, because an invented value looks like any other value. In
  `STRUCTURAL_TAG` mode a tag of that turn can come back as a real value of the new turn, because the
  numbers of the tags start again.
- A stored reply that is fetched later gets its values back under the same conditions: `GET /v1/responses/{id}`, also for
  `"background": true`, `/input_items`, a cancel, and a chat completion with `"store": true`. When its values are not known, the
  reply has the same header, and in `SYNTHETIC` mode each personal value in it is shown as a marker such as `[EMAIL_REDACTED]`. An
  address or number that the model wrote itself is then hidden too. This also happens to an answer that never had
  a value of yours, for example when it is fetched more than 8 hours after its last use, or in a session
  (`X-Session-ID`) that holds no values. The markers are found by the same rules as personal data in a request, so a made-up value that these
  rules do not see stays.
  `EXPIRED_TURN_POLICY=answer` turns the markers off.
- Not restored without the text being sent again: values of a `conversation` object (and of its items, read with
  `GET /v1/conversations/{id}/items`), of an `item_reference`, of an Assistants API thread, of a list of stored chat
  completions (`GET /v1/chat/completions`) and of the reply to a change of one's metadata, and of the
  results of an Anthropic batch. The Anthropic SDKs fetch those results from the provider directly, so the proxy does not see them.
  On the Envoy listener no reply that is fetched later is restored. In all of these a made-up value can look real.
- Give each user or tenant who must not see another's values a virtual key of its own.
- Keep the proxy's port on localhost or a private network. The example compose files in this
  repository do.

## MCP and Envoy support are scoped

- `POST /v1/mcp` serves `initialize`, `ping`, `tools/list`, `tools/call`, `resources/read` and
  `notifications/initialized`. Prompts, `resources/list`, completions and other methods are not
  served. The protocol revision 2026-07-28, which has no `initialize`, is not served either: a
  client that knows only that revision cannot connect.
- The client always gets one JSON reply. When the MCP server answers with an event stream, its
  progress and log messages are dropped. A server that asks the client something during a call
  (sampling, elicitation, roots) gets no answer, and that call ends at the time limit. `GET` and
  `DELETE` on `/v1/mcp` get HTTP 405.
- `/v1/mcp` does not send the caller's own `Authorization` header to the MCP server, so a server
  that wants a token of each user cannot be used through it.
- Empty MCP allowlists deny every tool by default. `MCP_EMPTY_ALLOWLIST_MODE=BLOCKLIST_ONLY`
  explicitly changes that contract to permit every tool not named in `blocked_tools`; startup
  emits a critical warning for that permissive state. Verify the effective resolver, allowlist,
  blocklist, and egress policy before routing tool calls.
- The URL check on `/v1/mcp` reads URLs the way the common Python clients do, and a tool that uses
  another client can read some forms differently, so a host written in such a form can pass the check
  and `ALLOWLIST_ONLY` unread. These forms are a host that starts with a sign other than `_`, `-` or
  a closed brace, or that holds one (`*.example.com`, `$NAME.example.com`, `{x.example.com` without the
  closing brace), which is taken for a template; white space, a tab or a line break inside a host; and
  a quote or an angle bracket after the host in longer text. A host that is disguised behind a user
  name in a URL inside longer text is not read; only a value or key that is itself the URL is.
- The URL check on `/v1/mcp` never looks up a name from braces or from a range, which curl expands, or a
  name without a dot after a sign, because such text mostly is a template (`https://{self.host}/`,
  `https://__HOST__/`). Such a name passes also when it has a private address. Denied
  addresses, `localhost` or a name that ends in `.localhost`, and the metadata names of Google Cloud are
  refused there; with `ALLOWLIST_ONLY` so is a name with a
  dot from a list or a range, but not a single name in braces. A number in braces that names `0.0.0.0`
  or another address in `0.0.0.0/8` passes, as in `https://{0}/`.
- A name with a dot that starts with a sign (`http://_x.example.com/`), or that only some clients read
  because they map characters, passes the URL check on `/v1/mcp` when DNS says that it does not exist. A
  name that is created between the check and the call is not caught. The mapping follows the Unicode
  tables of the installed `idna` package, so a character newer than those tables is not mapped.
- With tool policies from OPA or Vault, the proxy sends the client's virtual key itself to that service,
  not a fingerprint: to OPA in the request body, to Vault in the URL path. Protect the logs of that
  service like the keys.
- Envoy `ext_proc` behavior depends on Envoy version, body modes, buffer limits, timeout/failure
  policy, UDS permissions, and the processor's supported protobuf contract.
- On Envoy `ext_proc` a request is refused with `HTTP 503` when the scan of its URL or body fails:
  unlike the HTTP listener, `SHIELD_FAILURE_MODE=FAIL_OPEN` has no text-level fallback there. When the
  scan of the headers fails, `FAIL_CLOSED` refuses the request with `HTTP 503`, and `FAIL_OPEN` removes
  the headers it could not scan and lets the request go on, as on the HTTP listener.
- On Envoy `ext_proc` any other error in the listener, or an answer later than Envoy's
  `message_timeout`, is left to Envoy's `failure_mode_allow`. With `false` Envoy answers `HTTP 500`, or
  `504` for the late answer, and forwards nothing. With `true` it forwards the request unprocessed.
- On Envoy `ext_proc` the listener sees only what Envoy sends it: with `request_body_mode: NONE` nothing
  in the body is replaced, and with `request_header_mode: SKIP` nothing in the URL and the headers.
- On Envoy `ext_proc` only text and JSON replies are read. A reply of another type, or one that is
  compressed although the listener removes `accept-encoding`, passes through as it is.
  That needs `response_header_mode: SEND`, as in the samples: without the headers of the reply the
  listener cannot tell its type, and can change its bytes.
- On Envoy `ext_proc` a reply that is not streamed and ends with HTTP trailers reaches the client as `200`
  with an empty body. Envoy drops the trailers of an HTTP/1.1 provider unless `enable_trailers` is set.

## Audit and attestation evidence is bounded

- Signed, hash-linked audit records are tamper-evident evidence supplied to the verifier. Default
  delivery is best effort and can drop under pressure. Durable local JSONL is not WORM storage.
- The audit log is not a record of every event. It has no record of a change to `config.yaml` or `.env`,
  of the caller's address, of an allowed `tools/list` or `resources/read`, or, on Envoy `ext_proc`, of
  values replaced in a body. Each process writes at most 60 `ACCESS_REFUSED` records a minute.
- Deleting an unanchored suffix cannot be detected from the shortened file alone. Immutable
  retention, external checkpoints, completeness monitoring, and independent key custody are
  separate controls.
- The `stream_digest_receipt` audit event signs a digest of response-stream bytes observed by
  the application. It is not an ingress receipt, packet capture, response header, or proof of all
  network behavior.

## Canary and watermark signals are not attribution

- Literal tripwires can be transformed, omitted, forged by a party with key access, or triggered
  accidentally. Earlier bytes cannot be recalled after a later match.
- Zero-width watermarks can be stripped or changed by normalization, copying, editors, messaging
  systems, accessibility tools, and document conversion. A surviving marker is a correlation
  signal, not proof of who disclosed content or why. Watermark identity fingerprints are scoped
  by the operator-supplied `SHIELD_WATERMARK_SECRET`; enabling watermarking without it fails
  startup.

## Performance and availability are environment-specific

- Published microbenchmarks exclude components stated in their report, commonly ASGI, HTTP/TLS,
  networks, provider/model time, concurrency, and durable audit I/O.
- **The published timing figures are local measurements, each on one machine.** They are:
  - the [median time per text](website/docs/features/detection-scorecard.md#totals) of the detector,
    next to Presidio and LLM Guard: 0.128 ms with default settings, 6.141 ms with the name model on
  - the [time added per turn](website/docs/coding-agents.md#added-time) in a long coding-agent
    session: 113 ms for a 208 KiB request, 23 ms with the scan cache on
  - the [request rate and median time](website/docs/features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner.md#several-workers)
    with the name model on and a stub provider
  - the [in-process stream operations](website/docs/conformance/results.md) of the conformance run,
    in microseconds

  None of them includes a real network or the provider's own time.
- **No speed multiplier or latency comparison against another gateway is published anywhere in
  this repository.** An earlier internal diagnostic produced some; its
  runner and raw samples were not retained and an independent re-measurement of one component
  found a materially different magnitude, so the numbers were withdrawn rather than caveated. A
  performance claim here requires a versioned runner committed to the repository, run end to end
  against every gateway compared, with its raw output published beside it.
- There is no universal latency, throughput, availability, or memory guarantee. Rate limits,
  retries, failover, connection pools, and graceful shutdown reduce selected risks
  but can still reject, duplicate, delay, or interrupt work.

## Compliance and certification are outside the package

- The project can support technical controls and evidence collection. It does not certify an
  organization or deployment as compliant with SOC 2, HIPAA, GDPR, PCI DSS, GLBA, the EU AI Act,
  NIST, ISO, or FIPS requirements.
- OSCAL exports, control mappings, signed receipts, and self-tests do not establish control design
  or operating effectiveness. Obtain organization-specific legal, security, privacy, and audit
  review.

## Evidence maturity

- Current published conformance results are maintainer self-tests unless labeled otherwise. No
  unaffiliated reproduction or production deployment should be inferred from a repository test.
- **Every published conformance row, including this project's own, reads `unreplicated`.** A
  target does not read as a verdict below 3 runs from 3 distinct submitters, and the maintainer's
  runs never count toward anyone's replication.
- Nothing binds a submitted conformance report to the run that produced it. The shipped
  fixture can also be passed by format-specific handling without a general detector. Both
  are documented limitations.
- Integration examples demonstrate configuration syntax and tested fixtures, not upstream
  maintainer endorsement or universal compatibility.
- Pending patent applications are not issued patents and make no representation about validity,
  scope, ownership disputes, or eventual grant.
