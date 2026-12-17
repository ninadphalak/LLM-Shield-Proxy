# Supported PII & Sensitive Data Types

[⬅️ Back to Features Catalog](/docs/features-overview)

LLM-Shield-Proxy uses a three-tier detection cascade. Tiers 1 and 2 rely on built-in structural patterns and entropy heuristics. Tier 3 utilizes an operator-supplied NER model, meaning its supported entities depend entirely on the model you deploy.

---

## 🛡️ Tier 1: Pre-Compiled Structured Patterns
Tier 1 uses highly optimized `google-re2` regular expressions to detect deterministic, structured data formats. These patterns flag structural shapes; they do not validate if an identifier (like a credit card or SSN) was actually issued or is active.

**Native Tier 1 Catalog:**
1. **`CREDIT_CARD`**: 13-19 digits with optional spaces or hyphens. Every matching run is redacted. While Luhn checksums and issuer prefixes are evaluated, they are only used for internal confidence scoring-a typo in a real card could fail Luhn, so we redact the shape regardless to prevent leaks. Note: a redaction span is never allowed to stop mid-way through a run of digits; it grows to cover the whole identifier.
2. **`SSN`**: US Social Security Number shapes (e.g., `XXX-XX-XXXX`), and the same number written with single spaces (`XXX XX XXXX`) when it follows the SSA's structural rules: no area `000`, `666` or `900`-`999`, no group `00`, no serial `0000`. Before 1.9.0 the spaced form was not redacted. Nine digits with no separator are redacted as `PHONE`. SSNs written one after another, joined by a dash or a space, are each redacted as an SSN. Before 1.9.0 two of them were redacted together as one `CREDIT_CARD`. Digits that follow an SSN and that the card rule also matched are still redacted, as `CREDIT_CARD`.
3. **`EMAIL`**: Standard email addresses. Domains are not validated against public-suffix lists, so non-routable domains will still match.
4. **`PHONE`**: Standard 7- or 10-digit domestic shapes with optional country codes. International numbers written with a leading `+`, a country code and groups of digits separated by a space or a dash (e.g., `+44 20 7946 0958`, `+33 1 42 68 53 07`, `+49 30 901820`, `+91 98765 43210`), 8 to 15 digits in all, are redacted whole. Before 1.9.0 they reached the provider, whole or with the country and area code left in. Numbers in other countries' domestic groupings without the `+` (e.g., `01 42 68 53 07`) are not detected. An extension written after the number (`x204`, `ext. 204`, `extension 204`) is redacted with it. Before 1.9.0 a number followed directly by `x204` was not redacted at all, and with ` ext. 204` the extension was left in the text. The international format also matches a signed amount written in digit groups, such as `+13 985 888 230` or `+516-702-346-110`, which is then redacted as `PHONE`. No setting turns off this format alone. A policy profile (`CUSTOM_REGEX_PATH`, `profiles` and `tenant_mappings`) whose `tier1_regex` list leaves out `PHONE` stops every phone format for the client keys mapped to it, and a field that must reach the provider unchanged can be named in `PAYLOAD_PROTECTED_KEYS`.
5. **`IP_ADDRESS`**: IPv4 and IPv6 network addresses. IPv6 is found since 1.10.0, in full and compressed form (`2001:db8::8a2e:370:7334`), with an IPv4 tail (`::ffff:192.0.2.1`), in upper or lower case, in brackets with a port (`[2001:db8::1]:443`) and in a URL. The address itself is replaced: brackets, a port, a zone id (`%eth0`) and a prefix length (`/64`) stay as written. An IPv6 candidate must parse as an address, hold a decimal digit and hold a group of three or four hex digits, so these are left alone: `::` and `::1`, short forms such as `1::2` or `a::b`, C++ and Rust scope operators, Python slices, times, MAC addresses and EUI-64 values written as two-digit groups, and colon-separated fingerprints. A real address written only in short groups (`1:2:3:4:5:6:7:8`) is not found either, nor is one written as `::` and one or two groups of decimal digits only (`2001::1`, `::1000`): that is how a Python slice with a bound of 100 or more (`[::100]`, `[1000::]`) and a passwd record with an empty field (`103:104::`) read. IPv4 loopback and private addresses are replaced as before. In synthetic mode an IPv6 address gets an IPv6 stand-in. IPv6 is a format added after 1.8.0, so it is found in text values and replies, not in JSON keys, headers, identifiers or decoded text. Since 1.11.0 an address followed by a dot and a port (`2001:db8::1.443`, as tcpdump and BSD netstat print it) is found, and the dot and the port stay as written, except where the phone rule reads the port and the digits next to it as one number. It does after a last group of three or four decimal digits and a four-digit port (`2001:db8::100.8080`), and in netstat lines where a four-digit port is followed by a space and an address that starts with four decimal digits (`2001:db8::5.8080 2001:db8::9.443`). There the port is replaced as `PHONE`, the port of the next address goes into that address's stand-in, and `REDACTION_ALLOW_VALUES` cannot keep an address the phone match runs into. With an IPv4 tail (`::ffff:192.0.2.1.443`) the port is replaced too, as the IPv4 rule did before. Two addresses joined by a single colon or dot (`2001:db8::1:2001:db8::2`) are replaced together, as one value. An address followed by a dot and anything but one port number up to 65535 is not found (`2001:db8::1.70000`, or a service name such as `2001:db8::1.https`), nor is an address whose last groups read as the start of an IPv4 tail (`2001:db8::ffff:1.443`), two joined addresses followed by a port (`2001:db8::1:2001:db8::2.443`), or a run of hex digits, colons and dots longer than 46 characters (two addresses written with all eight groups of four digits). `REDACTION_DISABLED_TYPES=IP_ADDRESS` turns off both IPv4 and IPv6; `DETECT_IPV6_ADDRESSES=false` turns off IPv6 alone.
6. **`AWS_API_KEY`**: AWS `AKIA`/`ASIA` access-key shapes, standard `sk-` API keys, OpenAI project, service-account and admin keys (`sk-proj-`, `sk-svcacct-`, `sk-admin-`), and Anthropic keys (`sk-ant-api03-...`), with up to 256 characters after the prefix. The key stops before `-sk-` and before `-----BEGIN`, so a private key written right after it is redacted whole, as a private key. Before 1.9.0 the prefixed keys were found only by the Tier 2 entropy check, when it was on. Also found by their prefix since this release: Google API keys (`AIza` and 35 characters), Stripe secret, restricted and webhook keys (`sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `whsec_`), Hugging Face tokens (`hf_`, `api_org_`) and GitLab tokens (`glpat-`, `gldt-`, `glrt-`, `glcbt-` and the other `gl..-` prefixes). These are formats added after 1.8.0: found in text values and replies, not in JSON keys, headers, identifiers or decoded text. A Stripe publishable key (`pk_`) is public and not part of this rule.
7. **`GITHUB_PAT`**: GitHub tokens: classic personal access tokens (`ghp_`), OAuth (`gho_`), user-to-server (`ghu_`), server-to-server (`ghs_`) and refresh (`ghr_`) tokens, and fine-grained personal access tokens (`github_pat_`). Before 1.9.0 only `ghp_` and `github_pat_` were Tier 1 formats.
8. **`SLACK_TOKEN`**: Slack bot, user, app, refresh, and legacy tokens (e.g., `xoxb-...`).
9. **`SSH_PRIVATE_KEY`**: Private keys in PEM, OpenSSH and PGP armor, from the `BEGIN ... PRIVATE KEY` line to the matching `END` line, including encrypted PEM headers and keys whose line breaks are written as `\n` inside JSON text. A block longer than 16 KiB, or one without its `END` line, is redacted from the `BEGIN` line through the lines after it that contain only base64 characters, with spaces or tabs before or after them allowed. A line followed by a line break may be of any length; the last line of the text, with no line break after it, counts when it is under 256 characters. The first line that holds anything else, or an empty line, ends it. A run of more than 8,192 base64 characters is read only at its edges, as in 1.8.0, and does not become part of the key. Before 1.9.0 only the `BEGIN` line was redacted. Whatever 1.8.0 matched is still matched, including text from an earlier `-----BEGIN` line up to a private-key header. Public keys and certificates on their own are not redacted.
10. **`JWT_TOKEN`**: Three-segment JWT-shaped strings (signatures/claims are not cryptographically validated).
11. **`MRN`**: Project-specific Medical Record Number shapes (e.g., `NNN-NN-NNX`).
12. **`UK_NINO`**: UK National Insurance numbers (e.g., `AB 12 34 56 C`), uppercase, with HMRC's excluded prefix letters and pairs rejected.
13. **`IBAN`**: International Bank Account Numbers for every country in the IBAN registry, at that country's exact length, written without spaces or in groups of four (e.g., `DE89 3704 0044 0532 0130 00`). Uppercase only. The MOD-97 check digits only raise confidence: an IBAN with a typo is still redacted.
14. **`PASSWORD`**: Since 1.12.0, the password of a URL with a user part, for any scheme (`postgres://admin:PASSWORD@db:5432/prod`, `redis://:PASSWORD@cache`, `mongodb+srv://`, `amqp://`, `https://`, `jdbc:mysql://`), percent-encoded or not, and also with `:\/\/` as some JSON writers escape `://`. The scheme, the user and the port stay. The host stays too, except when its name holds a dot followed by two or more letters (`db.example.com`) and the password ends in a letter, a digit or `.`, `_`, `%`, `+` or `-`: the `EMAIL` rule then reads that end of the password and the host as an address, and replaces the host too, as before. A user with no password (`https://user@host`, `git@host:repo`), a variable or template (`${DB_PASS}`, `$PW`, `%s`, `{password}`), a masked value (`****`, `xxxx`), the word `password` itself, an image digest after `@` and one of the proxy's own stand-ins are left alone. Since this release a password after a label is found too: `DB_PASS=Winter2025!`, `password: hunter2`, `--password X`, `--password=X`, `?password=` in a query string, `Password=` in a connection string, `self.password = "..."`, `password => '...'`, and the string of a JSON field named `password`, `passwd`, `db_password` and the like in a request. Only the value is replaced; the label, separator and quotes stay. A variable or call in code (`password = user_password`, `os.getenv(`), a template or placeholder (`${DB_PASS}`, `<your-password>`, `changeme`), a path, a secret-store reference (`arn:`, `op://`, `ENC[`), a type (`password: string`) and words after a colon in prose (`Password: see below`) are left alone; see [LIMITATIONS.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LIMITATIONS.md). `DETECT_LABELED_SECRETS=false` turns the label rule off. A URL password that is also an e-mail address with its host, an IP address, a number, a key or a token keeps that type, as before. In `https://host:443,ops@example.com` the text between the colon and the `@` (`443,ops`) is replaced as a URL password and the rest of the address as `EMAIL`: no part of the address is sent, and the reply gets the original text back. In synthetic mode the stand-in is plain URL text (`ref_` and twelve letters and digits). `PASSWORD` is a format added after 1.8.0, so it is found in text values and replies, not in JSON keys, headers, identifiers or decoded text. A policy profile whose `tier1_regex` list names its types finds passwords only when it lists `PASSWORD`. `REDACTION_ALLOW_VALUES` can keep a listed password. `DETECT_PASSWORDS=false` or `REDACTION_DISABLED_TYPES=PASSWORD` turns it off.
15. **`DATE_OF_BIRTH`**: A date written right after a label that says it is a date of birth: `DOB`, `D.O.B.`, `date of birth`, `date_of_birth`, `birth date`, `birthdate`, `birthday`, `born` or `born on`, in any letter case. Between the label and the date may stand a colon, `=`, `-`, `|`, `is` or `was`, quotes (a JSON or YAML key such as `"dob": "1980-03-12"`) and a format hint in brackets (`Date of Birth (MM/DD/YYYY):`). The date may be written `03/12/1980`, `12.03.80`, `1980-03-12`, `1980/03/12`, `19800312`, `March 12, 1980`, `Mar. 12`, `12th March 1980`, `12 of March` or `12-Mar-1980`. Day and month must be valid in one order or the other, and a four-digit year must fall between 1850 and 2100. Only the date is replaced; the label stays. A date with no such label (a deadline, a release date, a log line) is left alone, because nothing in the date itself tells it apart from a date of birth. A date before the label (`1980-03-12 (DOB)`), on the next line, or a JSON field whose key is a date-of-birth label but which arrives as its own value in the request body, not inside text, is not found; see [LIMITATIONS.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LIMITATIONS.md). In synthetic mode the stand-in is another date, written `YYYY-MM-DD` when the original was, and `MM/DD/YYYY` otherwise. `DETECT_DATES_OF_BIRTH=false` or `REDACTION_DISABLED_TYPES=DATE_OF_BIRTH` turns it off.
16. **`POSTAL_ADDRESS`**: A street address: a house number (`221B`, `12-14` too), an optional direction (`W`, `North`), one to four capitalised words or ordinals as the street name (`42nd`), a street type (`Street`, `St`, `Avenue`, `Ave`, `Road`, `Rd`, `Boulevard`, `Blvd`, `Lane`, `Drive`, `Parkway`, `Highway`, `Terrace` and others, in title, upper or lower case), an optional direction after it (`NW`), then, when they follow, a unit (`Apt 4B`, `Suite 200`, `#12`) and a US city, state code and ZIP code (`Springfield, IL 62704-1234`), on the same line or the next. A post office box (`PO Box 1234`, `P.O. Box 77`) with the same unit and city is found too. The whole address is replaced as one value. A street type that is also an ordinary word in titles (`Court`, `Place`, `Way`, `Circle`, `Square`, `Trail`, `Plaza`, `Close`, `Crescent`, `Loop`, `Row`, `Path`) counts only with a unit or a city and state after it, so `9 Supreme Court justices` is left alone. A street followed by another capitalised word with no comma or full stop between (`5 Ways Remote Teams Drive Growth`) is read as a title and left alone. A city whose state is not a US state or territory code is not part of the address. Addresses written in other countries' orders (house number after the street, postcode first), a street with no house number, and a city, state or ZIP code on its own are not found. A capitalised phrase that has the shape of an address (`Page 3 Section Lane`) is replaced. In synthetic mode the stand-in is another street address. `DETECT_POSTAL_ADDRESSES=false` or `REDACTION_DISABLED_TYPES=POSTAL_ADDRESS` turns it off.

`DATE_OF_BIRTH` and `POSTAL_ADDRESS` are formats added after 1.8.0, so they are found in text values (message text, tool-call arguments, tool results) and replies, not in JSON keys, headers, identifiers or decoded text. A policy profile whose `tier1_regex` list names its types finds them only when it lists them. `REDACTION_ALLOW_VALUES` can keep a listed value.

**Dashes.** Card, SSN and phone numbers may use any of these as the dash: hyphen-minus, the Unicode hyphens and dashes U+2010 to U+2015, the minus sign U+2212, the modifier-letter minus U+02D7, the hyphen bullet U+2043, and the katakana prolonged sound mark U+30FC. The small and full-width hyphens are folded to `-` first. Before 1.9.0 U+2015, U+02D7, U+2043 and U+30FC were not dashes, and a number written with them reached the provider.

**Formats added in 1.9.0 and encoded data.** The formats added in 1.9.0 (the dash characters, spaced SSNs, phone extensions and international numbers, the newer key and token prefixes, whole private keys) are found in text values. JSON object keys, request headers, session ids, MCP tool names and the keys of a JSON path are read with the 1.8.0 formats and the 1.8.0 overlap rule, as in 1.8.0. Base64, percent-encoded and HTML-entity text that the proxy decodes is checked for the 1.8.0 formats only, as before. The edge check of an attachment or a `data:` URI file outside a media field decides as in 1.8.0 (see [request field coverage](request-field-coverage.md)). Whether a field holds media is decided as in 1.8.0. Since 1.9.1 a 1.8.0 value right after a JSON escape (`\n`, `\t`, `\u000a`) in the decoded text is found too, as in text read as it stands. Otherwise encoded data goes out as 1.8.0 sent it.

### Validation is a Signal, Not a Gate
Tier 1 structural checks are confidence signals, not definitive gates. A ledger code formatted as `ddd-dd-dddd` will trigger the SSN redaction rule. A 16-digit order number will trigger the Credit Card rule. The pattern alone cannot safely distinguish them.

The proxy intentionally errs on the side of false positives (over-redacting) rather than false negatives (leaking data). 

### Overlapping Detections
When two detections overlap, the one that starts first is kept whole, with its type, as before. The part of the other one that no kept detection covers is replaced too, with its own type, so every letter and digit any detector found is replaced. For example, in `<token>-alice.smith@example.com` the entropy token ends inside the email: the token and `.smith@example.com` get one placeholder each. Before 1.9.0 the other detection was dropped, and `smith@example.com` reached the provider. A part made only of punctuation, such as a dash between two values, is left as it is. Every other part is replaced, in every masking mode. When two detected values touch each other and a letter or digit follows directly, the reply may keep the stand-in in synthetic mode, because the stand-in then reads as part of a longer word, and with `ENABLE_RESPONSE_PII_REDACTION` on a streamed reply may keep a bracket tag there too; both values are still replaced in the request. This applies to text values; JSON object keys, request headers, session ids, MCP tool names and JSON paths keep the 1.8.0 rule (see [Request field coverage](request-field-coverage.md)). Audit counts and the blast-radius count include such a part as one more value. There is no setting for the old rule, because it sent on values a detector had found.

> [!TIP]
> You can easily add your own Tier 1 detectors using the [Bring Your Own Regex (BYOR)](bring-your-own-regex-byor-custom-rules.md) feature via `policies.yaml`.

---

## 🧠 Tier 2: Shannon Entropy (Unstructured Secrets & Cryptography)
Tier 2 identifies token candidates that do not match known Tier 1 patterns but exhibit the high mathematical randomness typical of secrets.

**What gets detected:**
- **Cryptographic Keys & Salts**: High-entropy strings exceeding 4.5 bits per symbol.
- **Obfuscated / Smuggled Data**: Text-sized Base64 blobs and Hex-encoded secrets. Base64 decoding is bounded to 8,192 characters to prevent DoS attacks via massive images.
- **Secret Candidates**: Any high-entropy token shapes exceeding configured thresholds. Entropy is a heuristic and will produce false positives on randomly generated IDs.

**Hashes in their own syntax.** By default (`SYNTAX_HASHES=redact`) these hashes are replaced as in 1.8.0. With `SYNTAX_HASHES=keep`, an opt-in for traffic such as coding agents, a hash written inside larger text with the syntax that says it is a hash is sent unchanged: a digest with its algorithm prefix (`sha256:` and 64 hex characters, `sha1:` and 40, `sha512:` and 128, `md5:` and 32), which includes image digests (`python@sha256:...`) and the hashes in `uv.lock`, `poetry.lock` and `pip --hash`; an integrity string (`sha256-`, `sha384-` or `sha512-` and the base64 of that digest's length); and git's own lines: `commit` and 40 hex characters at the start of a line, `index <hex>..<hex>` and `Merge: <hex> <hex>`. The entropy check and the phone, card and long-digit checks then leave these characters alone. This includes an unsalted password hash written with its algorithm prefix when no key-like word or credential label is near it: with `keep` it is sent unchanged. `SYNTAX_HASHES` is settable per role. With `keep`, a hash is still replaced in these cases:
- A key-like word (`key`, `token`, `secret`, `pass`, `pwd`, `psk`, `auth`, `bearer`, `cred`, `api`, `private`, `session`, `cookie`, `jwt`, `salt`, `hmac`, `sig`, in any case and also inside a longer word such as `apiKey` or `DB_PASSWORD`) is in the 64 characters before it on its line or in the 32 characters after it. When the hash starts its line or a list item, the line above counts too.
- It comes right after a label and `:` or `=` (`alice:sha256:...`, `DB_PASS=md5:...`), unless the label is one lock files and manifests use for hashes: `hash`, `integrity`, `digest`, `image`, `id`, `checksum`, `resolved`.
- It is the whole value, apart from spaces and quotes, such as a JSON value (`{"api_key": "sha256:..."}` in a tool input, metadata, a schema default or an MCP argument). The check cannot see the key of such a value.
- A key or token format, or another detection, is found inside or across it.
- It is in a provider reply scanned with `ENABLE_RESPONSE_PII_REDACTION`: replies are read as in 1.8.0, streamed or not.

A bare digest with none of this syntax (a 40-character commit hash alone, a `checksum = "<hex>"` line) is still replaced: many keys and tokens are bare hex. Other hashes are not covered yet, among them `actions/checkout@<40 hex>` pins, `checksum = "<hex>"` in `Cargo.lock` and `h1:` values in `go.sum`.

**UUIDs and spaces.** The digits inside a canonical UUID (8-4-4-4-12 hex digits) in larger text are not read as a phone, card or long digit run, unless a key-like word or credential label is next to it, as above. Nothing joined to a UUID by a dash is part of it: a number before or after it is replaced as before. A key or token is never replaced together with a space after it, and its replacement no longer grows over a dash or dot into digits that a letter or digit follows. Phone and card numbers take their digit groups as before. Before 1.9.0 `<commit hash> 4bae2c7d83` was replaced up to the `4`, and the reply then kept the stand-in in synthetic mode. These two rules apply by default and have no setting. A UUID's hex digits are never a phone or card number; 1.8.0 replaced only the all-digit groups of a UUID, by chance, and sent the rest, so it never protected a UUID used as a key. A UUID next to a key-like word or label, or a value that is only a UUID, is read as in 1.8.0. JSON object keys, request headers, session ids, MCP tool names and JSON paths are read as in 1.8.0.

---

## 🤖 Tier 3: NLP NER Models (Semantic & Contextual Data)
Tier 3 runs a local, operator-supplied ONNX Named Entity Recognition (NER) model. This tier uses surrounding sentence context to identify unstructured semantic entities (like names or locations) that lack fixed regex patterns.

### Strict Fallback Policy
**There is no regex fallback for Tier 3.** If no ONNX model is loaded, the proxy will not attempt to guess names or organizations. Attempting to approximate names using capitalization rules (e.g., "Any Capitalized Phrase") results in catastrophic false-positive rates that destroy prompt grammar and context.

If a profile requests Tier 3 entities but no model is loaded, the proxy logs a warning at startup and reports `"name_redaction": "unavailable"` in the `/health` endpoint.

### Standard PII (General NER)
Depending on your model, common entities include:
- **`PERSON`**: Full names, patient names, employee names.
- **`ORGANIZATION`**: Company names, hospitals, government agencies.
- **`LOCATION`**: Physical addresses, cities, states, zip codes.
- **`DATE_TIME`**: Specific dates of birth, admission dates, meeting times.

### Domain-Specific Models
If you deploy domain-specific NER models via the Proxy's ONNX runtime, you can redact specialized data:

#### 🏥 HIPAA & Healthcare (Clinical NER)
- **`PHI_DIAGNOSIS`**: Medical conditions, ICD-10 codes.
- **`PHI_MEDICATION`**: Prescriptions, dosages.
- **`PHI_TREATMENT`**: Surgical procedures, therapy notes.
- **`HEALTH_PLAN_BENEFICIARY`**: Insurance group numbers, Medicaid IDs.

#### 🏦 SOC 2, PCI-DSS & Financial (Financial NER)
- **`BANK_ACCOUNT`**: Checking/Savings account numbers.
- **`ROUTING_NUMBER`**: ABA Routing numbers.
- **`SWIFT_BIC`**: International bank identifiers.

## Values and types you keep

Two settings let a value or a whole type reach the provider unchanged. Both are empty by default, and then nothing changes. Both apply to text values (message text, tool arguments and results, the other body strings), to the ids, model names and media URLs that [`REFERENCE_FIELD_SCAN`](request-field-coverage.md#identifiers-type-tags-and-media) reads, and to provider replies when `ENABLE_RESPONSE_PII_REDACTION` is on, streamed or not. A provider error message the proxy relays to the client is always scanned, and it follows both settings too. They are read from the environment, the `.env` file or `config.yaml`, and per role in `policies.yaml` ([policies](../../policies.md)). The `llm-shield-proxy redact` command applies both and refuses the same values the proxy refuses at start-up.

**Type names.** The names the audit record (`entity_breakdown`) and the `redact` command show, and the names these settings take:

- Personal data: `EMAIL`, `PHONE`, `SSN`, `CREDIT_CARD`, `LONG_DIGIT_RUN`, `IP_ADDRESS`, `MRN`, `UK_NINO`, `IBAN`, and `PERSON` (only with the name model).
- Passwords: `PASSWORD` (the password of a URL). Unlike a key, an allowed value can keep a listed password.
- Keys and tokens: `AWS_API_KEY`, `GITHUB_PAT`, `SLACK_TOKEN`, `JWT_TOKEN`, `SSH_PRIVATE_KEY`, and `SECRET_KEY` (the Tier 2 entropy check, and since this release the value after a key or token label: `API_KEY=`, `client_secret:`, `GITHUB_TOKEN=`, `--token`, `Authorization: Bearer`, a JSON field named `api_key` or `access_token`).
- Personal data found inside encoded text: `BASE64_OBFUSCATED_PII`, `PERCENT_OBFUSCATED_PII`, `ENTITY_OBFUSCATED_PII`.
- The `name` of each custom pattern ([custom patterns](bring-your-own-regex-byor-custom-rules.md)).

**`REDACTION_ALLOW_VALUES`** lists values that are never replaced, comma-separated (a list in `config.yaml` or `policies.yaml`). A detection is kept only when its whole text equals an entry. ASCII letters are compared case-insensitively; every other character must match exactly. Two wildcard forms exist: `*@example.com` keeps every address at exactly that domain (not `sub.example.com`), and `*.internal.example.com` keeps every host name that ends in that suffix with at least one label before it. No built-in detector finds host names, so the host form is for a custom pattern that does. A wildcard needs a domain of at least two labels. These are the only forms; there are no regular expressions.

- A detection that only holds an allowed value is replaced whole: with `support@example.com` allowed, `xsupport@example.com` and `support@example.com.evil.org` are replaced. So is an allowed value that another detection overlaps, or a phone number that runs on into more digits.
- Since 1.10.0 an IPv4 address written in IPv4-mapped form (`::ffff:192.0.2.1`) is one IPv6 detection. With `192.0.2.1` allowed, `::ffff:192.0.2.1` is now replaced whole: list that form too, or set `DETECT_IPV6_ADDRESSES=false`. With `::ffff:192.0.2.1` allowed, that text is sent as written, its IPv4 part included.
- Keys, tokens and encoded text are always replaced. An entry shaped like a key or a token stops start-up, and the line names the entry by its number, never its text.
- At most 1,000 entries of at most 256 characters. More, or a `*` in any other place, stops start-up with one line and exit status 2.
- The audit record of the request gets `allowed_breakdown`: how many detections each type kept, never the values.

**`REDACTION_DISABLED_TYPES`** lists type names that are not replaced, comma-separated, by their exact names. An unknown name stops start-up, and the line lists the valid names, so a typo cannot leave a type on or off unnoticed. Turning off a key or token type, or an encoded-text type, sends those keys to the provider: start-up logs one warning that names them, and the start-up summary shows a `Types off:` line. For a role, the warning is logged when its value is first used. A type turned off does not stop other detectors: a 16-digit number is still a `CREDIT_CARD` with `PHONE` off.

The three common cases:

```bash
# Keep the support address; every other address is replaced.
REDACTION_ALLOW_VALUES=support@example.com

# Keep the company's own addresses and internal host names.
REDACTION_ALLOW_VALUES=*@example.com,*.internal.example.com
```

```yaml
# policies.yaml: phone detection off for the key a coding agent uses.
roles:
  coding_agent:
    REDACTION_DISABLED_TYPES: [PHONE]
virtual_keys:
  "vk-coding-agent-001": "coding_agent"
```

What these settings do not do:

- They do not apply to JSON object keys, request headers, session ids, MCP tool names, JSON paths, or the URL query and path. Those are read as before, and a value there is replaced even when it is allowed.
- A value that appears only inside base64, percent-encoded or HTML-entity text is replaced, allowed or not.
- A role's values in `policies.yaml` are read when the file loads and are not checked at start-up. An entry there that is too long or has a wrong `*`, or an unknown type name, is left out with a warning naming its number: its value is replaced, and the unknown name turns nothing off. A list of more than 1,000 entries is not used at all. A key or token is never kept, whatever an entry says.
- Neither setting changes a default.

---
**Next Steps:** Learn how the Proxy substitutes this detected data with synthetic equivalents in the [Format-Preserving Synthetic Masking](format-preserving-synthetic-masking-entropy.md) guide.
