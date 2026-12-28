---
slug: redaction-broke-version-numbers
title: "PII filter false positives: version numbers, order ids and file paths"
description: A list of 42 harmless look-alikes to run against any PII detector, a ten-line script that reports what it changed, and three ways to deal with a false alarm.
authors: [ninad]
tags: [testing]
date: 2027-01-19
---

At the end of this article you have a list of 42 harmless texts that look like personal data, and a
script that shows which of them your detector replaces. You also have three ways to deal with each false
alarm.

{/* truncate */}

You need this if a filter in front of your model damages ordinary text. The user asks about version
4.18.2.1, the model receives `[IP]`, and the answer is useless. This happens because many detectors go by
shape. Four numbers with dots are an IP address, and sometimes they are a version.

The commands are for bash and need only Python. The proxy in step 5 is the open-source project behind this
site.

## 1. Save the list

Each line is one invented example. Add the formats that your own company uses: order ids, part numbers,
ticket ids.

```text title="lookalikes.txt"
Upgrade the server to version 4.18.2.1
Chrome 131.0.6778.205 shows the same error
The driver is at 10.0.19041.3636
We moved from 2.0.0-rc.1 to 2.0.0
Use Python >=3.11,<3.15
Import com.example.billing.InvoiceService
The setting is spring.datasource.hikari.maximumPoolSize
Call user.profile.get() before save()
Section 3.2.1.4 describes the retry rule
The SNMP id is 1.3.6.1.2.1.1.5.0
The video is 16:9, not 4:3
The odds were 13/8 and the score 21-14
Mix it 1:2.5:3 by volume
Order 857436502 has not arrived
Order 114-3941689-8772232 was returned
Ticket INC0012345 is closed
See PROJ-20481 for the details
Invoice 2026-000417 is paid
Tracking number 1Z999AA10123456784
The fix is in commit 3f2a91c
Commit 9fceb02d0ae598e95dc970b74767f19372d61af8 broke the build
MD5 of the file: 5d41402abc4b2a76b9719d911017c592
Image digest sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae
Request 7b1c9f04-3c52-4a86-9d0e-5f7a2b8c6e11 timed out
Run id 01J9ZQ4M7R8T2V5X6Y3W1K0B9C
Open /usr/lib/python3.12/site-packages/yaml/loader.py
The log is in C:\Users\Public\logs\app-2026-11-03.log
See src/components/OrderTable/index.tsx:142:17
Copy s3://example-bucket/exports/2026/11/03/part-00017.parquet
Started at 2026-11-03T14:05:09.123Z
The epoch value is 1762178709
The epoch value is 1762178709123 in milliseconds
Backup 20261103140509 finished
Replace part 555-0142-7788
Part number 800-555-19-20 is out of stock
Model FX-2024-0441 needs a new filter
The barcode is 4006381333931
Memory address 0x7ffee4c0a1b8
It returned 1048576 rows in 200 1534 ms
Colour #a1b2c3 on a 1920x1080 screen
The package is @types/node@22.10.2
Install left-pad@1.3.0 first
```

You also need the opposite list. A detector that finds nothing has no false alarms, so check that it
still finds real shapes:

```text title="real.txt"
Write to ana.ruiz@example.com
Call me on 415-555-0123
My number is +1 (415) 555-0123.
The card is 4111 1111 1111 1111
The login came from 203.0.113.42
```

## 2. Save the script

```python title="check.py"
import importlib
import sys

redact = importlib.import_module(sys.argv[1]).redact
lines = open(sys.argv[2], encoding="utf-8").read().splitlines()
changed = [(line, redact(line)) for line in lines if redact(line) != line]
for before, after in changed:
    print("-", before)
    print("+", after)
print(len(changed), "of", len(lines), "lines changed")
```

It works with any detector. The detector is a Python file with a function `redact` that takes a text and
returns a text. If yours is a library or a service, write a file whose `redact` calls it.

## 3. Read a report

Here is a detector with five patterns that look reasonable and are too wide:

```python title="loose.py"
import re

RULES = [
    ("EMAIL", r"\S+@\S+"),
    ("IP", r"\d+\.\d+\.\d+\.\d+"),
    ("PHONE", r"\+?\d[\d ()./:-]{5,}\d"),
    ("URL", r"\w+(?:\.\w+)+"),
    ("KEY", r"\w{20,}"),
]


def redact(text):
    for name, pattern in RULES:
        text = re.sub(pattern, f"[{name}]", text)
    return text
```

```bash
python check.py loose lookalikes.txt
```

It changed most of the list. These are some of the lines of the report:

```text
- Upgrade the server to version 4.18.2.1
+ Upgrade the server to version [IP]
- Import com.example.billing.InvoiceService
+ Import [URL]
- Order 857436502 has not arrived
+ Order [PHONE] has not arrived
- Commit 9fceb02d0ae598e95dc970b74767f19372d61af8 broke the build
+ Commit [KEY] broke the build
- Open /usr/lib/python3.12/site-packages/yaml/loader.py
+ Open /usr/lib/[URL]/site-packages/yaml/[URL]
- The package is @types/node@22.10.2
+ The package is [EMAIL]
35 of 42 lines changed
```

The label in the report tells you which rule to look at first. Here `PHONE` and `URL` do most of the
damage.

## 4. Deal with each false alarm

### Narrow the detector

Ask what a real value has that the look-alike does not. This version uses four such facts: an email domain
ends in letters, each number of an IP address is at most 255, a card number has a check digit, and a value
does not continue into more digits.

```python title="tight.py"
import re

ALLOW = set()
OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"


def luhn(text):
    digits = [int(c) for c in text if c.isdigit()][::-1]
    return sum(digits[::2] + [sum(divmod(2 * d, 10)) for d in digits[1::2]]) % 10 == 0


def always(text):
    return True


RULES = [
    # The last part of an email domain is letters, so left-pad@1.3.0 is not one.
    ("EMAIL", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b", always),
    # Four numbers up to 255, not part of a longer dotted number.
    ("IP", rf"(?<![\w.]){OCTET}(?:\.{OCTET}){{3}}(?!\.?\w)", always),
    # Card length, and the check digit must be right.
    ("CARD", r"(?<![\w-])\d(?:[ -]?\d){14,15}(?![\w-])", luhn),
    # 3-3-4 digits with separators, not part of a longer number.
    ("PHONE", r"(?<![\w-])(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\w-])", always),
]


def redact(text):
    for name, pattern, is_valid in RULES:
        def replace(match):
            value = match.group()
            return value if value in ALLOW or not is_valid(value) else f"[{name}]"
        text = re.sub(pattern, replace, text)
    return text
```

Run both lists again:

```bash
python check.py tight lookalikes.txt
python check.py tight real.txt
```

The first command now prints:

```text
- Upgrade the server to version 4.18.2.1
+ Upgrade the server to version [IP]
- Section 3.2.1.4 describes the retry rule
+ Section [IP] describes the retry rule
2 of 42 lines changed
```

The second ends with `5 of 5 lines changed`, so the real shapes are still found.

Narrowing has a price. This version has no rule for keys, so a real key now passes. It also misses a phone
number written as `4155550123`. Each rule you narrow needs a line in `real.txt` for the forms you still
want to catch.

### Allow specific values

Two lines are left. No pattern for the value alone can remove them, because `4.18.2.1` is also a valid IP
address. You know that it is your current version, so tell the detector. In `tight.py`, change one line:

```python
ALLOW = {"4.18.2.1"}
```

The report falls to `1 of 42 lines changed`. Compare the whole value, as this code does. If you allow
everything that contains the value, `14.18.2.1` passes too. Keep the list short, and never put a
customer's data in it.

### Accept it

Some false alarms cost nothing. If the model only has to write a polite reply, it does not need the order
number. Accept the false alarm when both of these are true:

- The model does not have to compare, sort, calculate or look up the value.
- Your filter puts the original back into the reply, or nobody needs it there.

A version number in a debugging question fails the first test. A file path that an agent has to open does
too, unless the filter restores it before the tool runs.

If you have to choose between a missed card number and a replaced order number, the second is usually the
smaller harm. Decide this for each type, not for the whole filter.

## 5. Check and allow values with the proxy

[LLM-Shield-Proxy](https://llmshieldproxy.com) replaces values before a request reaches the provider and
puts them back in the reply. Its patterns can also be wrong about a harmless value. The `redact` command
shows what it would replace in a text of yours, without a server or a key:

```bash
python -m venv venv
source venv/bin/activate    # Git Bash on Windows: venv/Scripts/activate
pip install "llm-shield-proxy==1.15.0"
llm-shield-proxy redact "Ask ana.ruiz@example.com or support@example.com"
```

Both addresses are replaced. To keep your own support address, allow it:

```bash
export REDACTION_ALLOW_VALUES=support@example.com
llm-shield-proxy redact "Ask ana.ruiz@example.com or support@example.com"
```

The first lines of the output are below. The made-up address differs on each run:

```text
Ask megan75@example.net or support@example.com

Found                Count
EMAIL                1
```

The setting takes a comma-separated list, and a value is kept only when the whole of it matches. Values
that look like keys or tokens are always replaced, and an entry shaped like one stops the start. To turn
off a whole type, use `REDACTION_DISABLED_TYPES`. That also lets the real values of that type through. Both
settings are on the [settings page](/docs/deployment).

## 6. Keep the lists

Put both lists next to your code, and run the script after each change to the detector. When a user reports
a damaged value, add an invented one of the same shape to `lookalikes.txt` first, and then fix the rule.

## Limits

- **42 lines are a start.** A clean report says that these lines passed. It is not a rate of false alarms
  for your traffic.
- **Text around a value can matter.** Some detectors read the words nearby. Test a few whole messages of
  the kind your users send, with invented data.
- **The five real shapes are too few to measure misses.** They only show that a rule still works.
- **Names are a separate problem.** Patterns do not find names of people, and the proxy does not replace
  them by default. The [limitations page](https://llmshieldproxy.com/docs/limitations) lists what else it
  misses or replaces by mistake.

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented values only.
