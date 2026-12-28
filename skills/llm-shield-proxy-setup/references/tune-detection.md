# Tune what the proxy replaces

Read this when the text holds the person's own ids, project names or client names, when a value was
replaced that should have stayed, or when a reply shows a made-up value.

Try every change on invented text first. The person's real text can hold real data.

## See what happens to one text

`redact` prints the text as the provider would get it, and the type of each value it found. It calls no
provider and needs no key. Use the line that fits the way of running:

```bash
llm-shield-proxy redact "<invented text>"
docker exec shield llm-shield-proxy redact "<invented text>"
docker compose exec llm-shield llm-shield-proxy redact "<invented text>"
kubectl -n <namespace> exec deployment/llm-shield-llm-shield-proxy -- llm-shield-proxy redact "<invented text>"
```

With pip, run it in the folder where the proxy starts and with the same settings. Otherwise it shows the
defaults.

To count what is found in a whole file, the person can run `llm-shield-proxy assess` on their own machine:
[pilot assessment](https://llmshieldproxy.com/docs/guides/pilot-assessment). Its report holds counts, not values.

## A value was replaced that should have stayed

**Each setting in this section sends more to the provider. Say so, name what will be sent, and let the person
decide. Do not set one to make an error go away.**

First find the type: run `redact` on invented text of the same shape, or read `entity_breakdown` in the
proxy's log. Then use the narrowest setting that does the job:

| What should stay | Setting | Default |
| :--- | :--- | :--- |
| One value, such as the support address | `REDACTION_ALLOW_VALUES` set to `support@example.com` | empty |
| Every address of the company's own domain | `REDACTION_ALLOW_VALUES` set to `*@example.com` | empty |
| A whole type, such as `PHONE` | `REDACTION_DISABLED_TYPES` set to `PHONE` | empty |

- Both take a list, separated by commas. The whole value must match, not a part of it.
- With a type turned off, everybody's values of that type reach the provider. For one application only, put
  the setting in a role: see
  [different rules for each team](choose-settings.md#different-rules-for-each-team-or-application).
- A key cannot be kept by its value: an entry shaped like one stops the start. Never turn off a type that
  holds keys, such as `SECRET_KEY`, to keep a commit hash or another harmless string. Real keys would then
  reach the provider too.
- A wrong type name stops the start, and the message lists the names that exist.
- Ordinary numbers, such as a build number, and addresses such as `postgres://app@db.internal:5432` stay as
  written by default. If they are replaced, check that `REDACT_LOOKALIKES` is not `true`, and that the
  proxy is 1.13.0 or later.
- A 10-digit number that fits a US or Canadian phone number, such as an order number, is still replaced as
  `PHONE`. For those, the person chooses between leaving it so and turning `PHONE` off for that one application.

After the change, run `redact` again with two invented texts: one with the value that should stay, and one
with another person's value of the same type, which should still be replaced.

More: [values and types you keep](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/supported-pii-types#values-and-types-you-keep).

## Their own ids, project names and client names

The proxy cannot know these. The person describes them in a patterns file. Ask for the shape of each id and
for the list of names. The names go into this file, so ask where it may be stored.

Save it as `custom_regex.yaml`:

```yaml
custom_patterns:
  - name: CUSTOMER_ID
    pattern: '\bCUST-[0-9]{6}\b'
  - name: PROJECT_NAME
    pattern: '(?i)\b(Bluebird|Northwind Trading)\b'
```

- `name` has letters, digits and underscores only.
- Do not use `^` and `$`. With them a pattern matches only when the whole text is the id.
- `\b` stops a match in the middle of a longer word. Leave it out beside an accented letter, as at the end of
  `Nestlé`: there it keeps the name from being found.
  In a list, give each name its own: `(?i)(\bBluebird\b|\bNestlé)`.
- `(?i)` ignores upper and lower case. A list of names is one pattern, with `|` between the names. A name with
  a dot or another special character needs a `\` in front of it.
- Lookbehind and backreferences do not work. The proxy does not start with a pattern it cannot use, and the
  message names the entry.
- A short or common word as a name is replaced everywhere. Check it on ordinary invented text.

Then set `CUSTOM_REGEX_PATH` to the file's full path, as the proxy sees it.

**pip:** the path on the machine.

**One Docker container:** add these two options to `docker run`:

```bash
-v "$PWD/custom_regex.yaml:/etc/llm-shield/custom_regex.yaml:ro" \
-e CUSTOM_REGEX_PATH=/etc/llm-shield/custom_regex.yaml \
```

**Docker Compose:** add this to the `llm-shield` service:

```yaml
services:
  llm-shield:
    environment:
      CUSTOM_REGEX_PATH: /etc/llm-shield/custom_regex.yaml
    volumes:
      - ./custom_regex.yaml:/etc/llm-shield/custom_regex.yaml:ro
```

**Kubernetes:** after a yes, make a ConfigMap with
`kubectl -n <namespace> create configmap llm-shield-patterns --from-file=custom_regex.yaml`. Add this to the values
file. If it has one of these lists already, add the entry to that list:

```yaml
extraEnv:
  - name: CUSTOM_REGEX_PATH
    value: /etc/llm-shield-patterns/custom_regex.yaml
extraVolumes:
  - name: patterns
    configMap:
      name: llm-shield-patterns
extraVolumeMounts:
  - name: patterns
    mountPath: /etc/llm-shield-patterns
    readOnly: true
```

The proxy reads the file at the start only. After each change to it, restart the proxy.

Check two things. The log must say `Loaded 2 custom patterns: CUSTOMER_ID, PROJECT_NAME`, with your count and
names. And `redact` must replace them inside a sentence, not only alone:

```bash
llm-shield-proxy redact "Customer CUST-104233 of Northwind Trading joins project Bluebird."
```

It finds one `CUSTOMER_ID` and two `PROJECT_NAME`. The stand-in for a pattern of your own does not look like
the value: it can be a code such as `ref_4xsnbkkjvyxk`, or a first name.

More: [custom rules](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/bring-your-own-regex-byor-custom-rules).

## A reply shows a made-up value or a stand-in

The provider gets a stand-in for each value. The proxy looks for that same stand-in in the reply and puts the
real value back. If the model rewrote it, for example in another format, the proxy cannot find it. Then the reader sees
the stand-in.

It also stays when the value came from an earlier turn that the application did not send again, and the proxy no longer
knows that turn. With `previous_response_id` the reply then has the header `X-Shield-Previous-Response: unknown`. More
than one process or pod needs `REDIS_URL` for this. When the proxy knows that the turn had values that have expired, it
refuses the request with HTTP 400 (`earlier_turn_expired`). Then start a new conversation, or raise `NEXT_TURN_VALUES_SECONDS`
(8 hours by default).

`SHIELD_DEFAULT_MASKING_MODE` decides what a stand-in looks like:

| Mode | The provider sees | Use it for |
| :--- | :--- | :--- |
| `SYNTHETIC` (the default) | A made-up value of the same kind | Agents whose tool calls must carry the values. |
| `STRUCTURAL_TAG` | A tag such as `[EMAIL_1]` | Chat, summaries, e-mail and translation. A tag that was not turned back does not pass for a real value. |
| `SCRUB` | `[REDACTED]` | Text where nobody needs the value in the reply. It never comes back. |

Changing the mode does not change which values are found. Applications can differ: set it in a role, or send
the header `X-Shield-Masking-Mode` with a request.

Other reasons for a stand-in in a reply:

- The value stood in the system prompt. It is not put back by default. For the company's own contact details, see
  `REDACTION_ALLOW_VALUES` in [choose-settings.md](choose-settings.md#from-a-need-to-a-setting).
- It stands inside a link that the model built. The link shows a placeholder.
- The proxy was restarted during the conversation, or more than one copy runs without Redis. Set `REDIS_URL`.

More: [masking modes](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/4-mode-per-request-masking-pipeline#what-a-real-model-does-with-stand-ins).
