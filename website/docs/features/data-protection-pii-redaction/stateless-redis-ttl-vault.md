# Redis TTL Mapping Store

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The Redis TTL Vault provides a shared, ephemeral mapping store for stateful redaction modes (like Synthetic Masking or Structural Tagging). It maps the temporary substitute tokens back to the original plaintext so the proxy can transparently restore the data on the return path. 

Data automatically expires based on the configured Time-To-Live (TTL).

## How It Works
The vault reads a session with `redis.asyncio` when a request arrives. New values are written from the worker thread that redacts the request, so neither blocks the event loop.

1. **One hash per session:** Each session (virtual key id and `X-Session-ID`) has one Redis hash, `vault:v2:<virtual key id>:<session id>`. Each placeholder and each value is one field.
2. **Claim before use:** A new value claims its placeholder with `HSETNX` before the placeholder goes into the request. Only one value can ever own a placeholder, so two requests in one session, on any replicas, cannot both use `[EMAIL_1]` for different people. Structural tag numbers come from `HINCRBY`. A new value costs two small writes (synthetic stand-in) or three (structural tag), counting the entry count below, each one network round trip; the vault is never rewritten whole. A value two requests mint at the same moment can get two placeholders; both restore to that value.
3. **Session size limit:** The hash also counts its entries. A new value takes a slot with `HINCRBY` before it claims a placeholder, so `VAULT_MAX_ENTRIES_PER_SESSION` holds for the session as a whole, across concurrent requests and replicas. A request refused at the limit is not forwarded; values it claimed before reaching the limit stay in the session and count toward it.
4. **TTL Expiry:** The TTL is set when a value is written and renewed each time the session is read. Redis evicts expired keys.
5. **Cross-Pod Access:** In a multi-replica deployment, all proxy instances connected to the same Redis read and write the same hash, so rehydration works when the response lands on a different pod than the request.

```mermaid
flowchart TD
    A[Proxy Pod A] -->|Write Mapping + TTL| B[(Redis Cluster)]
    C[Proxy Pod B] -->|Read Mapping| B
    B -->|TTL expiry| D[Eligible for Redis removal]
```

## Follow-up turns without a session id
In the OpenAI Responses API a client can send only its new question and name the earlier reply in
`previous_response_id`. The provider then keeps the conversation, and a reply can repeat a value of an earlier turn.

The proxy restores such a value without `X-Session-ID`. It keeps the values of each Responses request under the id of
the reply, and the next request that names this id gets them back, over any number of turns.

- **What is kept:** the real values with their stand-ins, like a session. In Redis they are in clear text unless you
  [encrypt the stored values](#encrypt-the-stored-values).
- **How long:** `NEXT_TURN_VALUES_SECONDS` after the last use, 8 hours by default. `SESSION_TTL_SECONDS` is for sessions
  only and does not change this. In memory each process keeps at most `MAX_SESSION_VAULTS` replies and 32 MiB in all.
  Callers share both limits fairly: past one, the caller that holds the most loses its least recently used reply. All
  callers whose key is not in `VALID_VIRTUAL_KEYS` count as one caller for this, and share that part in the same way. So a busy process can lose values before the 8 hours are
  over. The next turn of that conversation is then refused, as below. The values of
  all turns of one conversation count together toward `VAULT_MAX_ENTRIES_PER_SESSION`.
- **More than one process or replica:** set `REDIS_URL`. Without it only the process that handled the earlier turn
  knows its values, and a restart forgets them.
- **For whom:** only for the same client key in the same role. It does not work for callers who send no key at all.
- **When the values of the earlier turn are gone:** the request is refused with `HTTP 400` and the error code
  `earlier_turn_expired`. Nothing is sent to the provider, because the reply could show a made-up value as if it were
  real. To go on, start a new conversation without `previous_response_id` and send the earlier text again. To allow
  longer pauses, raise `NEXT_TURN_VALUES_SECONDS`. If values go earlier because the memory is full, set `REDIS_URL`. A
  request to `/v1/responses/input_tokens` is not refused, because it returns only a count. With `EXPIRED_TURN_POLICY=answer` the request is answered as in the next
  point.
- **How the proxy knows that:** for a reply whose turn had values it also keeps a marker, for 30 days
  (`EXPIRED_TURN_MARKER_SECONDS`). A marker is a hash of the reply's id, the caller's key fingerprint and its role. It holds no value
  and no id in clear. The hash is keyed with `SHIELD_ENCRYPTION_KEY` when that is set. Markers are in Redis with
  `REDIS_URL`, else in memory, at most 16,384 of them (up to 12 MiB) in each process,
  shared between callers in the same way.
- **When the earlier turn is not known at all:** the request is answered. This is so for a conversation that began before
  you installed the proxy, and for a caller with another key. It is also so when the marker is lost: after a restart or in
  another process without Redis, while Redis fails, or after the 30 days. The reply has the header
  `X-Shield-Previous-Response: unknown`, and the proxy logs a warning. The text of such a reply can be wrong where it
  repeats a value of an earlier turn:
  - In the default mode, `SYNTHETIC`, the stand-in stays. It looks like a real address or number.
  - In `STRUCTURAL_TAG` the numbers of the tags start again. A tag of the earlier turn, such as `[EMAIL_1]`, can then
    come back as the real address of the new turn, so as the wrong person's.

  An application that uses `previous_response_id` should check this header. All later turns of that conversation have
  it too. To go on, start a new conversation and send the text again.
- **When Redis fails or takes over a second:** the earlier turn counts as not known, and the proxy logs a warning. It
  then does not ask Redis for these values for 10 seconds, so not every request waits.
- **To turn it off:** set `KEEP_VALUES_FOR_NEXT_TURN` to `false`. Values kept before are then not used any more, and
  expire on their own. No marker is written or read either. Nothing is kept for a request with `"store": false`.

A request with `X-Session-ID` uses its session instead. Send the header on every turn of a conversation or on none.
Values of a turn without the header are not restored in a turn with it. That reply has
`X-Shield-Previous-Response: unknown` too, for as long as the proxy still knows the turn without the header. After
that the request is refused as above. Turns of a session leave no marker: when a session has expired, a request in it is
answered without a header, and stand-ins of its earlier turns are not restored.

This covers `previous_response_id` in the masking modes `SYNTHETIC` and `STRUCTURAL_TAG`. `STATELESS_CRYPTO` needs no
stored values. Not covered are the `conversation` field, an `item_reference` in the input, and the Assistants API.

## Replies that are fetched later
An application can start an answer with `"background": true` and fetch it later with `GET /v1/responses/{id}`
(`client.responses.retrieve(id)`). The proxy puts the real values back in it, as in a follow-up turn: from the values that it
keeps under the id of the reply, for the same client key in the same role, over the same time. Each time the reply is
fetched, that time starts again. This covers:

- The reply, whole or as a stream (`stream=true`), and the list of its input (`/input_items`). A stream that broke off can go on with
  `starting_after`. The proxy then asks the provider for all events and leaves out those that the client has, because a value can be cut in
  two at that place.
- A cancelled one: `POST /v1/responses/{id}/cancel`. The proxy always passes a cancel on.
- A chat completion that was created with `"store": true`: `GET /v1/chat/completions/{id}` and its `/messages`.

With `X-Session-ID` on both requests, the values of the session are used. Send the header on both or on neither. With
`REDIS_URL` any replica can answer, also after a restart.

**When the values are not known**, the reply is still passed on, because the application needs its status. It has the header
`X-Shield-Previous-Response: unknown`. This is so after a restart or in another process without Redis, when the values have
expired or were deleted, for another client key, for a caller who sends no key, and with `KEEP_VALUES_FOR_NEXT_TURN=false`. In the default mode,
`SYNTHETIC`, the proxy then replaces each email address, phone number and other personal value in the reply with a marker such as
`[EMAIL_REDACTED]`, so that nobody takes a made-up number for a real one. It cannot tell these from an address
that the model wrote itself, so that one becomes a marker too. With `EXPIRED_TURN_POLICY=answer` the text stays as the provider wrote it, made-up values
included. A tag such as `[EMAIL_1]` (`STRUCTURAL_TAG`) stays as it is.

## Encrypt the stored values
By default the real values stand in Redis in clear text. From 1.18.0 the proxy can encrypt them with a key of your own, so
that a Redis snapshot, a backup or a person who can only read Redis does not show them. Generate a key and give it to every
replica, from the same place as your other keys:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

```dotenv
STORED_VALUES_ENCRYPTION_KEYS=<the key>
```

The start-up summary then ends its `Session store:` line with `values encrypted`. A key that cannot be used stops the start.
`SHIELD_ENCRYPTION_KEY` has other uses and does not encrypt stored values. With `ENABLE_VAULT_SECRETS` the list can also be
an entry of the same name in the HashiCorp Vault secret. If that entry is missing after a refresh, the proxy keeps the last keys and logs an error.

**What is encrypted.** The values of a session, those kept for a [follow-up turn](#follow-up-turns-without-a-session-id), the
passwords and other values that a session looks for again, and the URLs that a caller sent. The method is AES-256-GCM. Each
session and each reply has a key derived from yours, so an entry that is copied to another session cannot be read there.

**What is not.** The stand-ins, which the provider sees too, how many values there are, how long each one is, the types
of numbered tags, the session id and the fingerprint of the client key. So do not put a name or an email address in a session id.
The proxy itself has the values and the key in its memory. Without `REDIS_URL` the values are only there, and the
setting does nothing.

**Values stored before.** They stay readable. Each session and each reply is encrypted when it is next used, and one that is
not used expires as before. A session that version 1.7.3 or earlier started stays as it is until it expires. Old snapshots
and backups keep what they hold.

**With several replicas,** a replica that does not know the key yet cannot restore what another one encrypted, and shows
the stand-in. To avoid that, take two steps:

1. Set `STORED_VALUES_ENCRYPTION_KEYS=none,<the key>` on every replica. New values are still stored in clear text, and
   encrypted ones can be read.
2. When all of them run with it, set `STORED_VALUES_ENCRYPTION_KEYS=<the key>` on every replica.

**To change the key,** keep the old one in the list until nothing needs it. The first key encrypts, and all of them decrypt:

1. Set `<old>,<new>` on every replica.
2. Set `<new>,<old>` on every replica. What is used from now on is encrypted with the new key.
3. After the longer of `SESSION_TTL_SECONDS` and `NEXT_TURN_VALUES_SECONDS` (8 hours by default), set `<new>`.

One replica can go straight to step 2. If a key leaked, remember that what it encrypted can be read by whoever has both the key and a copy of
the data, also after the change.

**When a value cannot be decrypted,** because its key was removed too early or a replica has another list, the reply shows the
stand-in and the proxy logs a warning, at most once a minute. A follow-up turn is refused with `earlier_turn_expired`, as when its values
are gone. With the key back in the list the values can be read again, until they expire. [Deleting](#delete-stored-values-early) works without the key.

**To go back** to clear text, set `none,<the key>`, and remove the setting after the same time as in step 3.

**Limits.** Encryption protects what Redis holds from being read. It does not replace access control: someone who can write to Redis can still
delete values, or add one in clear text. Reading a session takes about 3 microseconds more for each value on the machine it was measured on. An earlier version
of the proxy on the same Redis does not know this form. It restores none of these values and gives none of their stand-ins to another value.

## Delete stored values early
From 1.18.0 you do not have to wait for the TTL. Run the
[`delete-values` command](/docs/cli#delete-values), or send the request from your own code:

```bash
curl http://127.0.0.1:8000/v1/guard/delete \
  -H "Authorization: Bearer sk-my-client-key" -H "X-Session-ID: chat-42" \
  -H "Content-Type: application/json" -d '{"response_id": "resp_abc123"}'
```

`X-Session-ID` names a session, `response_id` the last reply of a conversation without one. Send either or both.
The answer is, for example, `{"session_deleted": true, "turns_deleted": 3}`. With nothing stored under the id
it is `false` and `0`.

- **What is deleted:** the values of the session, or of the named turn and the turns before it, in memory and in Redis.
- **Whose:** only what the same client key stored, and for turns the same role. The key must be in
  `VALID_VIRTUAL_KEYS`. So values that a caller stored with its own provider key
  (`ENABLE_OPEN_BYOK_PASSTHROUGH`) cannot be deleted this way.
- **Name the last reply.** Each turn has a copy of the values of the turns before it. A turn after the one you name
  keeps its copy, and so does another conversation that went on from the same reply. Turns that a version before 1.18.0
  stored do not name the turn before them, so give each of their ids.
- **After the last request has ended.** A request that is still running can store its values again.
- **More than one process without Redis:** each process has its own memory. The request reaches one of them, and
  the values in another one stay until their TTL.
- **What stays:** the marker of a deleted turn, which holds no value. A request that names the turn is refused with
  `earlier_turn_expired`. Audit records stay too, and so do Redis snapshots, replicas that lag behind, backups and your own logs.
- **The audit log** gets a `STORED_VALUES_DELETED` record: which key asked, a session reference, and what was
  deleted. It holds no value and no reply id. With a durable audit mode, a record that cannot be written is answered
  with HTTP 500, after the values were deleted.
- **When Redis fails** the answer is HTTP 503, also with `FAIL_OPEN`. Send the request again.

## Performance Profile
- **Latency Overhead:** The vault uses Redis connection pooling to maintain persistent sockets and avoid TCP handshake overhead on every request. Measure latency in your specific environment under expected loads.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `REDIS_URL` | The connection string for the Redis cluster. | [View in deployment.md](/docs/deployment) |
| `STORED_VALUES_ENCRYPTION_KEYS` | Your keys for [encrypting the stored values](#encrypt-the-stored-values) (default: none, clear text). | [View in deployment.md](/docs/deployment) |
| `SESSION_TTL_SECONDS` | Duration before the vault automatically evicts session data (default 3600). | [View in deployment.md](/docs/deployment) |
| `KEEP_VALUES_FOR_NEXT_TURN` | Keeps the values of a Responses request without a session id for the next turn (default `true`). | [View in deployment.md](/docs/deployment) |
| `NEXT_TURN_VALUES_SECONDS` | How long after their last use those values are kept (default 28800, 8 hours). | [View in deployment.md](/docs/deployment) |
| `EXPIRED_TURN_POLICY` | `refuse` (default) or `answer` a request that names a turn whose values are gone. | [View in deployment.md](/docs/deployment) |
| `EXPIRED_TURN_MARKER_SECONDS` | How long the proxy remembers that a turn had values (default 2592000, 30 days). | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Upgrading from 1.7.3:** 1.7.3 kept each session as one JSON document under `<virtual key id>:<session id>` and rewrote it after every new value. 1.8.0 still reads that document (and renews its TTL) but never writes it, so a session started on 1.7.3 keeps its placeholders. A 1.7.3 replica does not read the 1.8.0 hash: during a rolling upgrade, a reply that a 1.7.3 replica restores can show placeholders that a 1.8.0 replica minted. 1.7.3 replicas also keep their own race on concurrent requests in one session, so finish the rollout before relying on concurrent requests in one session. A placeholder that the two formats give to different values is restored by neither. Rolling back to 1.7.3 loses the values minted by 1.8.0 for open sessions (placeholders stay visible; nothing is restored to the wrong value).
* **Redis Failure:** If Redis becomes partitioned or times out, the proxy's behavior depends on your failure policy settings. Do not assume an automatic bypass or fail-open state unless explicitly configured and tested.
* **Data Expiry Boundaries:** While Redis TTL handles cache eviction, it does not guarantee cryptographic erasure from disk persistence (AOF/RDB), replica nodes, or memory dumps. 

## FAQ

**Q: Do I have to use Redis to run the proxy?**
A: No. A single-process deployment can use an in-memory mapping store. Additionally, `STATELESS_CRYPTO` mode completely bypasses mapping stores. However, if you want synthetic swapping or structural tags across multiple load-balanced pods, you need shared state via Redis.

**Q: What happens if a user stream takes longer than `SESSION_TTL_SECONDS`?**
A: The TTL is refreshed when the vault is read and when a new value is written. If a stream sits completely idle longer than the TTL before the model responds with the token, the mapping will expire and rehydration will fail.

**Q: What happens to the session when a user stops a streamed reply?**
A: Nothing. The session keeps its placeholders until the TTL, as after a reply that was read to its end, so a later turn that relies on state kept by the provider (such as `previous_response_id`) is still restored. A request without `X-Session-ID` has a mapping of its own, which is dropped with the request, except for [follow-up turns](#follow-up-turns-without-a-session-id) in the Responses API.

**Q: Are the original PII strings stored in Redis?**
A: Yes, in clear text unless you [encrypt the stored values](#encrypt-the-stored-values). Either way you must secure your Redis cluster using network isolation (VPC), strong authentication, TLS in-transit, and storage encryption.

## Practical Effect
This feature enables multi-node scalability for stateful redaction modes, backed by an auto-expiring datastore. Security relies heavily on your infrastructure's Redis configuration.

## Related Tests
Tests: [`tests/test_stored_values_are_encrypted.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_stored_values_are_encrypted.py), [`tests/test_stored_values_can_be_deleted.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_stored_values_can_be_deleted.py), [`tests/test_vault.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_vault.py), [`tests/test_redis_vault_writes_and_concurrency.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_redis_vault_writes_and_concurrency.py), [`tests/test_redis_integration.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_redis_integration.py).
