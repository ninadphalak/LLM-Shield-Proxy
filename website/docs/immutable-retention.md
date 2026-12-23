# Immutable Retention and Checkpoints

LLM-Shield-Proxy does not contain built-in integrations for cloud storage providers (like AWS S3 or Google Cloud Storage). To achieve WORM (Write-Once, Read-Many) compliance for your audit logs, you must export the proxy's local JSONL logs to an external immutable storage system.

This page shows how to rotate the logs, seal the closed files with a signed checkpoint, store them, and verify them later.

## 1. Mount a Stable Signing Key
By default, the proxy generates an ephemeral Ed25519 key on startup. For production audit logs, make one key for the proxy and another one for the checkpoints. Keep the checkpoint key off the proxy host.

```bash
openssl genpkey -algorithm ed25519 -out audit-private.pem
openssl pkey -in audit-private.pem -pubout -out audit-public.pem
openssl genpkey -algorithm ed25519 -out checkpoint-private.pem
openssl pkey -in checkpoint-private.pem -pubout -out checkpoint-public.pem
```

Mount `audit-private.pem` from your secret manager:

```dotenv
AUDIT_SIGNING_KEY_FILE=/run/secrets/audit-private.pem
AUDIT_DURABILITY=required
AUDIT_DURABLE_PATH=/var/lib/llm-shield/audit-{instance_id}-{pid}.jsonl
```

## 2. Rotate
Each proxy worker process has its own file and its own hash chain. To rotate, rename the file while the proxy runs. The proxy opens the file for each record, so the next record starts a new file under the old name. It needs no signal and no restart. The chain goes on: the first record of the new file continues the last record of the renamed file.

By hand:

```bash
mv audit-host1-101.jsonl audit-host1-101.jsonl-20260830
```

With `logrotate`:

```text
/var/lib/llm-shield/audit-*.jsonl {
    daily
    rotate 14
    dateext
    nocreate
    nocompress
    notifempty
    missingok
}
```

This gives closed files such as `audit-host1-101.jsonl-20260830`. `rotate 14` deletes a closed file after 14 rotations, so store the files (step 4) before that. To rotate more than once a day, add `dateformat -%Y%m%d%H`.

- `copytruncate` also keeps the chain, but a record written between the copy and the truncation is lost. Verification then reports a gap. Do not use it.
- If you compress closed files, decompress them before you verify them. The commands read plain JSONL.
- A restart with the current file in place continues the chain in that file. When the current file is not there (just after a rotation, or with a new `{pid}` in the path), the process starts a new chain with record 1.

## 3. Checkpoint the Closed Files
`audit-checkpoint` verifies the closed files of all workers and writes one signed checkpoint with the last record and the SHA-256 of each file. Wait a few seconds after the rotation, so that a record being written is complete.

The first time:

```bash
llm-shield-proxy audit-checkpoint \
  --audit-log audit-*.jsonl-20260830 \
  --audit-pubkey-file audit-public.pem \
  --signing-key-file checkpoint-private.pem \
  --out checkpoint-20260830.json
```

From then on, also give the earlier checkpoints. A closed file continues the file before it, and the checkpoint shows where that one ended:

```bash
llm-shield-proxy audit-checkpoint \
  --audit-log audit-*.jsonl-20260831 \
  --previous-checkpoint checkpoint-20260830.json \
  --audit-pubkey-file audit-public.pem \
  --signing-key-file checkpoint-private.pem \
  --out checkpoint-20260831.json
```

Always give the earlier checkpoint. Without it, `audit-checkpoint` accepts a current file that was cut and then continued by the proxy, because nothing in the file shows the cut. With it, the command exits with `2`.

`--previous-checkpoint` takes several files. Give all of them when a worker can be idle for a whole period, because the file before may then be older. In place of an earlier checkpoint you can give the earlier files themselves with `--audit-log`. The order of the files does not matter. If the checkpoint key changed, give its earlier public key with `--checkpoint-pubkey-file`.

The command exits with `2` and writes no checkpoint when a file does not verify or when files before it are missing. The message names the file and the record numbers.

## 4. Retain Evidence Externally
Configure a log forwarding agent (e.g., Fluent Bit, Datadog Agent) to upload the rotated JSONL files and the generated checkpoint JSON to immutable storage.

Common implementations:
- **Amazon S3 Object Lock** (Compliance Mode)
- **Azure Immutable Blob Storage** (Time-based retention policies)
- **Google Cloud Storage Bucket Lock**

*Warning: Ensure you thoroughly test your retention policies in a staging environment. Immutable storage policies are often impossible to reverse or delete before the retention period expires.*

## 5. Verify
Compare the stored files with their checkpoint. A missing, changed or extra file gives exit code `1` and is named:

```bash
llm-shield-proxy audit-checkpoint-verify \
  --checkpoint checkpoint-20260831.json \
  --pubkey-file checkpoint-public.pem \
  --audit-log audit-*.jsonl-20260831
```

Verify every signature and the whole chain, over all files:

```bash
llm-shield-proxy audit-verify \
  --audit-log audit-*.jsonl-* \
  --pubkey-file audit-public.pem \
  --checkpoint checkpoint-20260830.json checkpoint-20260831.json \
  --checkpoint-pubkey-file checkpoint-public.pem
```

Verify one closed file on its own, from the checkpoint before it:

```bash
llm-shield-proxy audit-verify \
  --audit-log audit-host1-101.jsonl-20260831 \
  --pubkey-file audit-public.pem \
  --checkpoint checkpoint-20260830.json \
  --checkpoint-pubkey-file checkpoint-public.pem
```

`audit-verify` exits with `0` only when all given files verify. In a script, use the exit code, or `chain_valid` in the file that `--json-out` writes: it is `true` only for a verified log. Do not search the printed text, because its words can change. Records signed with a key you did not give are counted in `signatures_unverified`, not in `signatures_invalid`. Without `--checkpoint` it still checks the files against each other, but it cannot see that records were cut from the end.

PowerShell and `cmd` do not expand `*`. Write the file names one after another, or repeat the option.

## 6. Change the Signing Key
The proxy reads the key when it starts, so a new key takes effect with a restart.

1. Rotate and make a checkpoint of the closed files (steps 2 and 3).
2. Keep the old public key, for example as `audit-public-old.pem`. Records signed with the old key need it for as long as you keep them.
3. Put the new key in place and restart the proxy.

If the current file is still there, the proxy continues it. The first record with the new key is `PROXY_RESUME`, and its `previous_public_key_fingerprint` names the old key. That record is signed with the new key only, because the process that starts does not have the old one. If there is no current file, the new key starts a new chain.

Give both public keys to the commands:

```bash
llm-shield-proxy audit-verify \
  --audit-log audit-*.jsonl-* \
  --pubkey-file audit-public-old.pem audit-public.pem
```

`audit-checkpoint` takes several keys in the same way, after `--audit-pubkey-file`. When a key is missing, the command fails and names its fingerprint. **If that fingerprint is not one of your own keys, treat the records as changed.** Compare it with a list of your keys that you keep somewhere else, and never take a key from the log or from the person who sent it. When not one record of a file is signed by a key you gave, the command prints `TAMPER / DISCONTINUITY DETECTED`. The fingerprint of the current key is in `GET /api/v1/audit/pubkey`. Inside a chain, the key may change only at a `PROXY_RESUME` record that names the key of the record before it. 1.12.0 and earlier did not write that name: a file in which they went on with a new key does not verify. `audit-verify` lists the keys of such a file with the line each one starts at.

## What the Commands Detect

| What happened to the files | `audit-verify` with the files alone | With checkpoints |
| :--- | :--- | :--- |
| A record changed, inserted, moved, or removed from the middle | Detected | Detected |
| A whole file missing between two others | Detected | Detected |
| The first files missing | Detected | Detected by `audit-checkpoint-verify` with `--audit-log`. `audit-verify` starts at the checkpoint you give and accepts the files after it |
| Records of another worker copied into a file | Detected | Detected |
| Records signed with another of the keys you gave, without a `PROXY_RESUME` record that names the key before it | Detected | Detected |
| Records cut from the end of the last file, or the last files missing | **Not detected** | Detected up to the last record a checkpoint names |
| All files of one worker missing | **Not detected** | Detected by `audit-checkpoint-verify` with `--audit-log`. `audit-verify` prints a note only |

What no command here can detect:

- **Records cut from the end of the newest file, after the last checkpoint.** If the proxy is stopped at that moment, it continues from the shortened file after the restart and leaves no gap. Rotate more often to keep this window short, and ship the current file continuously to storage the proxy host cannot change. You can also checkpoint a copy of the current file at any time. `audit-verify` with that checkpoint still accepts the file after it has grown, and rejects it when the records it had were cut.
- **A worker that no checkpoint names.** If all its files are removed before the first checkpoint, nothing refers to them.
- **Records written by someone who holds an audit signing key.** That person can cut records that no checkpoint names and continue the chain with records of their own. This includes the holder of any one key you give to the command, also an old one: that person can write a false `PROXY_RESUME` record that names the right key. Records a checkpoint names stay protected. For this reason, make a checkpoint before you change the key, and give only public keys that signed your logs.
- **Checkpoints that were removed or replaced with older ones, or that someone with the checkpoint key signed.** Store checkpoints where they cannot be changed.
- **Events that were never written.** `best_effort` mode can drop events under load.

## Recommended Operational Schedule
1. **Rotate:** Close worker log segments periodically (e.g., hourly or daily).
2. **Checkpoint:** Generate a single checkpoint encompassing all closed segments.
3. **Upload:** Ship the logs and checkpoint to immutable storage.
4. **Verify:** Periodically run `audit-checkpoint-verify` with `--audit-log` against the stored logs, and `audit-verify` with all public keys.
