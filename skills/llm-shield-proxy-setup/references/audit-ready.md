# Set it up for an audit or a security review

Read this when a SOC 2 or ISO 27001 audit, a compliance deadline or a customer's security review is the
reason for the set-up. It adds to the file for the way of running. It does not replace it.

## Tell the person first

- **The proxy does not make anybody SOC 2 compliant.** It is one control, and it writes records that an
  auditor can check. The words they can use about it are in
  [Representation](https://llmshieldproxy.com/docs/compliance-overview#representation).
- **Records count from the day it is turned on.** The proxy cannot make records for the time before. A SOC 2
  Type II report covers a period of time, so an early start helps.
- **These stay their job:** who gets a key and when it is removed, the host and its firewall, certificates,
  watching the metrics and the log, incidents, backups, approval of changes, how long records are kept, and
  the agreement with the provider. The
  [full table](https://llmshieldproxy.com/docs/compliance/soc2#criteria-the-proxy-and-your-job) goes by SOC 2
  criterion.

Other pages:

- HIPAA: [technical safeguards](https://llmshieldproxy.com/docs/compliance/hipaa).
- GDPR: [engineering considerations](https://llmshieldproxy.com/docs/compliance/gdpr).
- A customer's questionnaire: [answers for a security review](https://llmshieldproxy.com/docs/compliance/security-review).
  Check each answer against the settings of this set-up before the person sends it.

## What to set

Put these in the plan. Use version 1.13.0 or later.

| Need | Setting | Default |
| :--- | :--- | :--- |
| No audit record is dropped. If one cannot be written, the client gets an error. | `AUDIT_DURABILITY` set to `required` | `best_effort` |
| The audit file, on a disk that stays | `AUDIT_DURABLE_PATH` | not set |
| One key signs all records. Without it, each start makes a new key. | `AUDIT_SIGNING_KEY_FILE` | not set |
| The metrics page asks for a token | `METRICS_BEARER_TOKEN` | not set |
| Rate limits | `ENABLE_RATE_LIMITING` set to `true` | `false` |
| Requests per minute for each client key | `RATE_LIMIT_RPM` | `6000` |
| Largest short burst for each client key | `RATE_LIMIT_BURST` | `200` |

- Keep `{instance_id}` and `{pid}` in the file name, as in the examples. Two processes must never write one file.
- With `required`, a full disk stops requests. Tell the person to watch the free space. The proxy deletes no
  audit file.
- Ask how many requests a minute each application makes before you choose the limits. The numbers below are
  examples.
- Whoever reads the metrics, such as Prometheus, must send the token from then on.

### Keys for the callers

Give each application its own client key. `VALID_VIRTUAL_KEYS` takes them separated by commas. The audit
records then show which key made a request. With one shared key they cannot.

If the callers need different rules, such as other limits, use a policy file and set `POLICIES_FILE_PATH`. The
[policies page](https://llmshieldproxy.com/docs/policies) has the format. Once the file gives a role to a key, a
key without a role gets HTTP 403. Name each key in it by its id, the `virtual_key_id` in its audit records, so
that the file holds no key. Check the file with `llm-shield-proxy check-policies <file>` (1.14.0 or later).

### Redis

Only if the plan has Redis. It holds the real values in plain text for as long as a session lasts (`SESSION_TTL_SECONDS`
after the last use), so use TLS and a password: `rediss://:<password>@<host>:6379/0`. The whole URL is a secret.
`SHIELD_ENCRYPTION_KEY` does not encrypt these values. From 1.18.0 `STORED_VALUES_ENCRYPTION_KEYS` does: the person makes a
key of its own for it and puts it with the other keys. With more than one copy, or to change the key, follow the order in
[encrypt the stored values](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/stateless-redis-ttl-vault#encrypt-the-stored-values).

Values of an OpenAI Responses request without a session id are kept there too, for `NEXT_TURN_VALUES_SECONDS` after the
last use (8 hours by default), so that the next turn gets them back. Without Redis they are in the proxy's memory. A hash that such a reply had values stays for 30 days
(`EXPIRED_TURN_MARKER_SECONDS`), without a value or an id in clear. A request with
`"store": false` and no session id keeps nothing. `KEEP_VALUES_FOR_NEXT_TURN=false` turns this off for all requests
without a session id. The values of requests with `X-Session-ID` are still kept, for as long as their session lasts.

If the certificate of that Redis comes from a private authority, mount the authority's certificate and add its
path to the URL: `rediss://:<password>@<host>:6379/0?ssl_ca_certs=/etc/redis-ca/ca.pem`. `CA_BUNDLE_FILE` does
not apply to Redis. If `/readyz` answers HTTP 503 after this, check the certificate first.

## The signing key

The person makes it and keeps a copy in their secret store. You do not open the private file.

```bash
openssl genpkey -algorithm ed25519 -out audit-private.pem
openssl pkey -in audit-private.pem -pubout -out audit-public.pem
```

On Windows, Git Bash has `openssl`. In a git project, check that git ignores the private file:
`git check-ignore audit-private.pem` must print its name. The public file is not a secret. The auditor needs it.

To change the key later, follow
[Change the signing key](https://llmshieldproxy.com/docs/immutable-retention#6-change-the-signing-key).

## pip

Make a folder for the audit files that only the proxy's user can open. That user must also own the private key
file. On Linux and macOS, run `chmod 600 audit-private.pem`. Add this to the `.env` in the proxy's own folder,
with the real paths:

```dotenv
AUDIT_DURABILITY=required
AUDIT_DURABLE_PATH=/srv/llm-shield/audit/audit-{instance_id}-{pid}.jsonl
AUDIT_SIGNING_KEY_FILE=/srv/llm-shield/audit-private.pem
ENABLE_RATE_LIMITING=true
RATE_LIMIT_RPM=600
RATE_LIMIT_BURST=100
```

The person sets `METRICS_BEARER_TOKEN` where they set the client key.

## Docker Compose

Add this to the `llm-shield` service, and the last two blocks to the end of the file:

```yaml
services:
  llm-shield:
    hostname: llm-shield
    environment:
      AUDIT_DURABILITY: required
      AUDIT_DURABLE_PATH: /var/lib/llm-shield/audit-{instance_id}-{pid}.jsonl
      AUDIT_SIGNING_KEY_FILE: /run/secrets/audit_key
      METRICS_BEARER_TOKEN: ${METRICS_BEARER_TOKEN:?Set METRICS_BEARER_TOKEN}
      ENABLE_RATE_LIMITING: "true"
      RATE_LIMIT_RPM: "600"
      RATE_LIMIT_BURST: "100"
    volumes:
      - llm-shield-audit:/var/lib/llm-shield
    secrets:
      - audit_key

volumes:
  llm-shield-audit:

secrets:
  audit_key:
    file: ./audit-private.pem
```

- The fixed `hostname` keeps the same file name when the container is replaced. If more than one copy of the
  service runs, leave it out.
- The person makes the token: `echo "METRICS_BEARER_TOKEN=$(openssl rand -hex 24)" >> .env`.
- The proxy runs as user 10001 in the container. That user must be able to read the key file. On Linux the
  person runs `sudo chmod 400 audit-private.pem` and `sudo chown 10001 audit-private.pem`. If the user cannot
  read it, the start stops with `Could not read AUDIT_SIGNING_KEY_FILE`.
- A new volume belongs to root, so the proxy cannot write to it. After the yes, run this once before the first
  start:

```bash
docker compose run --rm --no-deps --user 0 --entrypoint chown llm-shield 10001:10001 /var/lib/llm-shield
```

`docker compose down -v` deletes the volume and the records in it. Tell the person.

For one container with `docker run`, use the same settings, a fixed `--hostname`, a volume for
`/var/lib/llm-shield` and the key file as a read-only mount. The rules for user 10001 hold there too.

## Kubernetes

The person puts the signing key in a Secret, and adds the metrics token to the Secret with the keys:

```bash
kubectl -n <namespace> create secret generic llm-shield-audit-key --from-file=audit.pem=audit-private.pem
kubectl -n <namespace> patch secret llm-shield-keys \
  -p '{"stringData": {"METRICS_BEARER_TOKEN": "<token>"}}'
```

The audit files need a disk. After a yes:

```bash
kubectl -n <namespace> apply -f - <<'YAML'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: llm-shield-audit
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 10Gi
YAML
```

Add to the values file. If it has an `extraEnv` list already, add these lines to that list:

```yaml
extraEnv:
  - name: AUDIT_DURABILITY
    value: required
  - name: AUDIT_DURABLE_PATH
    value: /var/lib/llm-shield/audit-{instance_id}-{pid}.jsonl
  - name: AUDIT_SIGNING_KEY_FILE
    value: /etc/llm-shield-audit/audit.pem
  - name: ENABLE_RATE_LIMITING
    value: "true"
  - name: RATE_LIMIT_RPM
    value: "600"
  - name: RATE_LIMIT_BURST
    value: "100"

extraVolumes:
  - name: audit
    persistentVolumeClaim:
      claimName: llm-shield-audit
  - name: audit-key
    secret:
      secretName: llm-shield-audit-key

extraVolumeMounts:
  - name: audit
    mountPath: /var/lib/llm-shield
  - name: audit-key
    mountPath: /etc/llm-shield-audit
    readOnly: true
```

- The chart runs the pod as user and group 10001, and Kubernetes gives most disks to that group. A network
  share can ignore this. Then make the folder writable for group 10001.
- More than one pod needs a disk with `ReadWriteMany`. With `ReadWriteOnce`, a pod on another node waits for the
  disk, also during an upgrade. See
  [files and disks](https://llmshieldproxy.com/docs/deployment#files-and-disks).
- If Prometheus Operator reads the metrics, set `prometheus.serviceMonitor.bearerTokenSecret` to the Secret
  and the key that hold the token.

## Check the records

Do this after part 3 of [check-it-works.md](check-it-works.md), so that there is a record to check.

pip, in the folder with the audit files, with the path of the public key:

```bash
llm-shield-proxy audit-verify --audit-log audit-*.jsonl --pubkey-file <path>/audit-public.pem
llm-shield-proxy compliance-report --framework soc2 --audit-log <one audit file> \
  --pubkey-file <path>/audit-public.pem --out compliance_pack.zip
```

Docker Compose:

```bash
docker compose cp audit-public.pem llm-shield:/tmp/audit-public.pem
docker compose exec llm-shield sh -c 'llm-shield-proxy audit-verify --audit-log /var/lib/llm-shield/audit-*.jsonl --pubkey-file /tmp/audit-public.pem'
docker compose exec llm-shield llm-shield-proxy compliance-report --framework soc2 \
  --audit-log /var/lib/llm-shield/audit-llm-shield-1.jsonl --pubkey-file /tmp/audit-public.pem --out /tmp/pack.zip
docker compose cp llm-shield:/tmp/pack.zip compliance_pack.zip
```

In Kubernetes, first copy the public key into the pod. Then run the two `llm-shield-proxy` commands there, with
the file names that `ls /var/lib/llm-shield` shows:

```bash
kubectl -n <namespace> exec -i deployment/llm-shield-llm-shield-proxy -- \
  sh -c 'cat > /tmp/audit-public.pem' < audit-public.pem
kubectl -n <namespace> exec deployment/llm-shield-llm-shield-proxy -- \
  sh -c 'llm-shield-proxy audit-verify --audit-log /var/lib/llm-shield/audit-*.jsonl --pubkey-file /tmp/audit-public.pem'
```

- Expect `VALID` on the line `Audit chain:` and exit status 0 from both. Anything else is not a pass.
- PowerShell does not expand `*`. On pip there, write the file names out.
- The pack takes one audit file. With several files, make one pack for each. `--framework` also takes `hipaa` and
  `nist`. The pack organizes evidence. It certifies nothing.
- `/metrics` without the token must answer HTTP 401:
  `curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8000/metrics`.

## Where the files go afterwards

The proxy writes the audit files to its own disk. It does not upload them. Someone with access to that disk can
delete them. So the person needs a log shipper that copies them to storage that cannot be changed,
such as S3 Object Lock. [Immutable retention](https://llmshieldproxy.com/docs/immutable-retention) has the steps:
rotate, sign a checkpoint, upload, verify. Test the retention rule in a trial bucket first, because some locks
cannot be undone.

Ask who will do this and how long the records must be kept. If it is not decided, say so in the plan under
"Not covered" and again at the end. Do not set up the upload without a yes.
