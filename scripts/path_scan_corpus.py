"""Measures the URL scan (REQUEST_PATH_PII_POLICY=redact) on provider URL shapes and on personal data.

A URL piece changed by mistake breaks the call, so on the URLs providers use the count of
changed pieces must be 0. Three corpora, scanned as the Envoy ext_proc listener scans `:path`
(raw) and as the provider routes scan the path (decoded once):

- provider: fixed paths of the OpenAI, Anthropic, Gemini, Vertex AI, Azure OpenAI, Bedrock,
  Mistral, Cohere, Ollama, OpenRouter and LiteLLM APIs, plus N random provider-style ids
  (file, batch, assistant, thread, run, response, generation and fine-tune ids, UUIDs,
  Bedrock ARNs, model names with dates) in the segment they occupy;
- query: query strings clients send (presigned S3 links, GCS V2 and V4 signed URLs, Azure SAS
  with a signing key id, CloudFront signed URLs, JWT `access_token=`, GitHub tokens, Gemini
  `key=`, OpenRouter ids, random cursors and base64 JSON cursors holding ids and timestamps,
  Hugging Face Hub style), every shape once per 50 random ids; base64 JSON cursors also as
  path segments;
- personal: emails, SSNs, formatted phone and card numbers in a path segment and in a query
  value, alone in the piece or with a number before or after it in the same piece (a space,
  `%20` or `+` between), raw, percent-encoded once and twice, `+`-encoded and
  base64url-encoded; as digits only under a payment, SSN or phone query name (gated; the
  same digits under id names are in the provider corpus); and glued to a word by `-` or `_`
  (reported, not a gate: an id such as `gen-1743464097-8jzP...` has the same shape).

Run: python scripts/path_scan_corpus.py [--random 100000] [--seed 1]
Synthetic values only; nothing is sent anywhere. Exit status 1 when a provider piece is
changed or a raw, once-encoded, neighboured or named-digits personal value is missed.
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import string
import sys
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from unittest.mock import patch
from urllib.parse import quote, quote_plus, unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from llm_shield_proxy.core.config import settings  # noqa: E402
from llm_shield_proxy.engines.pii_engine import request_scan_budget  # noqa: E402
from llm_shield_proxy.engines.url_scan import scan_url  # noqa: E402
from llm_shield_proxy.observability.audit import AuditLogger  # noqa: E402

BASE62 = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
LOWER = string.ascii_lowercase + string.digits
ARN = "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0"

PROVIDER_PATHS: Tuple[str, ...] = (
    "v1/chat/completions", "v1/completions", "v1/embeddings", "v1/moderations", "v1/models",
    "v1/models/gpt-4o-2024-08-06", "v1/models/ft:gpt-4o-mini-2024-07-18:acme-corp::9xYz1234", "v1/responses",
    "v1/responses/resp_67cb71b351908190a308f3859487620d06981a8637e6bc44/input_items", "v1/audio/speech",
    "v1/audio/transcriptions", "v1/images/generations", "v1/files/file-abc123XYZ789/content",
    "v1/uploads/upload_abc123/parts", "v1/batches/batch_67f3a1b2c3d4e5f6a7b8c9d0/cancel",
    "v1/fine_tuning/jobs/ftjob-abc123/events", "v1/threads/thread_abc123/runs/run_def456/steps/step_xyz789",
    "v1/vector_stores/vs_abc123/file_batches/vsfb_abc123/cancel", "v1/organization/projects/proj_abc123/api_keys",
    "v1/chat/completions/chatcmpl-AyPNinnUqUDYo9SAdA52NobMflmj2/messages", "v1/realtime/sessions",
    "v1/messages", "v1/messages/count_tokens", "v1/messages/batches/msgbatch_01HkcTjaV5uDC8jWR4ZsDV8d/results",
    "v1/models/claude-3-5-sonnet-20241022", "v1/files/file_011CNha8iCJcU1wXNR6q4V8w", "v1/complete",
    "v1beta/models/gemini-1.5-pro-002:generateContent", "v1beta/models/gemini-2.0-flash-001:streamGenerateContent",
    "v1beta/models/text-embedding-004:batchEmbedContents", "v1beta/cachedContents/abc123def456", "upload/v1beta/files",
    "v1/projects/my-project-123456/locations/us-central1/publishers/google/models/gemini-1.5-pro:streamGenerateContent",
    "v1/projects/acme-prod/locations/europe-west4/publishers/anthropic/models/claude-3-5-sonnet-v2@20241022:rawPredict",
    "v1/projects/123456789012/locations/us-east5/endpoints/8675309:predict",
    "openai/deployments/gpt-4o-prod-eastus2/chat/completions", "openai/v1/chat/completions",
    "model/anthropic.claude-3-5-sonnet-20241022-v2:0/invoke-with-response-stream",
    "model/meta.llama3-1-70b-instruct-v1:0/converse", "model/" + quote(ARN, safe="") + "/converse-stream",
    "v1/fim/completions", "v1/agents/completions", "v1/fine_tuning/jobs/7ad642c1-fc6f-4b6a-a0f5-0a1b2c3d4e5f",
    "v2/chat", "v2/embed", "v2/rerank", "api/chat", "api/generate", "api/tags", "api/v1/chat/completions",
    "api/v1/generation", "key/info", "team/info", "model/info", "health/readiness", "spend/logs",
)


def _rand(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def _random_ids(rng: random.Random) -> List[Tuple[str, str]]:
    """(path template, id), one per provider id shape; {} marks the id segment."""
    date = f"20{rng.randint(23, 26)}{rng.randint(1, 12):02d}{rng.randint(1, 28):02d}"
    dashed = f"{date[:4]}-{date[4:6]}-{date[6:]}"
    account = _rand(rng, string.digits, 12)
    arn = f"arn:aws:bedrock:us-west-2:{account}:inference-profile/us.anthropic.claude-3-5-sonnet-{date}-v2:0"
    return [
        ("v1/files/{}/content", "file-" + _rand(rng, BASE62, 24)),
        ("v1/batches/{}", "batch_" + _rand(rng, HEX, 32)),
        ("v1/assistants/{}", "asst_" + _rand(rng, BASE62, 24)),
        ("v1/threads/{}/messages", "thread_" + _rand(rng, BASE62, 24)),
        ("v1/threads/thread_abc/runs/{}", "run_" + _rand(rng, BASE62, 24)),
        ("v1/messages/batches/{}", "msgbatch_01" + _rand(rng, BASE62, 22)),
        ("v1/files/{}", "file_011C" + _rand(rng, BASE62, 20)),
        ("v1/responses/{}", "resp_" + _rand(rng, HEX, 48)),
        ("v1/chat/completions/{}", "chatcmpl-" + _rand(rng, BASE62, 29)),
        ("v1/fine_tuning/jobs/{}", "ftjob-" + _rand(rng, BASE62, 24)),
        ("v1/conversations/{}/items", "conv_" + _rand(rng, HEX, 48)),
        ("v1/fine_tuning/jobs/{}", str(uuid.UUID(int=rng.getrandbits(128), version=4))),
        ("v1/models/{}", f"gpt-4o-mini-{dashed}"),
        ("v1/models/{}", f"claude-3-5-sonnet-{date}"),
        ("v1/models/{}", f"ft:gpt-4o-mini-{dashed}:{_rand(rng, LOWER, 8)}::{_rand(rng, BASE62, 8)}"),
        ("v1beta/cachedContents/{}", _rand(rng, LOWER, 24)),
        ("model/{}/invoke", quote(arn, safe="")),
        ("model/{}/converse", f"anthropic.claude-3-haiku-{date}-v1:0"),
        ("v1/projects/{}/locations/us-central1/endpoints/1:predict", account),
        ("api/v1/generation/{}", _openrouter_id(rng)),
        ("v1/cursors/{}", _cursor(rng)),
    ]


def _cursor(rng: random.Random) -> str:
    """A base64 JSON paging cursor: ids and timestamps, Hugging Face Hub style included."""
    shapes = [
        {"id": "batch_" + _rand(rng, BASE62, 12), "created_at": rng.randint(1_600_000_000, 1_999_999_999)},
        {"id": "obj_" + _rand(rng, BASE62, 12), "ts": rng.randint(1_600_000_000_000, 1_999_999_999_999)},
        {"last_id": rng.randint(10**9, 10**10 - 1)},
        {"last_id": rng.randint(10**15, 10**16 - 1)},
        {"$or": [{"downloads": rng.randint(0, 5_000_000)}, {"_id": {"$gt": "%024x" % rng.getrandbits(96)}}]},
    ]
    raw = json.dumps(rng.choice(shapes), separators=(",", ":")).encode()
    return _b64url(raw) if rng.random() < 0.5 else quote(base64.b64encode(raw).decode(), safe="")


def _openrouter_id(rng: random.Random) -> str:
    return f"gen-{rng.randint(1_600_000_000, 1_999_999_999)}-{_rand(rng, BASE62, 20)}"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _queries(rng: random.Random) -> List[str]:
    """Query strings with no personal data the proxy should act on (credentials included)."""
    date = f"20{rng.randint(23, 26)}{rng.randint(1, 12):02d}{rng.randint(1, 28):02d}"
    key_id = "AK" + "IA" + _rand(rng, string.ascii_uppercase + string.digits, 16)
    jwt = ".".join(
        [_b64url(b'{"alg":"RS256","typ":"JWT"}'), _b64url(json.dumps({"sub": str(rng.randint(10**8, 10**12))}).encode()),
         _rand(rng, BASE62 + "-_", 43)]
    )
    account = f"runner-{_rand(rng, LOWER, 6)}@proj-{_rand(rng, LOWER, 6)}.iam.gserviceaccount.com"
    policy = _b64url(json.dumps({"Statement": [{"Resource": "https://d1.cloudfront.net/*", "Condition": {
        "DateLessThan": {"AWS:EpochTime": rng.randint(1_700_000_000, 1_999_999_999)}}}]}).encode())
    return [
        f"id={_openrouter_id(rng)}",
        "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=" + quote(f"{account}/{date}/auto/storage/goog4_request", safe="")
        + f"&X-Goog-Date={date}T120000Z&X-Goog-Expires=900&X-Goog-SignedHeaders=host&X-Goog-Signature={_rand(rng, HEX, 256)}",
        "GoogleAccessId=" + quote(account, safe="") + f"&Expires={rng.randint(1_700_000_000, 1_999_999_999)}&Signature="
        + quote(base64.b64encode(rng.randbytes(128)).decode(), safe=""),
        f"sv=2022-11-02&sr=b&sp=r&skoid={uuid.UUID(int=rng.getrandbits(128), version=4)}&sktid="
        f"{uuid.UUID(int=rng.getrandbits(128), version=4)}&skt={dashed_date(date)}T00%3A00%3A00Z&sig="
        + quote(base64.b64encode(rng.randbytes(32)).decode(), safe=""),
        f"Policy={policy}&Signature={_rand(rng, BASE62 + '-_~', 172)}&Key-Pair-Id=K{_rand(rng, string.ascii_uppercase + string.digits, 13)}",
        f"limit=20&after={_cursor(rng)}",
        f"cursor={_cursor(rng)}",
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + quote(f"{key_id}/{date}/us-east-1/s3/aws4_request", safe="")
        + f"&X-Amz-Date={date}T120000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature={_rand(rng, HEX, 64)}",
        f"model=gpt-4o-realtime-preview&access_token={jwt}",
        "token=" + "gh" + "p_" + _rand(rng, BASE62, 36),
        "alt=sse&key=" + "AI" + "za" + _rand(rng, BASE62 + "-_", 35),
        "api-version=" + rng.choice(["2024-10-21", "2024-02-15-preview", "2025-04-01-preview"]),
        "sv=2022-11-02&ss=b&sp=rl&se=2026-12-31T00%3A00%3A00Z&sig=" + quote(base64.b64encode(rng.randbytes(32)).decode(), safe=""),
        f"user_id=user-{uuid.UUID(int=rng.getrandbits(128), version=4)}",
        f"purpose=batch&limit={rng.randint(1, 100)}&order=desc&after=file-{_rand(rng, BASE62, 24)}",
        f"limit=20&after={_rand(rng, LOWER, 24)}&effective_at[gt]={rng.randint(1_600_000_000, 1_999_999_999)}",
        # Card-, SSN- and phone-shaped digits under id names are ids.
        f"id=4111111111111111&after={rng.randint(10**8, 10**9 - 1)}&user=415555{rng.randint(1000, 9999)}",
        f"pageSize=100&pageToken={_rand(rng, BASE62 + '-_', 40)}",
    ]


def dashed_date(date: str) -> str:
    return f"{date[:4]}-{date[4:6]}-{date[6:]}"


def _scan(path: str, query: Optional[str]) -> Tuple[str, Optional[str]]:
    with request_scan_budget(separate=True):
        result = scan_url("corpus", path, query, None, "corpus", None)
    return result.path, result.query


def _changed(path: str, query: Optional[str]) -> int:
    """Pieces a scan changed, in the raw (ext_proc) and decoded (catch-all) forms."""
    changed = 0
    for form in (path, unquote(path)):
        new_path, new_query = _scan(form, query)
        changed += sum(a != b for a, b in zip(form.split("/"), new_path.split("/")))
        changed += sum(a != b for a, b in zip((query or "").split("&"), (new_query or "").split("&")))
    return changed


def provider_corpus(count: int, seed: int) -> Dict[str, object]:
    rng = random.Random(seed)  # nosec B311 - synthetic ids, not security
    examples: List[str] = []
    changed = urls = pieces = 0
    targets: List[Tuple[str, Optional[str]]] = [("/" + path, None) for path in PROVIDER_PATHS]
    ids = 0
    while ids < count:
        for template, identifier in _random_ids(rng)[: count - ids]:
            targets.append(("/" + template.format(identifier), None))
            ids += 1
            if ids % 50 == 0:
                targets.extend(("/v1/files", query) for query in _queries(rng))
    started = time.perf_counter()
    for path, query in targets:
        urls += 1
        pieces += len([p for p in path.split("/") if p]) + len([p for p in (query or "").split("&") if p])
        hit = _changed(path, query)
        if hit:
            changed += hit
            if len(examples) < 20:
                examples.append(path + ("?" + query if query else ""))
    return {"urls": urls, "random_ids": ids, "pieces": pieces, "pieces_changed": changed,
            "changed_examples": examples, "seconds": round(time.perf_counter() - started, 1)}


def personal_corpus(rounds: int, seed: int) -> Dict[str, object]:
    rng = random.Random(seed + 1)  # nosec B311 - synthetic values, not security
    by_kind: Dict[str, List[int]] = {}
    for _ in range(rounds):
        ssn = f"{rng.randint(101, 665):03d}-{rng.randint(10, 99):02d}-{rng.randint(1000, 9999):04d}"
        phone = rng.choice([f"+1 415 555 {rng.randint(1000, 9999)}", f"(415) 555-{rng.randint(1000, 9999)}",
                            f"415-555-{rng.randint(1000, 9999)}"])
        card = rng.choice(["4111 1111 1111 1111", "5555-5555-5555-4444", "6011 1111 1111 1117"])
        for kind, value in (("EMAIL", f"maria.garcia{rng.randint(1, 999)}@example.com"), ("SSN", ssn),
                            ("PHONE", phone), ("CREDIT_CARD", card)):
            number = str(rng.randint(1, 9999))
            for encoding, piece in (("raw", value), ("encoded", quote(value, safe="")), ("plus", quote_plus(value)),
                                    ("encoded-twice", quote(quote(value, safe=""), safe="")),
                                    ("base64url", _b64url(value.encode())),
                                    ("number-before", quote(number + " " + value, safe="")),
                                    ("number-after", quote(value + " " + number, safe="")),
                                    ("number-before-plus", quote_plus(number + " " + value)),
                                    ("number-after-plus", quote_plus(value + " " + number)),
                                    ("glued-dash", "user-" + quote(value, safe="")),
                                    ("glued-underscore", quote(value, safe="") + "_files")):
                for where in ("path", "query"):
                    if where == "path" and "plus" in encoding:
                        continue
                    path, query = ("/v1/users/" + piece + "/files", "limit=5") if where == "path" else ("/v1/files", "to=" + piece)
                    new_path, new_query = _scan(path, query)
                    found = piece not in new_path + "?" + (new_query or "")
                    stats = by_kind.setdefault(f"{where}/{encoding}/{kind}", [0, 0])
                    stats[0] += found
                    stats[1] += 1
        # Digits only under a name that says what they are (gated as "named").
        digits = {"CREDIT_CARD": card.replace(" ", "").replace("-", ""), "SSN": ssn.replace("-", ""),
                  "PHONE": "415555" + str(rng.randint(1000, 9999))}
        for kind, name in (("CREDIT_CARD", rng.choice(["card", "card_number", "cardNumber", "cc", "pan"])),
                           ("SSN", rng.choice(["ssn", "social_security_number", "tin"])),
                           ("PHONE", rng.choice(["phone", "mobile", "tel", "msisdn", "phone_number"]))):
            new_path, new_query = _scan("/v1/files", f"limit=5&{name}={digits[kind]}")
            stats = by_kind.setdefault(f"query/named/{kind}", [0, 0])
            stats[0] += digits[kind] not in (new_query or "")
            stats[1] += 1
    missed = sum(seen - hit for hit, seen in by_kind.values())
    must = sum(seen - hit for key, (hit, seen) in by_kind.items()
               if key.split("/")[1] in ("raw", "encoded", "plus", "named") or key.split("/")[1].startswith("number"))
    return {"values": sum(seen for _hit, seen in by_kind.values()), "missed": missed, "missed_gated": must,
            "by_kind": {key: f"{hit}/{seen}" for key, (hit, seen) in sorted(by_kind.items())}}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--random", type=int, default=100_000, help="random provider ids (default 100000)")
    parser.add_argument("--personal", type=int, default=100, help="rounds of personal values")
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args(argv)
    with patch.object(settings, "REQUEST_PATH_PII_POLICY", "redact"), patch.object(AuditLogger, "_enqueue_log", lambda *_a: None):
        result = {"provider": provider_corpus(args.random, args.seed), "personal": personal_corpus(args.personal, args.seed)}
    print(json.dumps(result, indent=2))
    failed = result["provider"]["pieces_changed"] or result["personal"]["missed_gated"]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
