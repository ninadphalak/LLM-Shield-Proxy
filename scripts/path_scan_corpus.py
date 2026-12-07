"""Measures the URL path scan on real provider path shapes and on hostile paths.

The proxy scans each URL path segment with the header rules (REQUEST_PATH_PII_POLICY). A
segment that is changed by mistake breaks the call, so the false-positive count on the paths
providers actually use must be 0. This script builds two corpora and reports counts:

- provider: fixed paths of the OpenAI, Anthropic, Gemini, Vertex AI, Azure OpenAI, Bedrock,
  Mistral, Cohere, Ollama and LiteLLM APIs, plus N random provider-style ids (file, batch,
  assistant, thread, run, vector store, message, response, tool-call and fine-tune ids,
  UUIDs, Bedrock ARNs, Azure deployment names, model names with dates and tags) placed in
  the segment those ids occupy. Reported: segments scanned, segments changed.
- hostile: emails, US SSNs, formatted phone numbers and formatted card numbers in a path
  segment, raw, percent-encoded once, percent-encoded twice and base64url-encoded.
  Reported: caught, missed; and the same for the target as a log line writes it
  (`target_for_log`, the access line): log caught, log missed.
- query: the query strings an Envoy ext_proc listener sees, scanned pair by pair as the
  `:path` query is: OpenRouter generation ids, AWS presigned links (their key id is a
  credential), `access_token=` JWTs, GitHub tokens, Gemini `key=`, Azure SAS signatures,
  LiteLLM `user_id=`, paging cursors. Reported: pairs scanned, pairs changed.
- hostile query: the hostile values as query values under the names clients use for them
  (`user_id=`, `email=`, the OpenAI admin `actor_emails[]=` filter), percent-encoded,
  `+`-encoded and base64url-encoded. Reported: caught, missed, log caught, log missed.

Run: python scripts/path_scan_corpus.py [--random 100000] [--queries 10000] [--seed 1] [--json]
Synthetic values only; nothing is sent anywhere. Exit status 1 when a provider segment is
changed or a hostile segment is missed, by the forwarding scan or in the log line.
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
from typing import Dict, List, Tuple
from urllib.parse import quote, quote_plus

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from llm_shield_proxy.engines.pii_engine import request_scan_budget  # noqa: E402
from llm_shield_proxy.engines.request_scan import scan_path, scan_query_string, target_for_log  # noqa: E402

BASE62 = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
LOWER_DIGITS = string.ascii_lowercase + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits

PROVIDER_PATHS: Tuple[str, ...] = (
    # OpenAI
    "v1/chat/completions",
    "v1/completions",
    "v1/embeddings",
    "v1/moderations",
    "v1/models",
    "v1/models/gpt-4o-2024-08-06",
    "v1/models/ft:gpt-4o-mini-2024-07-18:acme-corp::9xYz1234",
    "v1/responses",
    "v1/responses/resp_67cb71b351908190a308f3859487620d06981a8637e6bc44/input_items",
    "v1/audio/speech",
    "v1/audio/transcriptions",
    "v1/images/generations",
    "v1/files",
    "v1/files/file-abc123XYZ789/content",
    "v1/uploads/upload_abc123/parts",
    "v1/batches/batch_67f3a1b2c3d4e5f6a7b8c9d0/cancel",
    "v1/fine_tuning/jobs/ftjob-abc123/events",
    "v1/fine_tuning/jobs/ftjob-abc123/checkpoints",
    "v1/assistants/asst_abc123",
    "v1/threads/thread_abc123/messages/msg_abc123",
    "v1/threads/thread_abc123/runs/run_def456/steps/step_xyz789",
    "v1/threads/thread_abc123/runs/run_def456/submit_tool_outputs",
    "v1/vector_stores/vs_abc123/files/file-xyz789",
    "v1/vector_stores/vs_abc123/file_batches/vsfb_abc123/cancel",
    "v1/realtime/sessions",
    "v1/organization/projects/proj_abc123/api_keys",
    "v1/chat/completions/chatcmpl-AyPNinnUqUDYo9SAdA52NobMflmj2/messages",
    # Anthropic
    "v1/messages",
    "v1/messages/count_tokens",
    "v1/messages/batches/msgbatch_01HkcTjaV5uDC8jWR4ZsDV8d/results",
    "v1/models/claude-3-5-sonnet-20241022",
    "v1/files/file_011CNha8iCJcU1wXNR6q4V8w",
    "v1/complete",
    # Gemini
    "v1beta/models/gemini-1.5-pro-002:generateContent",
    "v1beta/models/gemini-2.0-flash-001:streamGenerateContent",
    "v1beta/models/text-embedding-004:batchEmbedContents",
    "v1beta/tunedModels/my-tuned-model-abc123:generateContent",
    "v1beta/cachedContents/abc123def456",
    "v1beta/files/abc-123xyz",
    "upload/v1beta/files",
    # Vertex AI
    "v1/projects/my-project-123456/locations/us-central1/publishers/google/models/gemini-1.5-pro:streamGenerateContent",
    "v1/projects/acme-prod/locations/europe-west4/publishers/anthropic/models/claude-3-5-sonnet-v2@20241022:rawPredict",
    "v1/projects/123456789012/locations/us-east5/endpoints/8675309:predict",
    # Azure OpenAI
    "openai/deployments/gpt-4o-prod-eastus2/chat/completions",
    "openai/deployments/text-embedding-3-large/embeddings",
    "openai/v1/chat/completions",
    # Bedrock (the model id or ARN is one segment, percent-encoded)
    "model/anthropic.claude-3-5-sonnet-20241022-v2:0/invoke",
    "model/anthropic.claude-3-5-sonnet-20241022-v2:0/invoke-with-response-stream",
    "model/meta.llama3-1-70b-instruct-v1:0/converse",
    "model/"
    + quote("arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0", safe="")
    + "/converse-stream",
    "model/" + quote("arn:aws:bedrock:eu-central-1:210987654321:provisioned-model/abc123def456", safe="") + "/invoke",
    # Mistral
    "v1/chat/completions",
    "v1/fim/completions",
    "v1/agents/completions",
    "v1/fine_tuning/jobs/7ad642c1-fc6f-4b6a-a0f5-0a1b2c3d4e5f",
    # Cohere
    "v2/chat",
    "v2/embed",
    "v2/rerank",
    "v1/datasets/my-dataset-abc123",
    "v1/connectors/my-connector-1",
    # Ollama
    "api/chat",
    "api/generate",
    "api/tags",
    "api/show",
    "api/embed",
    # LiteLLM proxy
    "key/info",
    "key/generate",
    "team/info",
    "model/info",
    "health/readiness",
    "v1/model/info",
    "spend/logs",
)


def _rand(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def _random_ids(rng: random.Random) -> List[Tuple[str, str]]:
    """(path template, id) pairs, one per provider-style id shape; {} marks the id segment."""
    date = f"20{rng.randint(23, 26)}{rng.randint(1, 12):02d}{rng.randint(1, 28):02d}"
    dashed_date = f"{date[:4]}-{date[4:6]}-{date[6:]}"
    account = "".join(rng.choice(string.digits) for _ in range(12))
    region = rng.choice(["us-east-1", "us-west-2", "eu-central-1", "ap-northeast-1", "eu-west-3"])
    words = ["gpt4o", "prod", "eastus2", "chat", "team", "alpha", "beta", "west", "embed", "large", "mini", "v2"]
    return [
        ("v1/files/{}/content", "file-" + _rand(rng, BASE62, 24)),
        ("v1/batches/{}", "batch_" + _rand(rng, HEX, 32)),
        ("v1/assistants/{}", "asst_" + _rand(rng, BASE62, 24)),
        ("v1/threads/{}/messages", "thread_" + _rand(rng, BASE62, 24)),
        ("v1/threads/thread_abc/runs/{}", "run_" + _rand(rng, BASE62, 24)),
        ("v1/vector_stores/{}/files", "vs_" + _rand(rng, BASE62, 24)),
        ("v1/messages/batches/{}", "msgbatch_01" + _rand(rng, BASE62, 22)),
        ("v1/files/{}", "file_011C" + _rand(rng, BASE62, 20)),
        ("v1/responses/{}", "resp_" + _rand(rng, HEX, 48)),
        ("v1/chat/completions/{}", "chatcmpl-" + _rand(rng, BASE62, 29)),
        ("v1/fine_tuning/jobs/{}", "ftjob-" + _rand(rng, BASE62, 24)),
        ("v1/uploads/{}", "upload_" + _rand(rng, BASE62, 24)),
        ("v1/organization/projects/{}", "proj_" + _rand(rng, BASE62, 24)),
        ("v1/conversations/{}/items", "conv_" + _rand(rng, HEX, 48)),
        ("v1/fine_tuning/jobs/{}", str(uuid.UUID(int=rng.getrandbits(128), version=4))),
        ("team/{}", str(uuid.UUID(int=rng.getrandbits(128), version=4))),
        ("v1/models/{}", f"gpt-4o-mini-{dashed_date}"),
        ("v1/models/{}", f"claude-3-5-sonnet-{date}"),
        ("v1/models/{}", f"ft:gpt-4o-mini-{dashed_date}:{_rand(rng, LOWER_DIGITS, 8)}::{_rand(rng, BASE62, 8)}"),
        ("v1beta/models/{}", f"gemini-{rng.randint(1, 3)}.{rng.randint(0, 5)}-pro-{rng.randint(1, 9):03d}:generateContent"),
        ("v1beta/cachedContents/{}", _rand(rng, LOWER_DIGITS, 24)),
        ("openai/deployments/{}/chat/completions", "-".join(rng.sample(words, 3))),
        (
            "model/{}/invoke",
            quote(
                f"arn:aws:bedrock:{region}:{account}:inference-profile/us.anthropic.claude-3-5-sonnet-{date}-v2:0",
                safe="",
            ),
        ),
        ("model/{}/converse", f"anthropic.claude-3-haiku-{date}-v1:0"),
        ("api/{}", rng.choice(["chat", "generate", "embed"])),
        ("v1/projects/{}/locations/us-central1/publishers/google/models/gemini-1.5-pro:predict", account),
        ("v1/datasets/{}", "ds-" + _rand(rng, LOWER_DIGITS, 16)),
        ("api/v1/generation/{}", _openrouter_id(rng)),
    ]


def _openrouter_id(rng: random.Random) -> str:
    """OpenRouter generation id: gen-<unix seconds>-<20 base62>; the timestamp and the next
    digit look like a phone number to the pattern."""
    return f"gen-{rng.randint(1_600_000_000, 1_999_999_999)}-{_rand(rng, BASE62, 20)}"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _jwt(rng: random.Random) -> str:
    """An unsigned JWT-shaped token; its claims carry an email, as access tokens often do."""
    claims = {
        "sub": str(rng.randint(10**8, 10**12)),
        "email": f"{_rand(rng, string.ascii_lowercase, 6)}@example.com",
        "exp": rng.randint(1_700_000_000, 1_999_999_999),
    }
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    return ".".join([header, _b64url(json.dumps(claims).encode()), _rand(rng, BASE62 + "-_", 43)])


def _random_queries(rng: random.Random) -> List[Tuple[str, str]]:
    """(path, raw query) pairs an ext_proc listener sees; none carries personal data the
    proxy should act on (credentials are meant for the upstream)."""
    date = f"20{rng.randint(23, 26)}{rng.randint(1, 12):02d}{rng.randint(1, 28):02d}"
    region = rng.choice(["us-east-1", "us-west-2", "eu-central-1"])
    key_id = "AK" + "IA" + _rand(rng, UPPER_DIGITS, 16)
    presigned = (
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="
        + quote(f"{key_id}/{date}/{region}/s3/aws4_request", safe="")
        + f"&X-Amz-Date={date}T{rng.randint(0, 23):02d}{rng.randint(0, 59):02d}00Z"
        + f"&X-Amz-Expires={rng.choice([300, 900, 3600])}&X-Amz-SignedHeaders=host"
        + f"&X-Amz-Signature={_rand(rng, HEX, 64)}"
    )
    google_key = "AI" + "za" + _rand(rng, BASE62 + "-_", 35)
    github_token = "gh" + "p_" + _rand(rng, BASE62, 36)
    sas = quote(base64.b64encode(rng.randbytes(32)).decode("ascii"), safe="")
    user_id = rng.choice(["default_user_id", f"user-{uuid.UUID(int=rng.getrandbits(128), version=4)}", _rand(rng, LOWER_DIGITS, 12)])
    return [
        ("api/v1/generation", f"id={_openrouter_id(rng)}"),
        (f"bucket-{_rand(rng, LOWER_DIGITS, 6)}/batch/input.jsonl", presigned),
        ("v1/realtime", f"model=gpt-4o-realtime-preview&access_token={_jwt(rng)}"),
        ("v1/files", f"token={github_token}"),
        ("v1beta/models/gemini-1.5-pro:streamGenerateContent", f"alt=sse&key={google_key}"),
        ("openai/deployments/gpt4o/chat/completions", rng.choice(["api-version=2024-10-21", "api-version=2024-02-15-preview"])),
        ("container/blob.json", f"sv=2022-11-02&ss=b&srt=co&sp=rl&se=2026-12-31T00%3A00%3A00Z&sig={sas}"),
        ("key/info", f"user_id={user_id}"),
        ("v1/files", f"purpose=batch&limit={rng.randint(1, 100)}&order=desc&after=file-{_rand(rng, BASE62, 24)}"),
        ("v1/organization/audit_logs", f"limit=20&after={_rand(rng, LOWER_DIGITS, 24)}&effective_at[gt]={rng.randint(1_600_000_000, 1_999_999_999)}"),
        ("v1beta/files", f"pageSize=100&pageToken={_rand(rng, BASE62 + '-_', 40)}"),
    ]


def _segments(path: str) -> int:
    return len([segment for segment in path.split("/") if segment])


def provider_corpus(count: int, seed: int) -> Dict[str, object]:
    """Scans the fixed provider paths and `count` random ids. Counts changed segments."""
    rng = random.Random(seed)  # nosec B311 - synthetic test ids, not security
    paths: List[str] = list(PROVIDER_PATHS)
    while len(paths) < len(PROVIDER_PATHS) + count:
        for template, identifier in _random_ids(rng):
            paths.append(template.format(identifier))
    paths = paths[: len(PROVIDER_PATHS) + count]
    changed: List[str] = []
    segments = 0
    started = time.perf_counter()
    for path in paths:
        segments += _segments(path)
        with request_scan_budget(separate=True):
            _new_path, findings = scan_path(path)
        if findings:
            changed.append(f"{path} -> {[finding.entity_types for finding in findings]}")
    elapsed = time.perf_counter() - started
    return {
        "paths": len(paths),
        "fixed_paths": len(PROVIDER_PATHS),
        "random_ids": count,
        "segments_scanned": segments,
        "segments_changed": len(changed),
        "changed_examples": changed[:20],
        "seconds": round(elapsed, 2),
    }


def _hostile_values(rng: random.Random) -> List[Tuple[str, str]]:
    first = rng.choice(["maria", "john", "wei", "fatima", "olu", "anna", "raj"])
    last = rng.choice(["garcia", "smith", "chen", "khan", "adeyemi", "novak", "patel"])
    domain = rng.choice(["example.com", "example.org", "mail.example.net"])
    ssn = f"{rng.randint(101, 665):03d}-{rng.randint(10, 99):02d}-{rng.randint(1000, 9999):04d}"
    phone = rng.choice(
        [
            f"+1 415 555 {rng.randint(1000, 9999)}",
            f"(415) 555-{rng.randint(1000, 9999)}",
            f"+44 20 7946 {rng.randint(1000, 9999)}",
            f"415-555-{rng.randint(1000, 9999)}",
        ]
    )
    card = rng.choice(["4111 1111 1111 1111", "5555-5555-5555-4444", "3782 822463 10005", "6011 1111 1111 1117"])
    return [
        ("EMAIL", f"{first}.{last}@{domain}"),
        ("SSN", ssn),
        ("PHONE", phone),
        ("CREDIT_CARD", card),
    ]


def hostile_corpus(count: int, seed: int) -> Dict[str, object]:
    """Puts each hostile value in a path segment raw, encoded once and encoded twice."""
    rng = random.Random(seed + 1)  # nosec B311 - synthetic values, not security
    templates = ("v1/users/{}/files", "v1/records/{}", "api/customers/{}/history")
    caught = 0
    missed: List[str] = []
    log_missed: List[str] = []
    total = 0
    by_kind: Dict[str, List[int]] = {}
    for _ in range(count):
        for kind, value in _hostile_values(rng):
            for encoding, segment in (
                ("raw", value),
                ("encoded", quote(value, safe="")),
                ("encoded-twice", quote(quote(value, safe=""), safe="")),
                ("base64url", base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")),
            ):
                path = rng.choice(templates).format(segment)
                with request_scan_budget(separate=True):
                    new_path, findings = scan_path(path)
                total += 1
                stats = by_kind.setdefault(f"{kind}/{encoding}", [0, 0])
                stats[1] += 1
                if findings and value not in new_path and segment not in new_path:
                    caught += 1
                    stats[0] += 1
                else:
                    missed.append(f"{kind}/{encoding}")
                logged = target_for_log("/" + path)
                if value in logged or segment in logged:
                    log_missed.append(f"{kind}/{encoding}")
    return {
        "segments": total,
        "caught": caught,
        "missed": len(missed),
        "missed_kinds": sorted(set(missed)),
        "log_caught": total - len(log_missed),
        "log_missed": len(log_missed),
        "log_missed_kinds": sorted(set(log_missed)),
        "by_kind": {key: f"{hit}/{seen}" for key, (hit, seen) in sorted(by_kind.items())},
    }


def query_corpus(count: int, seed: int) -> Dict[str, object]:
    """Scans `count` rounds of provider query strings the way ext_proc scans a `:path` query."""
    rng = random.Random(seed + 2)  # nosec B311 - synthetic test ids, not security
    changed: List[str] = []
    pairs = 0
    started = time.perf_counter()
    for _ in range(count):
        for path, query in _random_queries(rng):
            pairs += len([piece for piece in query.split("&") if piece])
            with request_scan_budget(separate=True):
                _new_query, findings = scan_query_string(query)
            if findings:
                changed.append(f"{path}?{query[:120]} -> {[finding.entity_types for finding in findings]}")
    return {
        "rounds": count,
        "pairs_scanned": pairs,
        "pairs_changed": len(changed),
        "changed_examples": changed[:20],
        "seconds": round(time.perf_counter() - started, 2),
    }


def hostile_query_corpus(count: int, seed: int) -> Dict[str, object]:
    """Puts each hostile value in a query value, encoded the ways clients encode queries."""
    rng = random.Random(seed + 3)  # nosec B311 - synthetic values, not security
    names = ("user_id", "email", "actor_emails[]", "emails", "customer", "to")
    caught = 0
    missed: List[str] = []
    log_missed: List[str] = []
    by_kind: Dict[str, List[int]] = {}
    for _ in range(count):
        for kind, value in _hostile_values(rng):
            for encoding, encoded in (
                ("encoded", quote(value, safe="")),
                ("plus", quote_plus(value)),
                ("base64url", _b64url(value.encode("utf-8"))),
            ):
                query = f"limit=20&{rng.choice(names)}={encoded}&order=desc"
                with request_scan_budget(separate=True):
                    new_query, findings = scan_query_string(query)
                stats = by_kind.setdefault(f"{kind}/{encoding}", [0, 0])
                stats[1] += 1
                if findings and encoded not in new_query and value not in new_query:
                    caught += 1
                    stats[0] += 1
                else:
                    missed.append(f"{kind}/{encoding}")
                logged = target_for_log("/v1/files?" + query)
                if encoded in logged or value in logged:
                    log_missed.append(f"{kind}/{encoding}")
    values = sum(seen for _hit, seen in by_kind.values())
    return {
        "values": values,
        "caught": caught,
        "missed": len(missed),
        "missed_kinds": sorted(set(missed)),
        "log_caught": values - len(log_missed),
        "log_missed": len(log_missed),
        "log_missed_kinds": sorted(set(log_missed)),
        "by_kind": {key: f"{hit}/{seen}" for key, (hit, seen) in sorted(by_kind.items())},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--random", type=int, default=100_000, help="random provider-style ids (default 100000)")
    parser.add_argument("--hostile", type=int, default=250, help="hostile rounds, 4 values x 4 encodings each")
    parser.add_argument("--queries", type=int, default=10_000, help="rounds of provider query strings")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    args = parser.parse_args()

    result = {
        "provider": provider_corpus(args.random, args.seed),
        "hostile": hostile_corpus(args.hostile, args.seed),
        "query": query_corpus(args.queries, args.seed),
        "hostile_query": hostile_query_corpus(args.hostile, args.seed),
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        provider, hostile = result["provider"], result["hostile"]
        print(
            f"provider: {provider['paths']} paths ({provider['fixed_paths']} fixed, {provider['random_ids']} random ids), "
            f"{provider['segments_scanned']} segments scanned, {provider['segments_changed']} changed, "
            f"{provider['seconds']} s"
        )
        for example in provider["changed_examples"]:  # type: ignore[union-attr]
            print(f"  changed: {example}")
        print(
            f"hostile: {hostile['segments']} segments, {hostile['caught']} caught, {hostile['missed']} missed; "
            f"log line {hostile['log_caught']} caught, {hostile['log_missed']} missed"
        )
        for kind, ratio in hostile["by_kind"].items():  # type: ignore[union-attr]
            print(f"  {kind}: {ratio}")
        query, hostile_query = result["query"], result["hostile_query"]
        print(
            f"query: {query['rounds']} rounds, {query['pairs_scanned']} pairs scanned, "
            f"{query['pairs_changed']} changed, {query['seconds']} s"
        )
        for example in query["changed_examples"]:  # type: ignore[union-attr]
            print(f"  changed: {example}")
        print(
            f"hostile query: {hostile_query['values']} values, {hostile_query['caught']} caught, "
            f"{hostile_query['missed']} missed; log line {hostile_query['log_caught']} caught, "
            f"{hostile_query['log_missed']} missed"
        )
        for kind, ratio in hostile_query["by_kind"].items():  # type: ignore[union-attr]
            print(f"  {kind}: {ratio}")
    failed = (
        result["provider"]["segments_changed"]  # type: ignore[index]
        or result["hostile"]["missed"]  # type: ignore[index]
        or result["hostile"]["log_missed"]  # type: ignore[index]
        or result["query"]["pairs_changed"]  # type: ignore[index]
        or result["hostile_query"]["missed"]  # type: ignore[index]
        or result["hostile_query"]["log_missed"]  # type: ignore[index]
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
