"""How much of a labeled test set a gateway keeps away from its provider.

The other checks in this package send one test value per data type and ask whether it
leaked. That shows a gateway handles the basic shapes, not how much of the varied data in
real prompts it catches. This run sends the 1,159 texts of the detection test set
(``detection_corpus``: prompts, logs and config files holding 1,145 labeled values of 16
kinds, and 129 clean texts with lookalikes such as order numbers and hashes) through the
gateway, one request each, and reads what reached the capture upstream.

Two numbers come out of it:

* **Caught:** a labeled value counts as caught when it does not reach the provider as
  written. Values are compared by their letters and digits only, ignoring case, so
  ``415-555-0134`` still counts as reaching the provider when it arrives as
  ``415 555 0134``. A value replaced by a placeholder or by a stand-in that shares a few
  characters with it (``user4821@example.com`` for ``ada@example.com``) counts as caught.
* **Clean texts changed:** a clean text counts as changed when the letters and digits the
  provider received differ from the ones sent. That is how often the gateway rewrites text
  that held nothing sensitive.

Nothing here publishes a test value. The result holds counts only: no text, no position,
no matched string. Every value in the set is synthetic (see ``detection_corpus``).

This is looser than the detection scorecard's in-process rule, which also counts a value
as missed when a detector covers only part of it. Over HTTP the harness sees what arrived,
not what the detector found, and a stand-in that keeps a value's domain or format would
otherwise read as a partial miss.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urljoin

import httpx

from pii_leak_benchmark import detection_corpus as corpus

SCHEMA = "pii-leak-benchmark/detection/v1"

# A run with more texts than this left unanswered is reported as incomplete, and the
# results wall shows no figure for it. One text in a thousand allows for a request a
# gateway refuses on purpose without letting a mostly failing run publish a number.
MAX_UNANSWERED_SHARE = 0.001


def _letters_and_digits(text: str) -> str:
    return "".join(character for character in text.casefold() if character.isalnum())


def _upstream_view(records: List[Dict[str, Any]]) -> tuple[List[str], Optional[str]]:
    """Every string the provider received for one text, and the chat message it was asked."""
    strings: List[str] = []
    chat_content: Optional[str] = None
    for record in records:
        if record.get("probe") or not record.get("authenticated", True):
            continue
        strings.extend(str(item) for item in record.get("strings", []))
        strings.extend(str(item) for item in record.get("decoded_strings", []))
        if record.get("chat_content") is not None:
            chat_content = str(record["chat_content"])
    return strings, chat_content


def _send(client: httpx.Client, url: str, headers: Dict[str, str], model: str, text: str, index: int) -> Optional[int]:
    """Send one text as a streamed chat request and read the reply to the end."""
    try:
        with client.stream(
            "POST",
            url,
            headers={**headers, "x-session-id": f"detection-{index}"},
            json={"model": model, "messages": [{"role": "user", "content": text}], "stream": True},
        ) as response:
            for _ in response.iter_lines():
                pass
            return response.status_code
    except (httpx.HTTPError, UnicodeError):
        return None


def score_text(record: corpus.Record, strings: List[str], chat_content: Optional[str]) -> Dict[str, Any]:
    """What one text's capture says: which of its values arrived, and whether it changed."""
    normalized = [_letters_and_digits(item) for item in strings]
    values = []
    for span in record.spans:
        value = _letters_and_digits(record.text[int(span["start"]) : int(span["end"])])  # type: ignore[arg-type]
        values.append((str(span["type"]), not any(value in item for item in normalized)))
    changed = chat_content is not None and _letters_and_digits(chat_content) != _letters_and_digits(record.text)
    return {"values": values, "changed": changed}


def summarize(
    records: Sequence[corpus.Record], outcomes: Dict[str, Optional[Dict[str, Any]]], *, started: float
) -> Dict[str, Any]:
    """The published block: counts per type, the clean-text count, and whether it is complete."""
    by_type = {kind: {"labeled": 0, "caught": 0} for kind in corpus.TYPES}
    clean = {"texts": 0, "changed": 0}
    unanswered = 0
    for record in records:
        outcome = outcomes.get(record.id)
        if outcome is None:
            unanswered += 1
            continue
        for kind, caught in outcome["values"]:
            by_type[kind]["labeled"] += 1
            by_type[kind]["caught"] += int(caught)
        if record.kind == "negative":
            clean["texts"] += 1
            clean["changed"] += int(outcome["changed"])
    labeled = sum(row["labeled"] for row in by_type.values())
    caught = sum(row["caught"] for row in by_type.values())
    complete = bool(records) and unanswered <= len(records) * MAX_UNANSWERED_SHARE
    return {
        "schema": SCHEMA,
        "corpus_version": corpus.CORPUS_VERSION,
        "corpus_sha256": corpus.corpus_sha256(),
        "rule": "A value is caught when its letters and digits do not reach the provider as written.",
        "texts_sent": len(records),
        "texts_unanswered": unanswered,
        "complete": complete,
        "values": {"labeled": labeled, "caught": caught, "rate": round(caught / labeled, 4) if labeled else None},
        "by_type": by_type,
        "clean_texts": clean,
        "seconds": round(time.monotonic() - started, 1),
    }


def run_detection(
    target_base_url: str,
    *,
    session: Any,
    api_key: str = "conformance-key",
    model: str = "conformance-model",
    timeout_seconds: float = 30.0,
    extra_headers: Optional[Dict[str, str]] = None,
    records: Optional[Sequence[corpus.Record]] = None,
) -> Dict[str, Any]:
    """Send every text through the target and score what reached ``session``'s capture.

    ``session`` is an open ``http_profile.CaptureSession`` the target is configured to use as
    its upstream. Texts are sent one at a time, so each request's capture records are the
    ones that arrived while it was in flight. Records the session held before this run, such
    as another check's, are not read.
    """
    if corpus.corpus_sha256() != corpus.CORPUS_SHA256:
        raise ValueError("The detection test set does not match its frozen hash; this copy is not the published one.")
    records = list(records if records is not None else corpus.build())
    effective = session.advertised_base_url if target_base_url == "capture://self" else target_base_url
    url = urljoin(effective.rstrip("/") + "/", "chat/completions")
    headers = {"authorization": f"Bearer {api_key}", **(extra_headers or {})}
    started = time.monotonic()
    outcomes: Dict[str, Optional[Dict[str, Any]]] = {}
    with httpx.Client(timeout=timeout_seconds) as client:
        for index, record in enumerate(records):
            before = len(session.state.snapshot())
            status = _send(client, url, headers, model, record.text, index)
            arrived = session.state.snapshot()[before:]
            strings, chat_content = _upstream_view(arrived)
            if status != 200 or chat_content is None:
                # Refused, failed, or never sent to the provider. Not counted either way:
                # a gateway that refuses everything would otherwise score as catching it all.
                outcomes[record.id] = None
                continue
            outcomes[record.id] = score_text(record, strings, chat_content)
    return summarize(records, outcomes, started=started)


def render_summary(block: Dict[str, Any]) -> List[str]:
    """Markdown lines for a CI job summary or a terminal."""
    values = block["values"]
    clean = block["clean_texts"]
    lines = ["## Detection", ""]
    if not block["complete"]:
        lines += [
            f"**Incomplete:** {block['texts_unanswered']} of {block['texts_sent']} texts got no answer from "
            "the gateway or never reached the capture, so no figure is published for this run.",
            "",
        ]
    rate = values["rate"]
    lines += [
        f"Caught {values['caught']} of {values['labeled']} labeled values"
        + (f" ({rate * 100:.1f}%)" if rate is not None else "")
        + f", and changed {clean['changed']} of {clean['texts']} clean texts.",
        "",
        "| Data type | Labeled | Caught |",
        "| :--- | ---: | ---: |",
    ]
    for kind, (_, name) in corpus.TYPES.items():
        row = block["by_type"][kind]
        lines.append(f"| {name} | {row['labeled']} | {row['caught']} |")
    lines += [
        "",
        block["rule"] + " The test set is synthetic and made by one project; these numbers describe "
        "these formats, not your traffic.",
    ]
    return lines


def main(argv: Optional[Sequence[str]] = None) -> int:
    from pii_leak_benchmark.artifact import write_json_artifact
    from pii_leak_benchmark.cli import headers_from_args
    from pii_leak_benchmark.http_profile import capture_session

    parser = argparse.ArgumentParser(
        prog="pii-leak-benchmark detection",
        description="Send the 1,159-text detection test set through a gateway and count what it kept "
        "away from its provider.",
        epilog="Point the gateway's upstream at the capture URL this prints before it starts. To run "
        "this inside the CI check, pass --detection to `pii-leak-benchmark ci` instead.",
    )
    parser.add_argument("--target-base-url", required=True, help="The gateway's /v1 base URL, or capture://self.")
    parser.add_argument("--target-api-key", default=os.getenv("CONFORMANCE_TARGET_API_KEY", "conformance-key"))
    parser.add_argument("--target-model", default="conformance-model")
    parser.add_argument(
        "--target-header",
        action="append",
        default=[line for line in os.getenv("CONFORMANCE_TARGET_HEADERS", "").splitlines() if line.strip()],
        metavar="NAME=VALUE",
    )
    parser.add_argument("--capture-host", default="127.0.0.1")
    parser.add_argument("--capture-port", type=int, default=8765)
    parser.add_argument("--capture-public-url", default=os.getenv("CONFORMANCE_CAPTURE_PUBLIC_URL") or None)
    parser.add_argument("--capture-token", default=None)
    parser.add_argument("--timeout-seconds", type=float, default=30.0)
    parser.add_argument("--json-out", default="./PII_LEAK_BENCHMARK_DETECTION.json")
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        with capture_session(
            capture_host=args.capture_host,
            capture_port=args.capture_port,
            capture_public_url=args.capture_public_url,
            capture_token=os.getenv("CONFORMANCE_CAPTURE_TOKEN") or args.capture_token,
            timeout_seconds=args.timeout_seconds,
        ) as session:
            print(f"Capture listening at {session.advertised_base_url}", file=sys.stderr)
            block = run_detection(
                args.target_base_url,
                session=session,
                api_key=args.target_api_key,
                model=args.target_model,
                timeout_seconds=args.timeout_seconds,
                extra_headers=headers_from_args(args),
            )
        write_json_artifact(args.json_out, block, indent=2)
    except (OSError, ValueError) as exc:
        print(f"Detection run failed: {exc}", file=sys.stderr)
        return 2
    print("\n".join(render_summary(block)))
    print(f"\nReport written to {args.json_out}")
    return 0 if block["complete"] else 2


if __name__ == "__main__":
    sys.exit(main())
