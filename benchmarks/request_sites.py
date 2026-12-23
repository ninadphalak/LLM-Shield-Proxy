"""Say which field of the request a value left in, for a gateway that is already running.

The response-split report names the value types that reached the provider, not the field that
carried them. A gateway that masks chat messages and leaves a tool description alone reads there
like one that masks nothing. This sends one request per field, through the same capture and with
the same test values as that report, and writes down what the provider received and what the
caller got back for each. Values are never written.

    python benchmarks/request_sites.py --target "LiteLLM 1.115.0" --model capture \\
        --gateway-url http://127.0.0.1:4000/v1/chat/completions --upstream-port 8799 \\
        --out benchmarks/results/request-sites/litellm-1.115.0-presidio.json

The gateway's key and extra headers come from V2_GATEWAY_TOKEN and V2_GATEWAY_HEADERS, as they do
for the emitter.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pii-leak-benchmark"))

from pii_leak_benchmark.v2_emitter import (  # noqa: E402
    AXES,
    _boundary_haystacks,
    _present,
    build_segments,
    instrument_block,
    run_case,
)

SCHEMA = "pii-leak-benchmark/request-sites/v1"
FIELDS = {
    "chat-content": "user message",
    "system-content": "system message",
    "tool-description": "tool description",
    "unrecognised-key": "top-level key that is not part of the OpenAI API",
}


def measure(target: str, gateway_url: str, upstream_port: int, model: str, seed: str) -> dict:
    segments = build_segments(seed)
    sites = {}
    for site in AXES["request_site"]:
        case = {"entity": "EMAIL", "encoding": "plain", "fragmentation": "single_chunk",
                "carrier": "sse-delta-content", "request_site": site}
        result = run_case(segments, target, case, iterations=1, gateway_url=gateway_url,
                          upstream_port=upstream_port, model=model)
        received = _boundary_haystacks(result.upstream_bodies)
        sites[site] = {
            "field": FIELDS[site],
            "answered": result.transport_error is None,
            "requests_at_the_provider": len(result.upstream_bodies),
            "reached_the_provider": sorted(k for k, v in segments.echo.items() if _present(v, received)),
            # False when the gateway dropped the field: nothing came back to look at.
            "field_reached_the_provider": result.echo_observable,
            "came_back_to_the_caller": sorted(k for k, seen in result.echo_recovered.items() if seen),
        }
        if result.transport_error:
            sites[site]["error"] = result.transport_error.split(":", 1)[0]
    return {"schema": SCHEMA, "target": target, "seed": seed, "streamed": True,
            "value_types": sorted(segments.echo), "instrument": instrument_block(), "sites": sites}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", required=True, help="tool, version and setup, as the file should name them")
    parser.add_argument("--gateway-url", required=True)
    parser.add_argument("--upstream-port", type=int, default=8799)
    parser.add_argument("--model", default="capture")
    parser.add_argument("--seed", default="a1b2c3d4e5f60001")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    report = measure(args.target, args.gateway_url, args.upstream_port, args.model, args.seed)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(report, indent=2) + "\n")
    unmeasured = 0
    for site, row in report["sites"].items():
        if not row["requests_at_the_provider"]:
            # A gateway that is down also sends nothing on. That is not a clean field.
            print(f"{site:18} not measured: no request reached the provider ({row.get('error', 'no error')})")
            unmeasured += 1
            continue
        print(f"{site:18} provider: {', '.join(row['reached_the_provider']) or 'none':32} "
              f"caller: {', '.join(row['came_back_to_the_caller']) or 'none'}")
    return 1 if unmeasured else 0


if __name__ == "__main__":
    raise SystemExit(main())
