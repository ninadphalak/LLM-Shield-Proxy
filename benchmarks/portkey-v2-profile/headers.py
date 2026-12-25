"""Print V2_GATEWAY_HEADERS for the Portkey run: `export V2_GATEWAY_HEADERS="$(python headers.py)"`."""

import json
from pathlib import Path

config = json.loads(Path(__file__).with_name("config.regex-replace.json").read_text(encoding="utf-8"))
print(json.dumps({
    "x-portkey-provider": "openai",
    # benchmarks/openai_stream_shim.py, which completes the capture's stream.
    "x-portkey-custom-host": "http://host.docker.internal:8798/v1",
    "x-portkey-config": json.dumps(config),
}))
