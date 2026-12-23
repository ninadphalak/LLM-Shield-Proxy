"""A name-detection service for LLM-Shield-Proxy's NER_PLUGIN_URL, built on spaCy.

Run it next to the proxy, inside your own network: it receives text before redaction.

    pip install spacy
    python -m spacy download en_core_web_sm
    python spacy_server.py --host 127.0.0.1 --port 5002 --model en_core_web_sm

then start the proxy with

    NER_PLUGIN_URL=http://127.0.0.1:5002/analyze

It speaks the proxy's name-detection contract (see llm_shield_proxy/engines/ner_plugin.py):
POST {"text": ..., "language": ..., "entities": ["PERSON"]} and answer a list of
{"start", "end", "entity_type"} in character offsets. Swap the model for any spaCy
pipeline with one of the PERSON_LABELS below, or replace `find_names` with your own model.

Standard library only, apart from spaCy. One model, loaded once; requests are served on
threads, and spaCy's `nlp` is safe to call from them for inference.
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List

MAX_BODY_BYTES = 4 * 1024 * 1024

# What spaCy's trained pipelines call a person. The labels differ by training data.
PERSON_LABELS = frozenset(
    {
        "PERSON",  # English, Chinese, Dutch, Japanese and others, e.g. en_core_web_sm
        "PER",  # German, French, Spanish and others, e.g. de_core_news_sm
        "persName",  # Polish, e.g. pl_core_news_sm
        "PRS",  # Swedish, e.g. sv_core_news_sm
        "PS",  # Korean, e.g. ko_core_news_sm
    }
)


def build_find_names(model: str) -> Any:
    import spacy  # type: ignore

    nlp = spacy.load(model, disable=["lemmatizer", "tagger", "parser", "attribute_ruler"])

    labels = {label for pipe in ("ner", "beam_ner", "entity_ruler") for label in nlp.pipe_labels.get(pipe, ())}
    if not labels & PERSON_LABELS:
        print(
            f"WARNING: model {model} will find no names: none of its NER labels "
            f"({', '.join(sorted(labels)) or 'none'}) is one of {', '.join(sorted(PERSON_LABELS))}.",
            file=sys.stderr,
            flush=True,
        )

    def find_names(text: str) -> List[Dict[str, Any]]:
        return [
            {"start": ent.start_char, "end": ent.end_char, "entity_type": "PERSON", "text": ent.text}
            for ent in nlp(text).ents
            if ent.label_ in PERSON_LABELS
        ]

    return find_names


def make_handler(find_names: Any) -> type:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - http.server's name
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY_BYTES:
                self._send(413 if length > MAX_BODY_BYTES else 400, {"error": "bad body length"})
                return
            try:
                request = json.loads(self.rfile.read(length))
                text = request["text"]
                if not isinstance(text, str):
                    raise TypeError("text")
            except (ValueError, KeyError, TypeError):
                self._send(400, {"error": "expected JSON with a 'text' string"})
                return
            self._send(200, find_names(text))

        def _send(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass  # never log request lines or bodies: they would put text in the logs

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1", help="Address to listen on. Keep it inside your network.")
    parser.add_argument("--port", type=int, default=5002)
    parser.add_argument("--model", default="en_core_web_sm", help="A spaCy pipeline that labels people.")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(build_find_names(args.model)))
    print(f"Name-detection service on http://{args.host}:{args.port}/analyze", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
