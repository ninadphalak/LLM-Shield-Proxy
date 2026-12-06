"""The browser playground and examples/demo.py show what the default proxy does.

Up to 1.8.0 both showed people's names and a generic service token being masked, which the
default proxy sends to the provider unchanged: names need the name model, which is off by
default, and the token matches none of the default key patterns.

What the default proxy catches is measured with `llm-shield-proxy redact --json`, run as a
subprocess with no proxy setting in its environment, so it is the default engine.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

import pytest

from llm_shield_proxy.core.config import Settings

REPO = Path(__file__).resolve().parent.parent
PLAYGROUND = REPO / "website" / "src" / "components" / "Homepage" / "InteractiveShieldDemo"


def _redact_with_defaults(tmp_path: Path, text: str) -> Dict:
    names = set(Settings.model_fields)
    env = {k: v for k, v in os.environ.items() if k.upper() not in names}
    env["PYTHONPATH"] = str(REPO)
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    result = subprocess.run(
        [sys.executable, "-m", "llm_shield_proxy.cli", "redact", "--json"],
        cwd=work, env=env, input=text, capture_output=True, text=True, encoding="utf-8", timeout=120,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    return json.loads(result.stdout)


# --- examples/demo.py ---------------------------------------------------------------------


def _demo_prompt() -> str:
    tree = ast.parse((REPO / "examples" / "demo.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "sample_prompt":
            return ast.literal_eval(node.value)
    raise AssertionError("examples/demo.py has no sample_prompt")


def test_demo_script_prompt_holds_only_values_the_defaults_replace(tmp_path):
    prompt = _demo_prompt()
    report = _redact_with_defaults(tmp_path, prompt)
    assert set(report["found"]) == {"SSN", "EMAIL", "PHONE"}
    for value in ("555-44-3333", "john.doe@hospital.org", "415-555-0123"):
        assert value in prompt and value not in report["text"]
    # Everything else reaches the provider unchanged: no name is left in the prompt to leak.
    for name in ("John Doe", "Sarah Connor"):
        assert name not in prompt


# --- browser playground --------------------------------------------------------------------


def _playground_patterns() -> List[re.Pattern]:
    engine = (PLAYGROUND / "engine.ts").read_text(encoding="utf-8")
    block = engine[engine.index("const PATTERNS"):]
    block = block[: block.index("];")]
    sources = re.findall(r"regex: /(.+?)/[gim]*\}", block)
    assert len(sources) >= 6, sources
    return [re.compile(source) for source in sources]


def _playground_templates() -> List[str]:
    templates = (PLAYGROUND / "templates.ts").read_text(encoding="utf-8")
    return [json.loads(f'"{text}"') for text in re.findall(r'text: "((?:[^"\\]|\\.)*)"', templates)]


def test_playground_masks_only_what_the_default_proxy_replaces(tmp_path):
    patterns = _playground_patterns()
    templates = _playground_templates()
    assert len(templates) == 4
    for text in templates:
        redacted = _redact_with_defaults(tmp_path, text)["text"]
        for pattern in patterns:
            for match in pattern.finditer(text):
                assert match.group(0) not in redacted, f"the playground masks {match.group(0)!r}, the proxy does not"


def test_playground_generic_token_is_left_unchanged_as_the_proxy_leaves_it(tmp_path):
    """The old pattern masked `sk-live-...`; the default proxy sends it unchanged."""
    token = "sk-" + "live-" + "9f8a2c1e7b3d4f5a"
    assert token in _redact_with_defaults(tmp_path, f"service token {token} here")["text"]
    assert not any(p.search(token) for p in _playground_patterns())


def test_playground_masks_names_only_when_the_name_model_box_is_ticked():
    engine = (PLAYGROUND / "engine.ts").read_text(encoding="utf-8")
    page = (PLAYGROUND / "index.tsx").read_text(encoding="utf-8")
    assert "analyzeAndMask(text: string, mode: MaskMode, names = false)" in engine
    assert "const nameMatches = names ? findNameMatches(text) : [];" in engine
    assert "const [names, setNames] = useState(false);" in page
    assert "Only with the name model, which is off by default" in page


def _bash() -> str:
    found = shutil.which("bash")
    # On Windows `bash` may be the WSL launcher, which does not run a script from this tree.
    if not found or (sys.platform == "win32" and "system32" in found.lower()):
        pytest.skip("needs bash")
    return found


@pytest.mark.parametrize("with_key", [False, True])
def test_quickstart_script_stops_instead_of_waiting_forever(tmp_path, with_key):
    """docker-compose.yml now stops when OPENAI_API_KEY is unset. The script did not stop on
    an error and then waited for the health check with no end. It now says what to do, and
    stops when a step fails."""
    tools = tmp_path / "bin"
    tools.mkdir()
    # Stand-ins: compose fails, and curl must not be reached.
    (tools / "docker-compose").write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
    (tools / "curl").write_text("#!/usr/bin/env bash\necho reached > \"$0.ran\"\nexit 7\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k.upper() != "OPENAI_API_KEY"}
    env["PATH"] = str(tools) + os.pathsep + env.get("PATH", "")
    if with_key:
        env["OPENAI_API_KEY"] = "test-" + "not-a-key"
    for tool in tools.iterdir():
        tool.chmod(0o755)
    # A Windows checkout may hold the script with CRLF line ends, which bash does not read.
    script = tmp_path / "quickstart.sh"
    script.write_bytes((REPO / "examples" / "quickstart.sh").read_bytes().replace(b"\r\n", b"\n"))
    result = subprocess.run(
        [_bash(), script.as_posix()], cwd=REPO, env=env, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert not (tools / "curl.ran").exists()
    if not with_key:
        assert "llm-shield-proxy demo" in result.stderr
