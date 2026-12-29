"""The setup skill in skills/llm-shield-proxy-setup agrees with the code, the chart and the docs.

A coding agent follows the skill word for word on a person's machine, so a setting, command,
chart value or link that no longer exists must fail here first.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from pydantic import TypeAdapter

from llm_shield_proxy.api import provider_routes
from llm_shield_proxy.api.health import health_router
from llm_shield_proxy.cli import SUBCOMMANDS
from llm_shield_proxy.core.config import _KNOWN_ENVIRONMENT_NAMES, Settings
from llm_shield_proxy.core.policy_file import ROLE_KEYS
from tests.test_demo_and_redact_commands import _run

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL = REPO_ROOT / "skills" / "llm-shield-proxy-setup"
DOCS = REPO_ROOT / "website" / "docs"
VALUES = yaml.safe_load((REPO_ROOT / "deploy/helm/llm-shield-proxy/values.yaml").read_text(encoding="utf-8"))
FILES = sorted(SKILL.rglob("*.md"))
KUBERNETES = SKILL / "references" / "run-kubernetes.md"
SIDECAR = SKILL / "references" / "run-sidecar.md"
AUDIT = SKILL / "references" / "audit-ready.md"
TUNE = SKILL / "references" / "tune-detection.md"
INDEX = SKILL / "references" / "all-features.md"
TOOLS = SKILL / "references" / "tool-rules.md"
HTTPS = SKILL / "references" / "https.md"
NAMES = SKILL / "references" / "names.md"
PRODUCTION = SKILL / "references" / "kubernetes-production.md"
FAILOVER = SKILL / "references" / "failover.md"
ENVOY = SKILL / "references" / "envoy.md"
CUSTOM_RULES = DOCS / "features/data-protection-pii-redaction/bring-your-own-regex-byor-custom-rules.md"

# Names in capitals that are not settings of the proxy: values, a log event, other programs' variables.
NOT_SETTINGS = {
    "FAIL_CLOSED",
    "FAIL_OPEN",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "LLM_SHIELD_PROXY_API_KEY",
    # The variable that holds a named provider's key in EXTRA_PROVIDERS: the person's own name.
    "KEY_VARIABLE",
    "OPENROUTER_API_KEY",
    "SHIELD_CLIENT_KEY",
    "AZURE_OPENAI_ENDPOINT",
    "AZURE_OPENAI_API_KEY",
    "AWS_BEARER_TOKEN_BEDROCK",
    # What makes a client trust a private authority, and what never to set there.
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "MSYS2_ARG_CONV_EXCL",
    # Types of values, a masking mode and the names in the examples of custom patterns.
    "SECRET_KEY",
    "STRUCTURAL_TAG",
    "EMAIL_1",
    "CUSTOMER_ID",
    "PROJECT_NAME",
    # Values of settings, and audit records.
    "STATELESS_CRYPTO",
    "BLOCKLIST_ONLY",
    "REQUEST_HEADER_PII",
    "REQUEST_PATH_PII",
    "QUERY_PARAMETER_DROPPED",
    "UPSTREAM_RETRY_ATTEMPT",
    "PROVIDER_FAILOVER_TRIGGERED",
    # The group that the Envoy image runs in.
    "ENVOY_GID",
}
# Feature pages that the skill does not link, with the reason.
NOT_LINKED = {
    "enterprise-auditing-compliance/grc-webhook-sidecar-file-transport.md": "library classes, for code of your own",
    "enterprise-auditing-compliance/universal-decision-trace-exporter.md": "a library class, for code of your own",
    "pluggable-tool-call-rbac-mcp-governance.md": "the pages on /v1/mcp cover it",
    "ultra-low-latency-streaming-traffic-engineering/context-aware-mcp-discovery-pruner.md": (
        "the pages on /v1/mcp cover it"
    ),
}
# Results the leak check and audit-verify print, and other words in capitals that stand in backticks.
NOT_SETTINGS_WORDS = {"NAME", "CLEAN", "LEAK", "VALID", "PHONE", "SYNTHETIC", "SCRUB", "TRIPPED", "POST", "UP", "TARGETS"}

FENCE = re.compile(r"^```(\w*)\n(.*?)^```", re.MULTILINE | re.DOTALL)
INLINE_CODE = re.compile(r"`([^`\n]+)`")
LINK = re.compile(r"\]\(([^)\s]+)\)")


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _inline_code(text: str) -> list[str]:
    return INLINE_CODE.findall(FENCE.sub("", text))


def _section(path: Path, heading: str) -> str:
    """The text under a level 2 heading, up to the next one."""
    return _text(path).split(f"\n## {heading}\n")[1].split("\n## ")[0]


def _anchors(path: Path) -> set[str]:
    """The heading anchors of a page, made as GitHub and the docs site make them."""
    headings = re.findall(r"^#{1,6} (.+)$", FENCE.sub("", _text(path)), re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", h.replace("`", "").lower()).strip().replace(" ", "-") for h in headings}


def _docs_routes() -> dict[str, Path]:
    """The address under /docs of every page, from its slug or its path."""
    routes = {}
    for page in [*DOCS.rglob("*.md"), *DOCS.rglob("*.mdx")]:
        head = re.match(r"---\n(.*?)\n---", _text(page), re.DOTALL)
        slug = re.search(r"^slug: *(\S+)", head[1], re.MULTILINE) if head else None
        route = slug[1] if slug else "/" + page.relative_to(DOCS).with_suffix("").as_posix().removesuffix("/index")
        routes[route.rstrip("/")] = page
    return routes


def test_front_matter_is_valid() -> None:
    # The limits are those of https://agentskills.io/specification.
    text = _text(SKILL / "SKILL.md")
    head = re.match(r"---\n(.*?)\n---\n", text, re.DOTALL)
    assert head, "SKILL.md must start with YAML front matter"
    fields = yaml.safe_load(head[1])
    assert set(fields) <= {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
    assert fields["name"] == SKILL.name
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", fields["name"]) and len(fields["name"]) <= 64
    assert 1 <= len(fields["description"]) <= 1024
    assert len(text.splitlines()) < 500


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_every_setting_exists(path: Path) -> None:
    text = _text(path)
    names = set(re.findall(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b", text)) - NOT_SETTINGS
    names |= {c for c in _inline_code(text) if re.fullmatch(r"[A-Z]{2,}", c)} - NOT_SETTINGS_WORDS
    # The proxy reads this one from the environment. It is not a field of Settings.
    environment_only = {"UPSTREAM_MCP_BASE_URL"} & _KNOWN_ENVIRONMENT_NAMES
    assert not names - set(Settings.model_fields) - environment_only


@pytest.mark.parametrize(
    "name, at_least",
    [
        ("choose-settings.md", 16),
        ("audit-ready.md", 7),
        ("tune-detection.md", 3),
        ("https.md", 3),
        ("names.md", 4),
        ("failover.md", 10),
    ],
)
def test_the_defaults_in_the_tables_are_the_defaults(name: str, at_least: int) -> None:
    checked = 0
    for line in _text(SKILL / "references" / name).splitlines():
        row = re.search(r"\| `([A-Z][A-Z0-9_]+)`[^|]*\| (`[^`]+`|not set|empty) \|", line)
        if row and row[1] not in NOT_SETTINGS_WORDS:
            default = Settings.model_fields[row[1]].default
            shown = {None: "not set", "": "empty", True: "`true`", False: "`false`"}
            expected = shown[default] if default in (None, "") or isinstance(default, bool) else f"`{default}`"
            assert row[2] == expected, f"{row[1]}: the default is {expected}"
            checked += 1
    assert checked >= at_least


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_every_subcommand_exists(path: Path) -> None:
    text = _text(path)
    code = "\n".join([*(body for _, body in FENCE.findall(text)), *_inline_code(text)])
    named = set(re.findall(r"(?<![\w/.-])llm-shield-proxy ([a-z][\w-]*)", code))
    assert not named - set(SUBCOMMANDS)


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_every_link_resolves(path: Path) -> None:
    routes = _docs_routes()
    blob = "https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/"
    broken = []
    for link in LINK.findall(_text(path)):
        address, _, anchor = link.partition("#")
        if address.startswith("https://llmshieldproxy.com/docs/"):
            target = routes.get(address.removeprefix("https://llmshieldproxy.com/docs"))
        elif address.startswith(blob):
            target = REPO_ROOT / address.removeprefix(blob)
        elif address.startswith("https://"):
            continue
        else:
            target = path.parent / address if address else path
        if not (target and target.is_file()) or (anchor and anchor not in _anchors(target)):
            broken.append(link)
    assert not broken


def _missing_values(given: object, known: object, at: str = "") -> list[str]:
    """The keys of a values file that values.yaml does not have. Lists and empty maps are free form."""
    if not isinstance(given, dict) or not isinstance(known, dict) or (at and not known):
        return []
    missing = [f"{at}{key}" for key in given if key not in known]
    for key in given.keys() & known.keys():
        missing += _missing_values(given[key], known[key], f"{at}{key}.")
    return missing


@pytest.mark.parametrize(
    "text, has_yaml",
    [
        (_text(KUBERNETES), True),
        (_section(AUDIT, "Kubernetes"), True),
        (_text(INDEX), False),
        *((_text(path), True) for path in (TOOLS, HTTPS, NAMES, PRODUCTION)),
        *((_text(path), False) for path in (FAILOVER, ENVOY)),
    ],
    ids=[
        "run-kubernetes.md",
        "audit-ready.md",
        "all-features.md",
        *("tool-rules.md", "https.md", "names.md", "kubernetes-production.md", "failover.md", "envoy.md"),
    ],
)
def test_every_chart_value_exists(text: str, has_yaml: bool) -> None:
    blocks = [yaml.safe_load(body) for language, body in FENCE.findall(text) if language == "yaml"]
    blocks = [block for block in blocks if not {"services", "roles"} & block.keys()]  # Compose, and a policies file
    assert bool(blocks) == has_yaml
    missing = [name for block in blocks for name in _missing_values(block, VALUES)]
    # In this text a dotted or camelCase name in backticks is a chart value.
    paths = {c for c in _inline_code(text) if re.fullmatch(r"[a-z]+[A-Za-z]*(\.[A-Za-z]+)+|[a-z]+[A-Z]\w*|resources", c)}
    paths = {path for path in paths if not path.endswith((".yaml", ".json", ".onnx"))} - {"ghcr.io", "api.openai.com"}
    assert paths
    for name in paths:
        node: object = VALUES
        for part in name.split("."):
            node = node.get(part, KeyError) if isinstance(node, dict) else KeyError
        if node is KeyError:
            missing.append(name)
    assert not missing


def test_the_audit_examples_set_the_same_things() -> None:
    # The person sets the metrics token themselves with pip and Kubernetes.
    expected = {
        "AUDIT_DURABILITY": "required",
        "ENABLE_RATE_LIMITING": "true",
        "RATE_LIMIT_RPM": "600",
        "RATE_LIMIT_BURST": "100",
    }
    pip = dict(line.split("=", 1) for line in FENCE.findall(_section(AUDIT, "pip"))[0][1].splitlines())
    compose = yaml.safe_load(FENCE.findall(_section(AUDIT, "Docker Compose"))[0][1])["services"]["llm-shield"]
    blocks = [body for language, body in FENCE.findall(_section(AUDIT, "Kubernetes")) if language == "yaml"]
    chart = {entry["name"]: entry["value"] for entry in yaml.safe_load(blocks[0])["extraEnv"]}
    for given in (pip, compose["environment"], chart):
        assert expected.items() <= given.items()
        assert given["AUDIT_DURABLE_PATH"].endswith("/audit-{instance_id}-{pid}.jsonl")
        assert given["AUDIT_SIGNING_KEY_FILE"]


def test_the_user_id_of_the_container_is_the_one_named() -> None:
    user = re.search(r"^USER (\d+)$", _text(REPO_ROOT / "Dockerfile"), re.MULTILINE)
    assert user and int(user[1]) == VALUES["podSecurityContext"]["runAsUser"] == VALUES["podSecurityContext"]["fsGroup"]
    assert set(re.findall(r"\b1\d{4}\b", _text(AUDIT))) == {user[1]}


def _sidecar_pod() -> dict:
    """The pod spec of the first example in run-sidecar.md."""
    body = next(body for language, body in FENCE.findall(_text(SIDECAR)) if language == "yaml")
    return yaml.safe_load(body)["spec"]["template"]["spec"]


def test_the_sidecar_is_the_container_the_chart_runs() -> None:
    pod = _sidecar_pod()
    (container,) = pod["initContainers"]
    # An init container with this policy is a sidecar: the application waits for its startup probe.
    assert container["restartPolicy"] == "Always" and "startupProbe" in container
    assert container["image"] == f"{VALUES['image']['repository']}:vX.Y.Z"
    assert container["resources"] == VALUES["resources"]
    pod_level = {k: v for k, v in VALUES["podSecurityContext"].items() if k != "fsGroup"}
    assert container["securityContext"] == {**pod_level, **VALUES["securityContext"]}
    # The root file system is read-only, and `demo` needs a folder it can write to.
    (mount,), (volume,) = container["volumeMounts"], pod["volumes"]
    assert mount["mountPath"] == "/tmp" and mount["name"] == volume["name"]  # noqa: S108
    assert container["env"] == [{"name": "ENABLE_EXT_PROC", "value": "false"}]


def test_the_sidecar_listens_in_the_pod_only_and_its_probes_can_reach_it() -> None:
    (container,) = _sidecar_pod()["initContainers"]
    assert container["args"] == ["--host", "127.0.0.1", "--port", "8000"]
    assert "ports" not in container
    routes = {route.path for route in health_router.routes}
    for probe, path in {"startupProbe": "/livez", "readinessProbe": "/readyz", "livenessProbe": "/livez"}.items():
        # The kubelet sends an httpGet probe to the pod's address, where this proxy does not listen.
        assert "httpGet" not in container[probe]
        python, flag, code = container[probe]["exec"]["command"]
        assert (python, flag) == ("python", "-c") and compile(code, probe, "exec")
        assert f"'http://127.0.0.1:8000{path}'" in code and path in routes
        assert container[probe]["timeoutSeconds"] > int(re.search(r"timeout=(\d+)", code)[1])


def test_the_sidecar_route_is_a_choice_and_asks_first() -> None:
    skill = _text(SKILL / "SKILL.md")
    assert "references/run-sidecar.md" in re.split(r"^2\. \*\*Where", skill, flags=re.MULTILINE)[1].split("\n3. **")[0]
    for step in ("Step 3: show the plan and wait", "Step 4: apply it"):
        assert "(references/run-sidecar.md)" in _section(SKILL / "SKILL.md", step), step
    text = " ".join(_text(SIDECAR).split())
    assert "show the person the whole change to the pod spec and wait for a yes" in text
    assert "Show this second change to the manifest too, and wait for a yes." in text


def _custom_patterns(path: Path) -> dict[str, object]:
    """The first example of a custom patterns file on the page."""
    return yaml.safe_load(next(body for _, body in FENCE.findall(_text(path)) if body.startswith("custom_patterns:")))


@pytest.mark.parametrize(
    "path, text, found",
    [
        (TUNE, None, {"CUSTOMER_ID": 1, "PROJECT_NAME": 2}),
        (
            CUSTOM_RULES,
            "Invoice BILL-ABC12345 is due for PROJECT-ZEUS-12.",
            {"PROPRIETARY_BILLING_ID": 1, "INTERNAL_PROJECT_CODENAME": 1},
        ),
    ],
    ids=["skill", "docs"],
)
def test_the_custom_pattern_examples_match_inside_a_sentence(
    tmp_path: Path, path: Path, text: str | None, found: dict[str, int]
) -> None:
    example = _custom_patterns(path)
    if text is None:  # The skill shows the command with its own sentence.
        text = re.findall(r'^llm-shield-proxy redact "([^<"]+)"$', _text(path), re.MULTILINE)[0]
    patterns = tmp_path / "patterns.yaml"
    patterns.write_text(yaml.safe_dump(example), encoding="utf-8")
    result = _run(tmp_path, ["redact", "--json", text], CUSTOM_REGEX_PATH=str(patterns))
    assert result.returncode == 0, result.stderr[-2000:]
    assert json.loads(result.stdout)["found"] == found


def test_the_patterns_file_is_mounted_where_the_setting_points() -> None:
    section = _section(TUNE, "Their own ids, project names and client names")
    blocks = [yaml.safe_load(body) for language, body in FENCE.findall(section) if language == "yaml"]
    service = next(b for b in blocks if "services" in b)["services"]["llm-shield"]
    chart = next(b for b in blocks if "extraEnv" in b)
    assert service["volumes"] == [f"./custom_regex.yaml:{service['environment']['CUSTOM_REGEX_PATH']}:ro"]
    assert not _missing_values(chart, VALUES)
    (setting,), (mount,), (volume,) = chart["extraEnv"], chart["extraVolumeMounts"], chart["extraVolumes"]
    assert setting == {"name": "CUSTOM_REGEX_PATH", "value": f"{mount['mountPath']}/custom_regex.yaml"}
    assert mount["name"] == volume["name"] and f"configmap {volume['configMap']['name']} " in section
    docker = next(body for _, body in FENCE.findall(section) if body.startswith("-v "))
    assert re.search(r"custom_regex\.yaml:(\S+):ro", docker)[1] == re.search(r"CUSTOM_REGEX_PATH=(\S+)", docker)[1]


@pytest.mark.parametrize(
    "name, heading",
    [("choose-settings.md", "Different rules for each team or application"), ("tool-rules.md", "2. Write the rules")],
)
def test_the_roles_example_is_accepted(tmp_path: Path, name: str, heading: str) -> None:
    section = _section(SKILL / "references" / name, heading)
    policies = tmp_path / "policies.yaml"
    policies.write_text(FENCE.findall(section)[0][1], encoding="utf-8")
    result = _run(tmp_path, ["check-policies", str(policies)])
    assert result.returncode == 0, result.stderr[-2000:]


@pytest.mark.parametrize(
    "path, setting", [(TOOLS, "POLICIES_FILE_PATH"), (HTTPS, "CA_BUNDLE_FILE")], ids=["tool-rules.md", "https.md"]
)
def test_a_file_is_mounted_where_its_setting_points(path: Path, setting: str) -> None:
    blocks = [yaml.safe_load(body) for language, body in FENCE.findall(_text(path)) if language == "yaml"]
    services = [block["services"]["llm-shield"] for block in blocks if "services" in block]
    (service,) = [one for one in services if setting in one["environment"]]
    (chart,) = [block for block in blocks if "extraEnv" in block]
    in_container = service["environment"][setting]
    assert service["volumes"] == [f"./{Path(in_container).name}:{in_container}:ro"]
    (mount,), (volume,) = chart["extraVolumeMounts"], chart["extraVolumes"]
    given = {entry["name"]: entry["value"] for entry in chart["extraEnv"]}
    assert given[setting] == f"{mount['mountPath']}/{Path(in_container).name}" and mount["name"] == volume["name"]


def test_the_compose_service_with_https_has_a_health_check_that_needs_no_http() -> None:
    blocks = [yaml.safe_load(body) for language, body in FENCE.findall(_text(HTTPS)) if language == "yaml"]
    (service,) = [b["services"]["llm-shield"] for b in blocks if "TLS_CERT_FILE" in str(b.get("services"))]
    assert {"TLS_CERT_FILE", "TLS_KEY_FILE"} <= service["environment"].keys()
    command, python, flag, code = service["healthcheck"]["test"]
    assert (command, python, flag) == ("CMD", "python", "-c") and compile(code, "healthcheck", "exec")
    assert "http" not in code and "8000" in code


def test_the_name_service_in_compose_has_no_way_out() -> None:
    blocks = [yaml.safe_load(body) for language, body in FENCE.findall(_text(NAMES)) if language == "yaml"]
    compose = next(block for block in blocks if "services" in block)
    assert compose["services"]["presidio-analyzer"].keys() == {"image", "networks", "restart"}  # no published port
    assert compose["services"]["presidio-analyzer"]["networks"] == ["names"]
    assert compose["networks"]["names"] == {"internal": True}


def test_https_and_names_keep_their_hard_rules() -> None:
    assert "**Never set `INSECURE_SKIP_VERIFY`.**" in _section(HTTPS, "Never do this")
    names = " ".join(_text(NAMES).split())
    assert "It must run in the person's own network." in names and "No model finds every name." in names
    # The rules hold on one route. The skill says so before anything is set up.
    assert "They do not look at the tool calls in a model's reply." in " ".join(_text(TOOLS).split("\n## 1.")[0].split())


def test_the_production_values_match_what_the_chart_makes() -> None:
    blocks = [yaml.safe_load(body) for language, body in FENCE.findall(_text(PRODUCTION)) if language == "yaml"]
    (spread,) = next(b for b in blocks if "topologySpreadConstraints" in b)["topologySpreadConstraints"]
    chart_name = yaml.safe_load(_text(REPO_ROOT / "deploy/helm/llm-shield-proxy/Chart.yaml"))["name"]
    # Without a selector the rule counts no pods.
    assert spread["labelSelector"]["matchLabels"] == {"app.kubernetes.io/name": chart_name}
    # The chart's NetworkPolicy opens the port by the name that its Service has.
    (ingress,) = next(b for b in blocks if "extraIngress" in b.get("networkPolicy", {}))["networkPolicy"]["extraIngress"]
    assert ingress["ports"] == [{"port": "http"}]
    assert "--atomic" in FENCE.findall(_text(PRODUCTION))[0][1]


def test_the_two_providers_do_what_the_page_says() -> None:
    (code,) = [body for language, body in FENCE.findall(_text(FAILOVER)) if language == "python"]
    assert compile(code, "two_providers.py", "exec")
    (docker,) = [body for _, body in FENCE.findall(_text(FAILOVER)) if body.startswith("docker run")]
    for address in ("UPSTREAM_BASE_URL=http://127.0.0.1:9101", "FALLBACK_BASE_URL=http://127.0.0.1:9102"):
        assert address in docker and address.rpartition(":")[2] in code
    section = " ".join(_section(FAILOVER, "A second provider").split())
    assert section.startswith("**This is the person's decision.**") and "neither" in section


def test_the_envoy_example_is_the_sample_that_ci_runs() -> None:
    top = " ".join(_text(ENVOY).split("\n## ")[0].split())
    assert "**This is experimental.**" in top
    sample = _text(REPO_ROOT / "examples/integrations/envoy/envoy.yaml")
    for name in ("failure_mode_allow: false", "timeout: 0s", "transport_socket", "llm_upstream", "llm_shield_ext_proc"):
        assert name in sample and f"`{name}`" in _text(ENVOY), name
    assert "sni: api.openai.com" in sample
    services = yaml.safe_load(next(body for language, body in FENCE.findall(_text(ENVOY)) if language == "yaml"))["services"]
    tested = re.search(r'ENVOY_IMAGE = "(\S+)@', _text(REPO_ROOT / "scripts/verify_envoy.py"))
    assert tested and services["envoy"]["image"] == tested[1] and _text(ENVOY).count(tested[1]) == 2
    # Both containers see the socket at the default path, which is the one in the sample.
    socket = Settings.model_fields["EXT_PROC_SOCK_PATH"].default
    assert f"path: {socket}" in sample
    for service in services.values():
        assert f"shield-socket:{Path(socket).parent.as_posix()}" in service["volumes"]
    assert services["llm-shield"]["environment"] == {"ENABLE_EXT_PROC": "true"}
    assert services["envoy"]["environment"] == {"ENVOY_GID": str(VALUES["podSecurityContext"]["runAsGroup"])}


def test_the_first_question_routes_and_there_are_at_most_six() -> None:
    section = _section(SKILL / "SKILL.md", "Step 2: ask what is left")
    questions = re.split(r"^\d\. \*\*", section, flags=re.MULTILINE)[1:]
    assert len(questions) <= 6 and "at most six short questions" in _text(DOCS / "for-agents.md")
    assert questions[0].startswith("What is this for")
    for target in (
        "choose-settings.md#customer-or-patient-data",
        "wire-clients.md#coding-agents",
        "audit-ready.md",
        "choose-settings.md#different-rules-for-each-team-or-application",
        "tune-detection.md",
        "tool-rules.md",
        "names.md",
    ):
        assert f"(references/{target})" in questions[0], target
    assert "(references/https.md#" in questions[2] and "(references/https.md)" in questions[3]
    assert "(references/kubernetes-production.md)" in questions[1] and "(references/envoy.md)" in questions[1]
    assert "(references/failover.md)" in questions[2]


def test_what_sends_more_to_the_provider_is_the_persons_decision() -> None:
    section = " ".join(_section(TUNE, "A value was replaced that should have stayed").split())
    assert section.startswith("**Each setting in this section sends more to the provider.")
    assert "let the person decide" in section.split("| What should stay")[0]


def test_the_skill_never_posts_for_the_person() -> None:
    for path in sorted(SKILL.rglob("*.md")):
        text = " ".join(_text(path).split())
        assert "gh issue create" not in text and "gh pr create" not in text, path.name
    assert "Open no issue and no pull request for them." in " ".join(_text(SKILL / "SKILL.md").split())


def test_the_gap_section_keeps_its_hard_rules() -> None:
    section = " ".join(_section(SKILL / "SKILL.md", "Report what this skill did not cover").split())
    # The person writes and sends the report. The agent does neither.
    assert "they write the report and send it themselves" in section
    assert "Do not write the report, not even a draft. Do not fill in the form." in section
    assert "Do not post anything, do not run `gh`, and do not open an issue or a pull request." in section
    # What the one line never holds.
    never = section.split("Leave these out of that line, always:")[1].split("Do not write the report")[0]
    kinds = ("a key", "a real value", "host name", "internal URL", "name of a company or a person", "contents of a file")
    for kind in (*kinds, "log line"):
        assert kind in never, kind
    # Once, at the end, and a no is final.
    assert "Say it once, at the end of the job" in section and "says no or says nothing, drop it" in section
    # A suspected leak goes the private way.
    assert "do not give the form" in section and "SECURITY.md" in section


def test_the_gap_form_is_the_one_the_skill_links() -> None:
    form = yaml.safe_load(_text(REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "skill-gap.yml"))
    assert "issues/new?template=skill-gap.yml" in _text(SKILL / "SKILL.md")
    assert form["title"] == "Skill gap: "
    ids = [field["id"] for field in form["body"] if field["type"] != "markdown"]
    assert ids == ["goal", "step", "version", "runs", "client", "worked"]
    assert "No keys, no real data" in form["body"][0]["attributes"]["value"]


def test_every_feature_page_is_linked_from_the_skill() -> None:
    pages = {p.relative_to(DOCS / "features").as_posix() for p in (DOCS / "features").rglob("*.md*")}
    routes = _docs_routes()
    links = {link.partition("#")[0] for path in FILES for link in LINK.findall(_text(path))}
    linked = {routes.get(link.removeprefix("https://llmshieldproxy.com/docs")) for link in links}
    names = {p.relative_to(DOCS / "features").as_posix() for p in linked if p and DOCS / "features" in p.parents}
    missing = pages - names - set(NOT_LINKED)
    assert not missing, (
        f"{sorted(missing)}: no file of the setup skill links to these feature pages. Add a row to "
        f"{INDEX.relative_to(REPO_ROOT).as_posix()} with the settings that turn the feature on. If the skill should "
        "not link the page, add it to NOT_LINKED here, with the reason."
    )
    assert not set(NOT_LINKED) - pages, "NOT_LINKED names a page that does not exist. Remove it."
    assert not set(NOT_LINKED) & names, "The skill links to a page that is in NOT_LINKED. Remove one of the two."


def test_every_subcommand_is_in_the_skill() -> None:
    code = "\n".join(c for path in FILES for c in _inline_code(_text(path)))
    missing = [name for name in SUBCOMMANDS if not re.search(rf"\bllm-shield-proxy {name}(?![\w-])", code)]
    assert not missing, f"{missing}: add each to the command line table in {INDEX.relative_to(REPO_ROOT).as_posix()}."


def _index_rows() -> list[list[str]]:
    """The cells of each feature row of the index."""
    rows = [line.strip("| ").split(" | ") for line in _text(INDEX).splitlines() if line.startswith("| ")]
    return [row for row in rows if len(row) == 7 and row[0] != "Need" and not row[0].startswith(":")]


def test_every_row_of_the_index_is_complete() -> None:
    rows = _index_rows()
    broken = [line for line in _text(INDEX).splitlines() if line.startswith("| ") and line.count(" | ") not in (2, 6)]
    assert rows and not broken
    for need, _, _, on, status, check, docs in rows:
        assert status in {"ordinary", "beta", "experimental", "research"}, need
        assert on and check and LINK.search(docs), need


def test_the_values_in_the_index_are_accepted_and_change_the_default() -> None:
    checked = 0
    for need, _, given, on, *_ in _index_rows():
        for name, value in re.findall(r"`([A-Z][A-Z0-9_]+)=([^`]+)`", given):
            field = Settings.model_fields[name]
            read = TypeAdapter(field.annotation).validate_python(value)
            assert read != field.default, f"{need}: {name}={value} is the default already"
            # What a row turns on is off by default, and the other way round.
            if read is True:
                assert not on.startswith("yes") or "wider no" in on or name.startswith("RETRY_"), f"{need}: {name}"
            checked += 1
    assert checked >= 40


def test_every_role_key_in_the_index_exists() -> None:
    cells = " ".join(re.findall(r"role keys? ((?:`\w+`(?:, )?)+)", _text(INDEX)))
    keys = {key for key in INLINE_CODE.findall(cells) if key.islower()}
    assert len(keys) >= 10 and not keys - ROLE_KEYS


def test_the_provider_rows_agree_with_the_route_table() -> None:
    """A provider the path can name needs its key and no address: an address turns the choice by path off."""
    rows = [line.strip("| ").split(" | ") for line in _section(SKILL / "references" / "choose-settings.md", "Provider").splitlines() if line.startswith("| ")]
    for provider, label in provider_routes.LABELS.items():
        (row,) = [row for row in rows if row[0] in (label, f"{label} API, called with Google's own SDK")]
        assert row[1:] == ["leave unset", f"`{provider_routes.KEY_SETTINGS[provider]}`"], row


def test_the_skill_points_to_the_index() -> None:
    link = "(references/all-features.md)"
    for step in ("Rules for the whole job", "Step 2: ask what is left", "Step 6: close"):
        assert link in _section(SKILL / "SKILL.md", step), step
    top = " ".join(_text(INDEX).split("\n## ")[0].split())
    assert "Bring them up only if the person asks" in top and "is the person's decision" in top
