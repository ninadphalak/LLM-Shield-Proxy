"""Helm charts and Prometheus alert rules, verified against a real render.

The previous test read `prometheus-rule.yaml` off disk, stripped every `{{ ... }}`
with a regex, and parsed what was left. That checks that a string contains three
alert names. It cannot catch a chart that does not render, an alert expression
that PromQL rejects, a metric name the application never exports, or a probe
path the application does not serve -- and three of those four were in fact
broken when this module was first run. Two of them (the PrometheusRule that did
not render, the probe paths the app does not serve) were chart defects and are
now fixed; these tests are what hold them fixed.

These tests shell out to the real `helm` and `promtool` binaries. They skip when
those are absent; `SHIELD_REQUIRE_HELM=1` (set by CI) turns the skip into a
failure so the job cannot pass without having actually rendered the chart.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterable

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEPLOY_CHART = REPO_ROOT / "deploy" / "helm" / "llm-shield-proxy"
REQUIRE_HELM = os.environ.get("SHIELD_REQUIRE_HELM") == "1"

_MISSING = [tool for tool in ("helm", "promtool") if shutil.which(tool) is None]

if _MISSING and REQUIRE_HELM:
    raise RuntimeError(
        f"SHIELD_REQUIRE_HELM=1 but these are not on PATH: {_MISSING}. "
        "Refusing to skip: this module exists to render the real chart."
    )

pytestmark = pytest.mark.skipif(
    bool(_MISSING), reason=f"not on PATH: {', '.join(_MISSING)}"
)

EXPECTED_ALERTS = {
    "LLMShieldDLPFailureRateSpike",
    "LLMShieldLookaheadBufferBackpressure",
    "LLMShieldVaultAuthExpiry",
}


def _helm_template(chart: Path, *set_args: str, values: Path | None = None) -> subprocess.CompletedProcess:
    command = ["helm", "template", "release", str(chart)]
    if values is not None:
        command += ["-f", str(values)]
    for arg in set_args:
        command += ["--set", arg]
    return subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace")


def _render(chart: Path, *set_args: str, values: Path | None = None) -> list[dict[str, Any]]:
    result = _helm_template(chart, *set_args, values=values)
    assert result.returncode == 0, (
        f"helm template failed for {chart.name} {set_args}:\n{result.stderr}"
    )
    documents = [doc for doc in yaml.safe_load_all(result.stdout) if doc]
    assert documents, "helm rendered no manifests"
    return documents


def _by_kind(documents: Iterable[dict], kind: str) -> list[dict]:
    return [doc for doc in documents if doc.get("kind") == kind]


# ---------------------------------------------------------------------------
# The charts render at all
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("chart", [DEPLOY_CHART], ids=["deploy-chart"])
def test_chart_lints(chart):
    result = subprocess.run(
        ["helm", "lint", str(chart)], capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "chart,set_args",
    [
        (DEPLOY_CHART, ()),
        (DEPLOY_CHART, ("webhook.enabled=true",)),
        (DEPLOY_CHART, ("mTLS.enabled=true",)),
    ],
    ids=["deploy-default", "deploy-webhook", "deploy-mtls"],
)
def test_chart_renders_to_valid_manifests(chart, set_args):
    """Every rendered document must be parseable YAML with an apiVersion/kind."""
    documents = _render(chart, *set_args)

    for doc in documents:
        assert doc.get("apiVersion"), doc
        assert doc.get("kind"), doc
        assert doc.get("metadata", {}).get("name"), doc

    assert _by_kind(documents, "Deployment"), "no Deployment in the render"
    assert _by_kind(documents, "Service"), "no Service in the render"


def test_webhook_render_wires_one_ca_across_serving_cert_and_admission_bundle():
    """The webhook is inert if its caBundle does not match its serving cert."""
    documents = _render(DEPLOY_CHART, "webhook.enabled=true")

    webhooks = _by_kind(documents, "MutatingWebhookConfiguration")
    assert webhooks, "webhook.enabled=true rendered no MutatingWebhookConfiguration"

    ca_bundles = {
        hook["clientConfig"]["caBundle"]
        for config in webhooks
        for hook in config["webhooks"]
        if "caBundle" in hook.get("clientConfig", {})
    }
    assert len(ca_bundles) == 1 and next(iter(ca_bundles)), ca_bundles

    paths = {
        hook["clientConfig"]["service"]["path"]
        for config in webhooks
        for hook in config["webhooks"]
    }
    assert paths == {"/v1/k8s/mutate"}, f"admission path does not match the app route: {paths}"


# ---------------------------------------------------------------------------
# Prometheus alert rules
# ---------------------------------------------------------------------------


def test_shipped_chart_renders_the_prometheus_rule():
    """The chart as shipped must render its PrometheusRule.

    This used to fail: prometheus-rule.yaml calls the "llm-shield-proxy.labels"
    helper, and that chart's _helpers.tpl defined only .name and .fullname, so
    `helm template --set prometheus.prometheusRule.enabled=true` errored out and
    the alert rules could not be installed from the chart at all. `helm lint`
    passed because the rule is disabled by default. The helper is now defined.
    """
    result = _helm_template(DEPLOY_CHART, "prometheus.prometheusRule.enabled=true")
    assert result.returncode == 0, result.stderr


def test_rendered_prometheus_rule_carries_the_common_labels():
    """The labels helper must emit real label pairs, not an empty block."""
    documents = _render(DEPLOY_CHART, "prometheus.prometheusRule.enabled=true")
    rule = _by_kind(documents, "PrometheusRule")[0]
    labels = rule["metadata"]["labels"]

    assert labels.get("app.kubernetes.io/name") == "llm-shield-proxy"
    assert labels.get("app.kubernetes.io/instance") == "release"
    assert labels.get("app.kubernetes.io/managed-by") == "Helm"
    assert labels.get("helm.sh/chart", "").startswith("llm-shield-proxy-")


@pytest.fixture
def prometheus_rule() -> dict:
    """The PrometheusRule from the chart exactly as shipped.

    No harness repair: the chart renders this on its own now.
    """
    documents = _render(DEPLOY_CHART, "prometheus.prometheusRule.enabled=true")
    rules = _by_kind(documents, "PrometheusRule")
    assert len(rules) == 1, f"expected exactly one PrometheusRule, got {len(rules)}"
    return rules[0]


def test_rendered_prometheus_rule_declares_the_documented_alerts(prometheus_rule):
    alerts = {
        rule["alert"]
        for group in prometheus_rule["spec"]["groups"]
        for rule in group["rules"]
        if "alert" in rule
    }
    assert EXPECTED_ALERTS <= alerts, f"missing: {EXPECTED_ALERTS - alerts}"


def test_rendered_alert_expressions_pass_promtool(prometheus_rule, tmp_path):
    """Real PromQL validation of the rendered rules, not a YAML shape check."""
    rules_file = tmp_path / "rules.yaml"
    rules_file.write_text(
        yaml.safe_dump({"groups": prometheus_rule["spec"]["groups"]}, sort_keys=False),
        encoding="utf-8",
    )

    result = subprocess.run(
        ["promtool", "check", "rules", str(rules_file)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    assert result.returncode == 0, (
        f"promtool rejected the rendered alert rules:\n{result.stdout}\n{result.stderr}"
    )
    assert "SUCCESS" in result.stdout.upper(), result.stdout


def test_alert_expressions_are_complete_rules(prometheus_rule):
    """Each alert needs an expr, a `for` window, a severity and an annotation."""
    for group in prometheus_rule["spec"]["groups"]:
        for rule in group["rules"]:
            name = rule.get("alert")
            assert name, rule
            assert rule.get("expr", "").strip(), f"{name} has no expression"
            assert rule.get("for"), f"{name} has no `for` window, so it fires on a single scrape"
            assert rule.get("labels", {}).get("severity") in {"critical", "warning", "info"}, rule
            assert rule.get("annotations", {}).get("summary"), f"{name} has no summary annotation"


def test_alert_expressions_only_reference_metrics_the_app_exports(prometheus_rule):
    """An alert on a metric that is never emitted is silently dead.

    This is the check the string-stripping test could not make: it compares the
    rendered PromQL against the application's live Prometheus registry.
    """
    from prometheus_client import REGISTRY

    import llm_shield_proxy.observability.metrics  # noqa: F401  (registers the collectors)

    exported: set[str] = set()
    for metric in REGISTRY.collect():
        exported.add(metric.name)
        if metric.type == "counter":
            exported.add(f"{metric.name}_total")
        elif metric.type == "histogram":
            exported.update(
                {f"{metric.name}_bucket", f"{metric.name}_sum", f"{metric.name}_count"}
            )
        for sample in metric.samples:
            exported.add(sample.name)

    referenced: set[str] = set()
    for group in prometheus_rule["spec"]["groups"]:
        for rule in group["rules"]:
            referenced.update(re.findall(r"\b(?:llm_shield|shield_proxy|audit)_\w+", rule["expr"]))

    assert referenced, "no application metric names appear in the alert expressions"
    unknown = referenced - exported
    assert not unknown, (
        f"alert rules reference metrics the application never exports: {sorted(unknown)}\n"
        f"exported: {sorted(n for n in exported if 'shield' in n)}"
    )


# ---------------------------------------------------------------------------
# Health probes, checked against the routes the app actually serves
# ---------------------------------------------------------------------------


def _app_routes() -> set[str]:
    """Every concrete path the application serves.

    Read from the OpenAPI schema rather than ``app.routes``, because routes
    added via ``include_router`` are wrapped and expose no ``path`` at the top
    level. Templated paths are dropped: the catch-all ``/{path}`` would match a
    mistyped probe path, but it is authenticated and never answers a kubelet
    with 200, so it must not count as "the app serves this".
    """
    import warnings

    from llm_shield_proxy.api.main import app

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        paths = app.openapi()["paths"].keys()
    return {path for path in paths if "{" not in path}


def _probe_paths(documents: Iterable[dict]) -> set[str]:
    paths: set[str] = set()
    for deployment in _by_kind(documents, "Deployment"):
        for container in deployment["spec"]["template"]["spec"]["containers"]:
            for probe in ("readinessProbe", "livenessProbe", "startupProbe"):
                spec = container.get(probe)
                if spec and "httpGet" in spec:
                    paths.add(spec["httpGet"]["path"])
    return paths


def test_deploy_chart_probe_paths_are_routes_the_application_serves():
    """The deploy chart's probes must hit routes the app actually serves.

    This used to fail: the Deployment probed /health/ready and /health/live,
    which fall through to the authenticated catch-all, so a pod from this chart
    never became Ready and was then killed by its own liveness probe. It now
    probes /readyz and /livez.
    """
    paths = _probe_paths(_render(DEPLOY_CHART))
    assert paths, "the deploy chart rendered no HTTP probes"

    unknown = paths - _app_routes()
    assert not unknown, f"probe paths with no matching route: {sorted(unknown)}"


def test_probe_paths_are_reported_for_diagnosis(record_property):
    """Records the chart's probe paths and the real routes in the test report."""
    record_property("deploy_chart_probes", json.dumps(sorted(_probe_paths(_render(DEPLOY_CHART)))))
    record_property("application_routes", json.dumps(sorted(_app_routes())))


# ---------------------------------------------------------------------------
# One chart: what the removed charts/llm-shield-proxy had, and pods that can start
# ---------------------------------------------------------------------------


def _deployment(*set_args: str, values: Path | None = None) -> dict:
    (deployment,) = _by_kind(_render(DEPLOY_CHART, *set_args, values=values), "Deployment")
    return deployment


def test_chart_carries_the_pdb_and_security_context_of_the_removed_chart():
    documents = _render(DEPLOY_CHART)
    assert _by_kind(documents, "PodDisruptionBudget")
    pod = _deployment()["spec"]["template"]["spec"]
    assert pod["securityContext"]["runAsNonRoot"] is True
    assert pod["securityContext"]["runAsUser"] == 10001  # the image's own user
    assert pod["containers"][0]["securityContext"]["allowPrivilegeEscalation"] is False


def _mebibytes(quantity: str) -> float:
    units = {"Ki": 1 / 1024, "Mi": 1, "Gi": 1024}
    for suffix, factor in units.items():
        if quantity.endswith(suffix):
            return float(quantity[: -len(suffix)]) * factor
    return float(quantity) / 1048576


def test_memory_limit_fits_the_process():
    """The proxy holds about 75-100 MiB idle. A 60Mi limit had the pod killed at start."""
    limits = _deployment()["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]
    assert _mebibytes(limits["memory"]) >= 192


def test_keys_secret_reaches_the_container_and_the_webhook():
    container = _deployment(
        "envFrom[0].secretRef.name=shield-keys", "webhook.sidecarSecretName=sidecar-keys"
    )["spec"]["template"]["spec"]["containers"][0]
    assert container["envFrom"] == [{"secretRef": {"name": "shield-keys"}}]
    env = {item["name"]: item.get("value") for item in container["env"]}
    assert env["K8S_SIDECAR_SECRET_NAME"] == "sidecar-keys"


# ---------------------------------------------------------------------------
# AWS role for Bedrock signing (BEDROCK_AUTH=sigv4)
# ---------------------------------------------------------------------------

_ROLE_ARN = "arn:aws:iam::111122223333:role/llm-shield-proxy"


def _container_env(*set_args: str) -> dict[str, Any]:
    container = _deployment(*set_args)["spec"]["template"]["spec"]["containers"][0]
    return {item["name"]: item.get("value") for item in container["env"]}


def _service_account(*set_args: str) -> dict[str, Any]:
    (account,) = _by_kind(_render(DEPLOY_CHART, *set_args), "ServiceAccount")
    return account


def test_bedrock_auth_defaults_to_api_key_and_the_region_is_left_alone():
    env = _container_env()
    assert env["BEDROCK_AUTH"] == "api_key"
    assert "AWS_REGION" not in env
    assert not _service_account()["metadata"].get("annotations")


def test_sigv4_reaches_the_container_with_the_irsa_role_on_the_service_account():
    set_args = ("aws.bedrockAuth=sigv4", f"aws.roleArn={_ROLE_ARN}", "aws.region=us-west-2")
    env = _container_env(*set_args)
    assert env["BEDROCK_AUTH"] == "sigv4"
    assert env["AWS_REGION"] == "us-west-2"

    documents = _render(DEPLOY_CHART, *set_args)
    (account,) = _by_kind(documents, "ServiceAccount")
    assert account["metadata"]["annotations"] == {"eks.amazonaws.com/role-arn": _ROLE_ARN}
    (deployment,) = _by_kind(documents, "Deployment")
    pod = deployment["spec"]["template"]["spec"]
    assert pod["serviceAccountName"] == account["metadata"]["name"]
    # IRSA mounts a token of its own; the default API token stays unmounted.
    assert pod["automountServiceAccountToken"] is False


def test_the_irsa_role_keeps_other_service_account_annotations():
    annotations = _service_account(
        f"aws.roleArn={_ROLE_ARN}", "serviceAccount.annotations.team=platform"
    )["metadata"]["annotations"]
    assert annotations == {"eks.amazonaws.com/role-arn": _ROLE_ARN, "team": "platform"}


def test_pod_identity_opens_only_the_agent_port_in_the_network_policy():
    def agent_rules(*set_args: str) -> list[dict]:
        (policy,) = _by_kind(_render(DEPLOY_CHART, "networkPolicy.enabled=true", *set_args), "NetworkPolicy")
        return [
            rule
            for rule in policy["spec"]["egress"]
            if any(peer.get("ipBlock", {}).get("cidr") == "169.254.170.23/32" for peer in rule.get("to", []))
        ]

    assert agent_rules() == []
    (rule,) = agent_rules("aws.podIdentity=true")
    assert {peer["ipBlock"]["cidr"] for peer in rule["to"]} == {"169.254.170.23/32", "fd00:ec2::23/128"}
    assert rule["ports"] == [{"port": 80, "protocol": "TCP"}]


@pytest.mark.parametrize(
    "set_args,reason",
    [
        (("aws.bedrockAuth=iam",), "aws.bedrockAuth must be"),
        (("aws.roleArn=llm-shield-proxy",), "must be an IAM role ARN"),
        ((f"aws.roleArn={_ROLE_ARN}", "serviceAccount.create=false"), "serviceAccount.create is false"),
        (("extraEnv[0].name=BEDROCK_AUTH", "extraEnv[0].value=sigv4"), "with aws.bedrockAuth, not in extraEnv"),
        (("aws.region=us-west-2", "extraEnv[0].name=AWS_REGION", "extraEnv[0].value=eu-west-1"), "keep one"),
        (
            (
                f"aws.roleArn={_ROLE_ARN}",
                "serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=arn:aws:iam::111122223333:role/other",
            ),
            "name different IRSA roles",
        ),
    ],
    ids=["unknown-auth", "not-a-role-arn", "no-chart-service-account", "env-duplicate", "region-twice", "two-roles"],
)
def test_conflicting_aws_settings_fail_the_render_with_the_reason(set_args, reason):
    result = _helm_template(DEPLOY_CHART, *set_args)
    assert result.returncode != 0
    assert reason in result.stderr


# ---------------------------------------------------------------------------
# Files and folders for the container (extraVolumes, extraVolumeMounts)
# ---------------------------------------------------------------------------

DEPLOYMENT_GUIDE = REPO_ROOT / "website" / "docs" / "deployment.md"


@pytest.fixture
def documented_values(tmp_path) -> Path:
    """The values file in the deployment guide's example, exactly as printed there."""
    blocks = re.findall(r"```yaml\n(.*?)```", DEPLOYMENT_GUIDE.read_text(encoding="utf-8"), re.S)
    (example,) = [block for block in blocks if "extraVolumeMounts:" in block and "audit" in block]
    path = tmp_path / "values.yaml"
    path.write_text(example, encoding="utf-8")
    return path


def test_no_volume_is_added_by_default():
    pod = _deployment()["spec"]["template"]["spec"]
    assert [volume["name"] for volume in pod["volumes"]] == ["tmp", "ext-proc-socket"]
    assert [mount["name"] for mount in pod["containers"][0]["volumeMounts"]] == ["tmp", "ext-proc-socket"]


def test_the_documented_example_mounts_the_policies_and_the_audit_disk(documented_values):
    pod = _deployment(values=documented_values)["spec"]["template"]["spec"]
    (container,) = pod["containers"]
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
    env = {item["name"]: item.get("value") for item in container["env"]}

    assert volumes["policies"]["configMap"] == {"name": "llm-shield-policies"}
    assert mounts["policies"]["readOnly"] is True
    # A subPath mount is never updated, so a changed ConfigMap would not reach the proxy.
    assert "subPath" not in mounts["policies"]
    assert env["POLICIES_FILE_PATH"] == mounts["policies"]["mountPath"] + "/policies.yaml"

    assert volumes["audit"]["persistentVolumeClaim"] == {"claimName": "llm-shield-audit"}
    assert not mounts["audit"].get("readOnly")
    assert env["AUDIT_DURABILITY"] == "required"
    assert env["AUDIT_DURABLE_PATH"].startswith(mounts["audit"]["mountPath"] + "/")

    # The chart's own volumes stay, and so does the security context.
    default = _deployment()["spec"]["template"]["spec"]
    assert pod["volumes"][:2] == default["volumes"]
    assert container["volumeMounts"][:2] == default["containers"][0]["volumeMounts"]
    assert pod["securityContext"] == default["securityContext"]
    assert container["securityContext"] == default["containers"][0]["securityContext"]
    assert container["securityContext"]["readOnlyRootFilesystem"] is True


def test_extra_volumes_join_the_webhook_certificate():
    pod = _deployment(
        "webhook.enabled=true",
        "extProc.enabled=false",
        "extraVolumes[0].name=ca",
        "extraVolumes[0].secret.secretName=company-ca",
        "extraVolumeMounts[0].name=ca",
        "extraVolumeMounts[0].mountPath=/etc/company-ca",
    )["spec"]["template"]["spec"]
    assert [volume["name"] for volume in pod["volumes"]] == ["tmp", "webhook-tls", "ca"]
    assert pod["volumes"][-1]["secret"] == {"secretName": "company-ca"}
    assert pod["containers"][0]["volumeMounts"][-1] == {"name": "ca", "mountPath": "/etc/company-ca"}


# ---------------------------------------------------------------------------
# The port: the Service answers on service.httpPort, the proxy listens on 8000 in the pod
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("webhook", ["false", "true"], ids=["plain", "webhook"])
@pytest.mark.parametrize("port", [80, 8080, 8000])
def test_the_service_port_leads_to_the_port_the_proxy_listens_on(port, webhook):
    from llm_shield_proxy.core.config import Settings

    documents = _render(DEPLOY_CHART, f"service.httpPort={port}", f"webhook.enabled={webhook}")
    (service,) = _by_kind(documents, "Service")
    (deployment,) = _by_kind(documents, "Deployment")
    (container,) = deployment["spec"]["template"]["spec"]["containers"]

    assert service["spec"]["ports"] == [{"port": port, "targetPort": "http", "protocol": "TCP", "name": "http"}]
    assert container["ports"] == [{"name": "http", "containerPort": 8000, "protocol": "TCP"}]
    for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
        assert container[probe]["httpGet"]["port"] == "http"

    # The proxy listens on --port, else on the default of the PORT setting.
    assert "PORT" not in {item["name"] for item in container["env"]}
    if webhook == "true":
        assert container["args"][container["args"].index("--port") + 1] == "8000"
        for config in _by_kind(documents, "MutatingWebhookConfiguration"):
            assert {hook["clientConfig"]["service"]["port"] for hook in config["webhooks"]} == {port}
    else:
        assert "args" not in container
        assert Settings.model_fields["PORT"].default == 8000


def test_a_values_file_that_still_sets_the_removed_grpc_port_renders():
    assert _render(DEPLOY_CHART, "service.grpcPort=50051") == _render(DEPLOY_CHART)


def test_no_tcp_port_is_published_for_the_envoy_listener():
    """The listener is a Unix socket in the pod, so a TCP port for it would lead nowhere."""
    documents = _render(DEPLOY_CHART, "networkPolicy.enabled=true", "extProc.enabled=true")
    (service,) = _by_kind(documents, "Service")
    (deployment,) = _by_kind(documents, "Deployment")
    (policy,) = _by_kind(documents, "NetworkPolicy")
    (container,) = deployment["spec"]["template"]["spec"]["containers"]
    assert [port["name"] for port in service["spec"]["ports"]] == ["http"]
    assert [port["name"] for port in container["ports"]] == ["http"]
    assert policy["spec"]["ingress"][0]["ports"] == [{"port": "http"}]
    assert "/var/run/llm-shield" in [mount["mountPath"] for mount in container["volumeMounts"]]


# ---------------------------------------------------------------------------
# The Envoy listener's socket: a folder the proxy can own
# ---------------------------------------------------------------------------


def _socket_path(*set_args: str) -> tuple[str | None, list[str]]:
    """(the socket path the chart sets, the mounted folders)"""
    (container,) = _deployment(*set_args)["spec"]["template"]["spec"]["containers"]
    paths = [item["value"] for item in container["env"] if item["name"] == "EXT_PROC_SOCK_PATH"]
    assert len(paths) <= 1, "EXT_PROC_SOCK_PATH is set twice"
    return (paths[0] if paths else None), [mount["mountPath"] for mount in container["volumeMounts"]]


def test_the_socket_is_in_a_subfolder_of_the_mounted_folder():
    """Root owns a mounted emptyDir, and the proxy, user 10001, has to set the mode of the socket's folder."""
    path, mounts = _socket_path()
    assert path is not None
    folder = path.rsplit("/", 1)[0]
    assert folder not in mounts and folder.rsplit("/", 1)[0] in mounts


def test_a_socket_path_in_extra_env_replaces_the_charts():
    own = "/var/run/llm-shield/mine/ext_proc.sock"
    assert _socket_path("extraEnv[0].name=EXT_PROC_SOCK_PATH", f"extraEnv[0].value={own}")[0] == own


def test_no_socket_path_is_set_without_the_listener():
    path, mounts = _socket_path("extProc.enabled=false")
    assert path is None and "/var/run/llm-shield" not in mounts
