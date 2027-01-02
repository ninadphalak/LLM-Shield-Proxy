"""More than one replica without REDIS_URL is reported at start-up, and can be refused.

Without REDIS_URL each process keeps its own session vaults, rate limits and agent-loop
counts. Behind a load balancer a /v1/guard/rehydrate call can reach another pod than its
/v1/guard/redact call; it then finds no values and returns the stand-ins, with no error.
The proxy cannot count its replicas, so EXPECTED_REPLICAS tells it, and the Helm chart sets
it. SHARED_STATE_CHECK=warn (the default) logs one warning and starts, so no running setup
breaks; refuse stops with one line and exit status 2.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from llm_shield_proxy.api import cli
from llm_shield_proxy.core import startup_checks
from llm_shield_proxy.core.config import Settings, settings
from llm_shield_proxy.core.startup_checks import (
    EXIT_BAD_SETTING,
    StartupRefusal,
    check_before_serving,
    shared_state_problem,
    startup_summary,
)
from llm_shield_proxy.engines.pii_engine import pii_engine

REPO_ROOT = Path(__file__).resolve().parents[1]
CHART = REPO_ROOT / "deploy" / "helm" / "llm-shield-proxy"
ELASTICACHE_MODULE = REPO_ROOT / "deploy" / "terraform" / "aws-elasticache"
# A made-up password: it must never reach a log line.
REDIS_WITH_PASSWORD = "rediss://:made-up-" + "redis-token-7q@cache.internal:6379/0"


@pytest.fixture
def no_redis(monkeypatch):
    monkeypatch.setattr(settings, "REDIS_URL", None)
    monkeypatch.setattr(settings, "SHARED_STATE_CHECK", "warn")
    monkeypatch.setattr(settings, "EXPECTED_REPLICAS", 1)


def _server_warnings(caplog, monkeypatch) -> list[str]:
    for name in ("uvicorn", "uvicorn.error"):
        logger = logging.getLogger(name)
        monkeypatch.setattr(logger, "propagate", True)
        monkeypatch.setattr(logger, "disabled", False)
        caplog.set_level(logging.INFO, logger=name)
    check_before_serving(settings)
    seen = {id(r): r for r in caplog.records if r.levelno == logging.WARNING}
    return [r.getMessage() for r in seen.values() if "REDIS_URL" in r.getMessage()]


# --- The settings -------------------------------------------------------------------------


def test_defaults_keep_the_one_process_behaviour():
    assert Settings.model_fields["EXPECTED_REPLICAS"].default == 1
    assert Settings.model_fields["SHARED_STATE_CHECK"].default == "warn"


@pytest.mark.parametrize("value", ["0", "-2", "two"])
def test_expected_replicas_below_one_or_not_a_number_is_rejected(monkeypatch, value):
    monkeypatch.setenv("EXPECTED_REPLICAS", value)
    with pytest.raises(ValidationError):
        Settings()


def test_shared_state_check_takes_warn_or_refuse_only(monkeypatch):
    monkeypatch.setenv("SHARED_STATE_CHECK", "ignore")
    with pytest.raises(ValidationError):
        Settings()
    monkeypatch.setenv("SHARED_STATE_CHECK", "refuse")
    assert Settings().SHARED_STATE_CHECK == "refuse"


# --- The problem line ---------------------------------------------------------------------


def test_one_replica_and_one_worker_is_no_problem(no_redis):
    assert shared_state_problem(settings) == ""


def test_several_replicas_without_redis_name_the_count_the_effects_and_the_fix(no_redis, monkeypatch):
    monkeypatch.setattr(settings, "EXPECTED_REPLICAS", 3)
    line = shared_state_problem(settings)
    assert line.startswith("EXPECTED_REPLICAS is 3")
    for words in ("session vaults", "rate limits", "agent-loop counts", "stand-ins", "Set REDIS_URL"):
        assert words in line
    assert "\n" not in line


def test_workers_are_counted_too(no_redis):
    assert "4 worker processes" in shared_state_problem(settings, workers=4)


def test_replicas_and_workers_are_named_in_one_line(no_redis, monkeypatch):
    monkeypatch.setattr(settings, "EXPECTED_REPLICAS", 2)
    line = shared_state_problem(settings, workers=3)
    assert "EXPECTED_REPLICAS is 2 and 3 worker processes run" in line


def test_with_redis_there_is_no_problem(no_redis, monkeypatch):
    monkeypatch.setattr(settings, "REDIS_URL", REDIS_WITH_PASSWORD)
    monkeypatch.setattr(settings, "EXPECTED_REPLICAS", 10)
    assert shared_state_problem(settings, workers=4) == ""


# --- The app's start-up check (any server) ------------------------------------------------


def test_several_replicas_without_redis_warn_once_and_start(no_redis, monkeypatch, caplog):
    monkeypatch.setattr(settings, "EXPECTED_REPLICAS", 3)
    warnings = _server_warnings(caplog, monkeypatch)
    assert len(warnings) == 1, warnings
    assert warnings[0].startswith("EXPECTED_REPLICAS is 3")


def test_refuse_stops_the_start_with_the_line_and_the_way_back(no_redis, monkeypatch):
    monkeypatch.setattr(settings, "EXPECTED_REPLICAS", 3)
    monkeypatch.setattr(settings, "SHARED_STATE_CHECK", "refuse")
    with pytest.raises(StartupRefusal) as refused:
        check_before_serving(settings)
    text = str(refused.value)
    assert text.startswith("EXPECTED_REPLICAS is 3")
    assert text.endswith("Or set SHARED_STATE_CHECK=warn to start anyway.")


def test_refuse_with_redis_starts(no_redis, monkeypatch, caplog):
    monkeypatch.setattr(settings, "EXPECTED_REPLICAS", 3)
    monkeypatch.setattr(settings, "SHARED_STATE_CHECK", "refuse")
    monkeypatch.setattr(settings, "REDIS_URL", REDIS_WITH_PASSWORD)
    assert _server_warnings(caplog, monkeypatch) == []


def test_one_replica_does_not_warn(no_redis, monkeypatch, caplog):
    assert _server_warnings(caplog, monkeypatch) == []


# --- The start-up summary -----------------------------------------------------------------


def _store_line(summary: str) -> str:
    lines = [line for line in summary.splitlines() if line.startswith("  Session store:")]
    assert len(lines) == 1, summary
    return lines[0]


def test_summary_says_the_store_is_this_process_only(no_redis):
    assert _store_line(startup_summary(settings, pii_engine)) == "  Session store: this process only"


def test_summary_names_the_replica_count_without_redis(no_redis, monkeypatch):
    monkeypatch.setattr(settings, "EXPECTED_REPLICAS", 4)
    line = _store_line(startup_summary(settings, pii_engine))
    assert line == "  Session store: this process only, though EXPECTED_REPLICAS is 4"


def test_summary_says_redis_and_never_shows_its_url(no_redis, monkeypatch):
    monkeypatch.setattr(settings, "REDIS_URL", REDIS_WITH_PASSWORD)
    summary = startup_summary(settings, pii_engine)
    assert _store_line(summary) == "  Session store: Redis, shared by the processes that use it (connection not checked at start), values in clear text"
    assert "redis-token" not in summary and "cache.internal" not in summary
    # The summary's last line stays the settings files line (the docs say so).
    assert summary.splitlines()[-1].startswith("  Settings files read:")


# --- The llm-shield-proxy command ---------------------------------------------------------


@pytest.fixture
def started(monkeypatch, no_redis):
    calls: list[dict] = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kwargs: calls.append(kwargs))
    monkeypatch.setattr(settings, "STARTUP_URL_CHECK", "warn")
    return calls


def _run(monkeypatch, *argv: str) -> None:
    monkeypatch.setattr(sys, "argv", ["llm-shield-proxy", *argv])
    cli.main()


def test_command_refuses_several_workers_without_redis_under_refuse(started, monkeypatch, capsys):
    monkeypatch.setattr(settings, "SHARED_STATE_CHECK", "refuse")
    with pytest.raises(SystemExit) as stopped:
        _run(monkeypatch, "--workers", "4")
    assert stopped.value.code == EXIT_BAD_SETTING
    err = capsys.readouterr().err.strip().splitlines()
    assert len(err) == 1, err
    assert "4 worker processes" in err[0] and err[0].endswith("SHARED_STATE_CHECK=warn to start anyway.")
    assert started == []


def test_command_starts_several_workers_with_redis_under_refuse(started, monkeypatch, capsys):
    monkeypatch.setattr(settings, "SHARED_STATE_CHECK", "refuse")
    monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:26379/0")
    _run(monkeypatch, "--workers", "4")
    assert started and started[0]["workers"] == 4
    assert "REDIS_URL" not in capsys.readouterr().err


def test_command_refuses_several_replicas_before_the_server_starts(started, monkeypatch, capsys):
    """One worker and EXPECTED_REPLICAS=3 under refuse: one line and exit status 2, no server."""
    monkeypatch.setattr(settings, "EXPECTED_REPLICAS", 3)
    monkeypatch.setattr(settings, "SHARED_STATE_CHECK", "refuse")
    with pytest.raises(SystemExit) as stopped:
        _run(monkeypatch, "--workers", "1")
    assert stopped.value.code == EXIT_BAD_SETTING
    err = capsys.readouterr().err.strip().splitlines()
    assert len(err) == 1 and err[0].startswith("EXPECTED_REPLICAS is 3"), err
    assert started == []


def test_command_leaves_the_replica_warning_to_the_app(started, monkeypatch, capsys):
    """Under warn the app's own start-up check logs it, so the command prints nothing for it."""
    monkeypatch.setattr(settings, "EXPECTED_REPLICAS", 3)
    _run(monkeypatch, "--workers", "1")
    assert started
    assert "EXPECTED_REPLICAS" not in capsys.readouterr().err


# --- The Helm chart -----------------------------------------------------------------------

REQUIRE_HELM = os.environ.get("SHIELD_REQUIRE_HELM") == "1"
helm_only = pytest.mark.skipif(
    shutil.which("helm") is None and not REQUIRE_HELM, reason="helm is not on PATH"
)


def _container_env(*set_args: str) -> dict[str, Any]:
    command = ["helm", "template", "release", str(CHART)]
    for arg in set_args:
        command += ["--set", arg]
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert result.returncode == 0, result.stderr
    deployments = [d for d in yaml.safe_load_all(result.stdout) if d and d.get("kind") == "Deployment"]
    assert len(deployments) == 1
    container = deployments[0]["spec"]["template"]["spec"]["containers"][0]
    names = [entry["name"] for entry in container["env"]]
    assert len(names) == len(set(names)), f"an env name is set twice: {names}"
    return {entry["name"]: entry for entry in container["env"]}


@helm_only
def test_chart_sets_expected_replicas_from_replica_count():
    env = _container_env("replicaCount=3")
    assert env["EXPECTED_REPLICAS"]["value"] == "3"
    assert env["SHARED_STATE_CHECK"]["value"] == "warn"


@helm_only
def test_chart_uses_the_hpa_maximum_when_autoscaling_is_on():
    env = _container_env("replicaCount=2", "autoscaling.enabled=true", "autoscaling.maxReplicas=7")
    assert env["EXPECTED_REPLICAS"]["value"] == "7"


@helm_only
def test_chart_value_overrides_the_count():
    env = _container_env("replicaCount=3", "config.expectedReplicas=12", "config.sharedStateCheck=refuse")
    assert env["EXPECTED_REPLICAS"]["value"] == "12"
    assert env["SHARED_STATE_CHECK"]["value"] == "refuse"


@helm_only
def test_chart_sets_no_empty_redis_url_so_an_envfrom_secret_can_carry_it():
    """An env entry wins over envFrom: the old empty REDIS_URL hid one set in the keys Secret."""
    env = _container_env("envFrom[0].secretRef.name=llm-shield-keys")
    assert "REDIS_URL" not in env


@helm_only
def test_chart_reads_redis_url_from_a_secret():
    env = _container_env("config.redisUrlSecret.name=llm-shield-redis")
    assert env["REDIS_URL"] == {
        "name": "REDIS_URL",
        "valueFrom": {"secretKeyRef": {"name": "llm-shield-redis", "key": "REDIS_URL"}},
    }


@helm_only
def test_chart_still_takes_a_plain_redis_url():
    env = _container_env("config.redisUrl=redis://redis.cache.svc:6379/0")
    assert env["REDIS_URL"]["value"] == "redis://redis.cache.svc:6379/0"


@helm_only
def test_the_secret_wins_over_a_plain_url():
    env = _container_env("config.redisUrl=redis://plain:6379/0", "config.redisUrlSecret.name=llm-shield-redis")
    assert "valueFrom" in env["REDIS_URL"] and "value" not in env["REDIS_URL"]


# --- The ElastiCache module ---------------------------------------------------------------


def _module_text() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(ELASTICACHE_MODULE.glob("*.tf")))


def test_module_keeps_tls_auth_and_encryption_on():
    text = _module_text()
    assert "transit_encryption_enabled = true" in text
    assert "at_rest_encryption_enabled = true" in text
    assert "auth_token                 = random_password.auth.result" in text


def test_module_writes_a_rediss_url_the_proxy_accepts():
    text = _module_text()
    assert '"rediss://:%s@%s:%d/0"' in text
    # The URL check at start-up takes rediss://.
    fake = type("S", (), {})()
    fake.UPSTREAM_BASE_URL = "https://api.openai.com"
    fake.FALLBACK_BASE_URL = None
    fake.AIR_GAPPED_MODE = False
    fake.EGRESS_GATEWAY_URL = None
    fake.REDIS_URL = "rediss://:token@master.example.cache.amazonaws.com:6379/0"
    assert startup_checks.url_setting_problems(fake) == []


def test_module_never_enables_cluster_mode():
    """The proxy uses one Redis connection, not a cluster client."""
    text = _module_text()
    assert "num_node_groups" not in text and "cluster_mode" not in text


terraform_only = pytest.mark.skipif(shutil.which("terraform") is None, reason="terraform is not on PATH")


@terraform_only
def test_module_is_formatted():
    fmt = subprocess.run(
        ["terraform", "fmt", "-check", "-recursive", str(ELASTICACHE_MODULE)], capture_output=True, text=True
    )
    assert fmt.returncode == 0, f"not formatted: {fmt.stdout}"


@terraform_only
@pytest.mark.skipif(
    os.environ.get("SHIELD_TERRAFORM_VALIDATE") != "1",
    reason="needs the AWS and random providers: set SHIELD_TERRAFORM_VALIDATE=1 (and TF_CLI_ARGS_init=-plugin-dir=... offline)",
)
def test_module_and_example_validate(tmp_path):
    module = tmp_path / "aws-elasticache"
    shutil.copytree(ELASTICACHE_MODULE, module)
    for folder in (module, module / "examples" / "basic"):
        for args in (["init", "-backend=false", "-input=false"], ["validate", "-no-color"]):
            result = subprocess.run(["terraform", f"-chdir={folder}", *args], capture_output=True, text=True)
            assert result.returncode == 0, f"terraform {args[0]} in {folder.name}:\n{result.stdout}\n{result.stderr}"


def test_the_start_says_what_no_encryption_key_means(monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", None)
    (line,) = [line for line in startup_summary(settings, pii_engine).splitlines() if "Encryption key:" in line]
    assert "NOT SET" in line and "openssl rand -hex 32" in line
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", "0123456789abcdef" * 4)
    (line,) = [line for line in startup_summary(settings, pii_engine).splitlines() if "Encryption key:" in line]
    assert "a value keeps its stand-in" in line and "0123" not in line
