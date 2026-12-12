"""A plain install resolves to the newest release, with pip and with uv.

betterproto 2 is published only as pre-releases. uv never takes a pre-release for a
dependency of a dependency, so while `betterproto>=2.0.0b6` was a base dependency, no
current release could be installed by a plain `uv pip install llm-shield-proxy`, and uv
silently fell back to 1.0.20, the newest release that did not need it.

The Envoy ext_proc listener, the only user of betterproto and grpclib, now takes them
from the `ext-proc` extra. Without them it is not started, with one log line, unless the
operator asked for it, which stays a startup error that says what to install.
"""

from __future__ import annotations

import logging
import sys
import types
from pathlib import Path

import pytest
import tomllib
from packaging.requirements import Requirement
from packaging.version import Version

import llm_shield_proxy.api.main as main

ROOT = Path(__file__).resolve().parent.parent
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]


def test_no_base_dependency_needs_a_pre_release():
    for line in PROJECT["dependencies"]:
        requirement = Requirement(line)
        for specifier in requirement.specifier:
            assert not Version(specifier.version).is_prerelease, f"{line} needs a pre-release"


def test_the_ext_proc_extra_carries_the_grpc_libraries():
    names = {Requirement(line).name for line in PROJECT["optional-dependencies"]["ext-proc"]}
    assert names == {"grpclib", "betterproto"}


def test_the_container_still_installs_the_grpc_libraries():
    """The image installs requirements.txt, so its ext_proc listener is unchanged."""
    lines = (ROOT / "requirements.txt").read_text().splitlines()
    names = {Requirement(line.split("#")[0]).name for line in lines if line.split("#")[0].strip()}
    assert {"grpclib", "betterproto"} <= names


@pytest.fixture
def without_grpc_libraries(monkeypatch):
    for name in ("llm_shield_proxy.api.grpc_service", "llm_shield_proxy.api.ext_proc_pb"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.setitem(sys.modules, "grpclib", None)
    monkeypatch.setitem(sys.modules, "betterproto", None)


def _let_the_server_logger_reach_caplog(caplog, monkeypatch) -> None:
    """A server started earlier in this process may have set a level, turned propagation off or
    disabled the logger the start-up line is written to. Undone after the test."""
    for name in ("uvicorn", "uvicorn.error"):
        logger = logging.getLogger(name)
        monkeypatch.setattr(logger, "propagate", True)
        monkeypatch.setattr(logger, "disabled", False)
        caplog.set_level(logging.INFO, logger=name)


def test_a_default_install_without_the_extra_serves_http_and_says_why(without_grpc_libraries, monkeypatch, caplog):
    monkeypatch.setattr(main, "settings", types.SimpleNamespace(model_fields_set=set(), EXT_PROC_SOCK_PATH="/nonexistent/ext_proc.sock"))

    # One INFO line on the server's logger since 1.11.0 (nothing asks for the listener).
    _let_the_server_logger_reach_caplog(caplog, monkeypatch)
    with caplog.at_level("INFO"):
        assert main._load_ext_proc() is None
    assert "llm-shield-proxy[ext-proc]" in caplog.text


def test_an_operator_who_asked_for_ext_proc_gets_a_startup_error_naming_the_extra(without_grpc_libraries, monkeypatch):
    monkeypatch.setattr(main, "settings", types.SimpleNamespace(model_fields_set={"ENABLE_EXT_PROC"}, EXT_PROC_SOCK_PATH="/nonexistent/ext_proc.sock"))

    with pytest.raises(RuntimeError, match=r"pip install 'llm-shield-proxy\[ext-proc\]'"):
        main._load_ext_proc()


def test_with_the_libraries_installed_the_listener_loads():
    assert callable(main._load_ext_proc())


def _requirement_names(lines):
    return {Requirement(line.split("#")[0]).name.lower() for line in lines if line.split("#")[0].strip()}


def test_the_only_otlp_exporter_installed_is_the_one_tracing_imports():
    """observability/tracing.py imports the OTLP/HTTP exporter and no other.

    The base install named `opentelemetry-exporter-otlp`, which carries no code of its
    own and also installs the gRPC exporter and grpcio (about 14 MB) that nothing here
    imports. Both manifests now name the HTTP exporter directly.
    """
    source = (ROOT / "llm_shield_proxy" / "observability" / "tracing.py").read_text(encoding="utf-8")
    assert "from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter" in source
    assert "opentelemetry.exporter.otlp.proto.grpc" not in source

    manifests = {
        "pyproject.toml": _requirement_names(PROJECT["dependencies"]),
        "requirements.txt": _requirement_names((ROOT / "requirements.txt").read_text().splitlines()),
    }
    for manifest, names in manifests.items():
        assert "opentelemetry-exporter-otlp-proto-http" in names, manifest
        assert "opentelemetry-exporter-otlp" not in names, manifest
        assert "opentelemetry-exporter-otlp-proto-grpc" not in names, manifest


def test_the_declared_otlp_exporter_provides_the_module_tracing_imports():
    from importlib.metadata import distribution

    files = {str(path).replace("\\", "/") for path in distribution("opentelemetry-exporter-otlp-proto-http").files or []}
    assert "opentelemetry/exporter/otlp/proto/http/trace_exporter/__init__.py" in files

    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    # Building the exporter opens no connection; it is what tracing.py does when
    # TELEMETRY_ENABLED and TELEMETRY_ENDPOINT_URL are set.
    exporter = OTLPSpanExporter(endpoint="http://127.0.0.1:9/v1/traces")
    exporter.shutdown()
