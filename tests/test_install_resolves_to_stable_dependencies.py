"""A plain install resolves to the newest release, with pip and with uv.

betterproto 2 is published only as pre-releases. uv never takes a pre-release for a
dependency of a dependency, so while `betterproto>=2.0.0b6` was a base dependency, no
current release could be installed by a plain `uv pip install llm-shield-proxy`, and uv
silently fell back to 1.0.20, the newest release that did not need it.

The Envoy ext_proc listener, the only user of betterproto and grpclib, now takes them
from the `ext-proc` extra. Without them it is not started, with a warning, unless the
operator asked for it, which stays a startup error that says what to install.
"""

from __future__ import annotations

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


def test_a_default_install_without_the_extra_serves_http_and_says_why(without_grpc_libraries, monkeypatch, caplog):
    monkeypatch.setattr(main, "settings", types.SimpleNamespace(model_fields_set=set(), EXT_PROC_SOCK_PATH="/nonexistent/ext_proc.sock"))

    with caplog.at_level("WARNING"):
        assert main._load_ext_proc() is None
    assert "llm-shield-proxy[ext-proc]" in caplog.text


def test_an_operator_who_asked_for_ext_proc_gets_a_startup_error_naming_the_extra(without_grpc_libraries, monkeypatch):
    monkeypatch.setattr(main, "settings", types.SimpleNamespace(model_fields_set={"ENABLE_EXT_PROC"}, EXT_PROC_SOCK_PATH="/nonexistent/ext_proc.sock"))

    with pytest.raises(RuntimeError, match=r"pip install 'llm-shield-proxy\[ext-proc\]'"):
        main._load_ext_proc()


def test_with_the_libraries_installed_the_listener_loads():
    assert callable(main._load_ext_proc())
