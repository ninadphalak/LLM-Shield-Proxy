"""A version number in four parts is no IP address where the syntax says so.

Every .NET project holds `AssemblyVersion("1.0.0.0")` or `Version=13.0.0.0`, and every Chrome user agent
`Chrome/131.0.0.0`. They were replaced as IP addresses, so a model asked to raise a version read, and wrote, a
made-up one. An address in any other place, the word "version" in a sentence included, is still replaced.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

client = TestClient(app)

VERSIONS = [
    '[assembly: AssemblyVersion("1.0.0.0")]',
    '[assembly: AssemblyFileVersion("1.2.3.4")]',
    'new Version("1.2.3.4")',
    '<PackageReference Include="Foo" Version="8.0.4.1" />',
    '<package id="Foo" version="4.5.11.1" targetFramework="net48" />',
    '<bindingRedirect oldVersion="0.0.0.0-13.0.0.0" newVersion="13.0.0.0" />',
    "Newtonsoft.Json, Version=13.0.0.0, Culture=neutral",
    "<PropertyGroup><Version>1.2.3.4</Version><FileVersion>10.2.3.4</FileVersion></PropertyGroup>",
    '{"name": "app", "version": "1.2.3.4"}',
    '{"text": "<Foo Version=\\"8.0.4.1\\" />"}',
    '__version__ = "1.2.3.4"',
    "name: app\nversion: 1.2.3.4\n",
    "opencv-python==4.9.0.80\ntypes-requests[all] >= 2.31.0.6  # pinned\n",
    'dependencies = ["types-requests==2.31.0.6"]',
    "opencv_python-4.9.0.80-cp37-abi3-manylinux_2_17_x86_64.whl",
    "Microsoft.Foo.1.2.3.4.nupkg",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
]

ADDRESSES = [
    "the server is running version 10.20.30.40",
    "The version: 10.20.30.40 is up",
    "version=10.20.30.40:8080",
    "version=10.20.30.40/24",
    'Version="10.20.30.40.5"',
    "ssh -v 10.20.30.40",
    "release 10.20.30.40 from the pool",
    "ip.addr==10.20.30.40",
    "ip.src == 10.20.30.40",
    "host==10.20.30.40",
    "if x >= 10.20.30.40",
    "backup-10.20.30.40.tar.gz",
    '{"ip_version": "4", "address": "10.20.30.40"}',
    '{"versions": 3, "host": "10.20.30.40"}',
    "http://10.20.30.40/Chrome/",
    '10.20.30.40 - - "GET / HTTP/1.1" 200 "Mozilla/5.0 Chrome/131.0.0.0"',
    "<Address>10.20.30.40</Address>",
    "opencv-python at 10.20.30.40",
]


@pytest.mark.parametrize("text", VERSIONS)
def test_a_version_is_sent_as_written(text):
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == text


@pytest.mark.parametrize("text", VERSIONS)
def test_redact_lookalikes_still_replaces_it(monkeypatch, text):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    assert "[IP_ADDRESS_1]" in pii_engine.redact_text(text, Vault(synthetic=False))


@pytest.mark.parametrize("text", ADDRESSES)
def test_an_address_is_still_replaced(text):
    sent = pii_engine.redact_text(text, Vault(synthetic=False))
    assert "10.20.30.40" not in sent and "[IP_ADDRESS_1]" in sent


def test_the_provider_reads_the_version_and_not_the_address(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "sk-" + "provider-key")
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    httpx_mock.add_response(json={"choices": []})
    text = 'Deploy to 10.20.30.40.\n[assembly: AssemblyVersion("1.0.0.0")]'

    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    assert client.post("/v1/chat/completions", headers={"Authorization": "Bearer dev-key"}, json=body).status_code == 200

    sent = json.loads(httpx_mock.get_requests()[0].content)["messages"][0]["content"]
    assert "10.20.30.40" not in sent and sent.endswith('[assembly: AssemblyVersion("1.0.0.0")]')
