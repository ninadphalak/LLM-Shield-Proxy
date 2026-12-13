"""A Gemini file upload never goes to the provider past the proxy.

google-genai's `files.upload` sends a start request through the proxy. The provider answers it
with `x-goog-upload-url`, an absolute address on its own host, and the SDK sends the file's
bytes there. The proxy passed that header on, so the file reached the provider directly and was
never scanned. Every request of a Gemini upload is now refused with HTTP 400 before anything is
sent to the provider, and no reply passes on a provider upload address.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import main as main_module
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

GEMINI = "https://generativelanguage.googleapis.com"
# Built at run time: key-shaped literals are not written into the repository.
GOOGLE_PROVIDER_KEY = "AI" + "za" + "SyProviderHeldTestKey0123456789abcd"
VIRTUAL_KEY = "vk-" + "upload-test-key-123"
FILE_TEXT = b"Invoice for jane.doe.4821@example.com, card 4111 1111 1111 1111"
UPLOAD_URL = f"{GEMINI}/upload/v1beta/files?upload_id=ABC123&upload_protocol=resumable"


@pytest.fixture(autouse=True)
def gemini_upstream(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", VIRTUAL_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", False)
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)


START = {"x-goog-upload-protocol": "resumable", "x-goog-upload-command": "start",
         "x-goog-upload-header-content-type": "text/plain", "x-goog-upload-header-content-length": "63"}
CHUNK = {"x-goog-upload-command": "upload, finalize", "x-goog-upload-offset": "0"}


@pytest.mark.parametrize(
    ("method", "path", "headers", "body"),
    [
        # google-genai's start request, under both API versions.
        ("POST", "/upload/v1beta/files", START, json.dumps({"file": {"display_name": "jane.doe.4821@example.com"}}).encode()),
        ("POST", "/upload/v1/files", START, b'{"file": {"mime_type": "text/plain"}}'),
        # The bytes, sent to the proxy's own address with the provider's upload id.
        ("POST", "/upload/v1beta/files?upload_id=ABC123&upload_protocol=resumable", CHUNK, FILE_TEXT),
        ("PUT", "/upload/v1beta/files?upload_id=ABC123&upload_protocol=resumable", {}, FILE_TEXT),
        # A one-request upload whose file is JSON, so the body scan would accept it.
        ("POST", "/upload/v1beta/files?uploadType=media", {}, b'{"note": "jane.doe.4821@example.com"}'),
        # The upload headers on another path, as through a gateway that renames the path.
        ("POST", "/v1beta/files", START, b'{"file": {"mime_type": "text/plain"}}'),
        # A client base URL ending in /v1 (the proxy takes that v1/ off), with no upload header.
        ("POST", "/v1/upload/v1beta/files?uploadType=media", {}, b'{"note": "jane.doe.4821@example.com"}'),
        # The File Search store upload.
        ("POST", "/upload/v1beta/fileSearchStores/s1:uploadToFileSearchStore", START, b"{}"),
        # Repeated slashes after the upload segment.
        ("POST", "/upload//v1beta/files?uploadType=media", {}, b'{"note": "jane.doe.4821@example.com"}'),
    ],
    ids=["start-v1beta", "start-v1", "chunk-post", "chunk-put", "media-json", "headers-only", "v1-prefix", "file-search",
         "double-slash"],
)
def test_every_upload_request_is_refused_and_nothing_reaches_the_provider(httpx_mock, method, path, headers, body):
    response = client.request(method, path, headers={"x-goog-api-key": VIRTUAL_KEY, **headers}, content=body)

    assert response.status_code == 400, response.text
    error = response.json()["error"]
    assert error["type"] == "invalid_request_error"
    assert "File uploads to the Gemini API are refused" in error["message"]
    assert "upload the file with a client that connects to the provider directly" in error["message"]
    assert httpx_mock.get_requests() == []
    assert not any("googleapis" in value for value in response.headers.values())


@pytest.mark.parametrize("source", ["client-header", "configured"])
def test_an_upload_segment_in_the_upstream_base_url_is_refused(httpx_mock, monkeypatch, source):
    """The check reads the path the proxy would forward to, so an upload segment in the base URL counts."""
    base = f"{GEMINI}/upload"
    headers = {"x-goog-api-key": VIRTUAL_KEY}
    if source == "client-header":
        monkeypatch.setattr(settings, "ALLOW_CLIENT_UPSTREAM_OVERRIDE", True)

        async def resolve(host):
            return True, "142.250.1.1"

        monkeypatch.setattr(main_module, "_resolve_and_validate_hostname", resolve)
        headers["X-Upstream-Base-Url"] = base
    else:
        monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", base)

    response = client.post("/v1beta/files", headers=headers, content=b'{"file": {"display_name": "report"}}')

    assert response.status_code == 400, response.text
    assert response.json()["error"]["type"] == "invalid_request_error"
    assert httpx_mock.get_requests() == []


def test_an_upload_without_a_valid_key_is_still_401(httpx_mock):
    response = client.post("/upload/v1beta/files", headers={"x-goog-api-key": "vk-" + "wrong", **START}, content=b"{}")

    assert response.status_code == 401
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", "/v1beta/models/gemini-2.5-flash:generateContent",
         b'{"contents": [{"role": "user", "parts": [{"text": "hello"}]}]}'),
        ("GET", "/v1beta/files/abc", b""),
    ],
)
def test_no_reply_passes_on_a_provider_upload_address(httpx_mock, method, path, body):
    httpx_mock.add_response(
        method=method,
        url=f"{GEMINI}{path}",
        json={"name": "files/abc"},
        headers={"x-goog-upload-url": UPLOAD_URL, "X-Goog-Upload-Control-URL": UPLOAD_URL,
                 "x-goog-upload-status": "active", "x-provider-note": "kept"},
    )

    response = client.request(method, path, headers={"x-goog-api-key": VIRTUAL_KEY}, content=body)

    assert response.status_code == 200, response.text
    assert "x-goog-upload-url" not in response.headers
    assert "x-goog-upload-control-url" not in response.headers
    assert response.headers["x-goog-upload-status"] == "active"
    assert response.headers["x-provider-note"] == "kept"


@pytest.mark.parametrize(
    ("method", "path"),
    [("GET", "/v1beta/files"), ("GET", "/v1beta/files?pageSize=10&pageToken=t1"), ("GET", "/v1beta/files/abc"),
     ("DELETE", "/v1beta/files/abc"), ("GET", "/v1beta/files/abc:download?alt=media")],
)
def test_file_list_get_and_delete_are_forwarded_as_before(httpx_mock, method, path):
    httpx_mock.add_response(method=method, url=f"{GEMINI}{path}", json={"files": []})

    response = client.request(method, path, headers={"x-goog-api-key": VIRTUAL_KEY})

    assert response.status_code == 200, response.text
    [sent] = httpx_mock.get_requests()
    assert str(sent.url) == f"{GEMINI}{path}"
    assert sent.headers["x-goog-api-key"] == GOOGLE_PROVIDER_KEY
