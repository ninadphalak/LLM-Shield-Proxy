"""File uploads are refused: multipart requests, and Gemini's own kind.

A multipart request (`is_multipart`) is not JSON, and the proxy does not scan the files in one.

Gemini file uploads are refused: the proxy cannot scan a file, and must not be bypassed.

Gemini's resumable upload starts with a request that carries only the file's metadata. The
provider answers it with `x-goog-upload-url`, an absolute address on its own host, and the
client then sends the file's bytes there. Passed on, that header sends the file to the
provider directly, past the proxy, so nothing in it is scanned. The proxy cannot scan file
bytes sent in chunks either, so it refuses the upload as it refuses a multipart upload: HTTP
400, nothing sent to the provider.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Optional
from urllib.parse import unquote

from fastapi.responses import JSONResponse

# A Gemini upload path: an `upload` segment and an API version (`upload/v1beta/files`), also
# after a prefix the client's base URL added (`v1/upload/v1beta/files`), and with repeated
# slashes (`upload//v1beta/files`).
_UPLOAD_PATH = re.compile(r"(?:^|/)upload/+v\d", re.IGNORECASE)

# A path is percent-decoded until it stops changing, at most this many times, before it is
# matched: the provider may decode a path again after the proxy has, so `%2575pload` reaches
# its `upload` endpoint. A path that still changes after this many rounds is refused.
_MAX_DECODE_ROUNDS = 5

# The requests of Google's resumable upload carry headers with this prefix, on any path.
_UPLOAD_REQUEST_HEADER_PREFIX = "x-goog-upload-"

# Reply headers that hold an absolute provider address the client sends the file to, or
# controls the upload at. They are never passed on.
PROVIDER_UPLOAD_URL_HEADERS = frozenset({"x-goog-upload-url", "x-goog-upload-control-url"})

UPLOAD_REFUSED_MESSAGE = (
    "File uploads to the Gemini API are refused by the proxy. The proxy cannot scan the contents "
    "of a file, and the provider's upload step would send the file to the provider directly, past "
    "the proxy. Put the text in the request itself, or upload the file with a client that connects "
    "to the provider directly."
)

MULTIPART_REFUSED_CODE = "multipart_not_supported"
MULTIPART_REFUSED_MESSAGE = (
    "The proxy does not handle multipart uploads (files, audio, images), so nothing was sent. Call the "
    "provider directly for uploads, or send the content as JSON."
)


def is_multipart(content_type: Optional[str]) -> bool:
    """Whether the `Content-Type` header says that the body is multipart. The body is not looked at."""
    return (content_type or "").strip().lower().startswith("multipart/")


def is_gemini_upload(path: str, headers: Mapping[str, Any]) -> bool:
    """True for any request of a Gemini file upload: by its path, or by its upload headers.

    The path is matched after each round of percent-decoding, so an `upload` segment encoded
    once or several times counts. A path still encoded after the last round counts too.
    """
    for _ in range(_MAX_DECODE_ROUNDS):
        if _UPLOAD_PATH.search(path):
            return True
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    else:
        if _UPLOAD_PATH.search(path) or unquote(path) != path:
            return True
    return any(name.lower().startswith(_UPLOAD_REQUEST_HEADER_PREFIX) for name in headers)


def upload_refused_response() -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={"error": {"message": UPLOAD_REFUSED_MESSAGE, "type": "invalid_request_error"}},
    )
