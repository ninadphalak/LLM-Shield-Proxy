"""Kubernetes Mutating Admission Webhook.

Injects the LLM-Shield Proxy as a sidecar into Pods labeled with
llm-shield.io/inject: "true" using standard JSON Patch (RFC 6902).
The route runs inside the FastAPI process and adds normal request-processing overhead.
"""

import base64
import json
import logging
import re
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Security
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security.credentials import secrets_equal

logger = logging.getLogger(__name__)

webhook_router = APIRouter(prefix="/v1/k8s", tags=["Kubernetes Webhook"])
security = HTTPBearer(auto_error=False)

async def verify_webhook_token(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Security(security),
):
    if settings.K8S_WEBHOOK_AUTH_TOKEN:
        token = None
        if credentials:
            token = credentials.credentials
        elif "x-webhook-token" in request.headers:
            token = request.headers["x-webhook-token"]

        # Constant-time comparison prevents timing-based brute-force of the webhook token
        # Constant time, on bytes (a non-ASCII str made compare_digest raise: a 500).
        if not secrets_equal(token, settings.K8S_WEBHOOK_AUTH_TOKEN):
            raise HTTPException(status_code=401, detail="Invalid or missing webhook token")
    return True


# A Kubernetes object name (RFC 1123 subdomain). Anything else in the annotation is ignored
# rather than copied into the patch.
_SECRET_NAME = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?")
KEYS_SECRET_ANNOTATION = "llm-shield.io/keys-secret"  # nosec B105 - an annotation name, not a secret


def _keys_secret_for(annotations: Dict[str, Any]) -> Optional[str]:
    """The Secret the sidecar loads its keys from: the pod's annotation, else the setting."""
    name = annotations.get(KEYS_SECRET_ANNOTATION) or settings.K8S_SIDECAR_SECRET_NAME
    if isinstance(name, str) and _SECRET_NAME.fullmatch(name):
        return name
    return None


def _build_sidecar_patch(keys_secret: Optional[str] = None) -> list[Dict[str, Any]]:
    container: Dict[str, Any] = {
        "name": "llm-shield-proxy",
        "image": settings.K8S_SIDECAR_IMAGE,
        "ports": [{"containerPort": 8000}],
        "env": [
            {"name": "SHIELD_FAILURE_MODE", "value": "FAIL_CLOSED"},
            {"name": "ENABLE_TIER3_ONNX_NER", "value": "false"},
        ],
        # Resident memory is about 75-100 MiB idle; a 60Mi limit had the sidecar
        # killed for memory before it served a request.
        "resources": {
            "limits": {"memory": "256Mi", "cpu": "500m"},
            "requests": {"memory": "128Mi", "cpu": "100m"}
        },
        # The same probes the Helm deployment uses. Without them the pod was Ready while
        # the sidecar was still starting, and the app's first requests to 127.0.0.1:8000
        # were refused for a few seconds (seen in a kind cluster, 2026-10-05).
        "readinessProbe": {
            "httpGet": {"path": "/readyz", "port": 8000},
            "initialDelaySeconds": 2,
            "periodSeconds": 5,
        },
        "livenessProbe": {
            "httpGet": {"path": "/livez", "port": 8000},
            "initialDelaySeconds": 15,
            "periodSeconds": 10,
        },
    }
    # Without keys the sidecar answers every request with a 401.
    if keys_secret:
        container["envFrom"] = [{"secretRef": {"name": keys_secret}}]
    return [{"op": "add", "path": "/spec/containers/-", "value": container}]

# Largest AdmissionReview read. The Kubernetes API server refuses request bodies over
# 3 MiB, and a review holds at most the object and its old version, so a real review is
# far below this. Not MAX_PAYLOAD_SIZE_BYTES: lowering that for prompts must not make
# the webhook refuse large pods.
_MAX_ADMISSION_REVIEW_BYTES = 16 * 1024 * 1024


@webhook_router.post("/mutate", dependencies=[Depends(verify_webhook_token)])
async def mutate_webhook(request: Request) -> JSONResponse:
    # The body is read like every other request body: 5 s per piece and
    # REQUEST_BODY_TIMEOUT_SECONDS for the whole (HTTP 408), and a size limit (HTTP 413).
    from llm_shield_proxy.api.main import read_body_with_limit

    try:
        raw = await read_body_with_limit(request, _MAX_ADMISSION_REVIEW_BYTES)
    except ValueError:
        return JSONResponse(status_code=413, content={"error": "Payload Too Large"})
    try:
        admission_review = json.loads(raw)
        req = admission_review.get("request", {})
        uid = req.get("uid")
        obj = req.get("object", {})

        metadata = obj.get("metadata", {})
        labels = metadata.get("labels", {})
        containers = obj.get("spec", {}).get("containers", [])

        if labels.get("llm-shield.io/inject") == "true":
            # Avoid returning an invalid duplicate-name patch. This does not
            # validate that an existing same-name container has the desired image.
            if any(container.get("name") == "llm-shield-proxy" for container in containers):
                return JSONResponse({
                    "apiVersion": "admission.k8s.io/v1",
                    "kind": "AdmissionReview",
                    "response": {
                        "uid": uid,
                        "allowed": True
                    }
                })

            keys_secret = _keys_secret_for(metadata.get("annotations") or {})
            if keys_secret is None:
                logger.warning(
                    "Injected sidecar has no keys Secret; it will reject every request. Set "
                    "K8S_SIDECAR_SECRET_NAME or the pod annotation llm-shield.io/keys-secret."
                )
            patch = _build_sidecar_patch(keys_secret)
            patch_b64 = base64.b64encode(json.dumps(patch).encode("utf-8")).decode("utf-8")

            return JSONResponse({
                "apiVersion": "admission.k8s.io/v1",
                "kind": "AdmissionReview",
                "response": {
                    "uid": uid,
                    "allowed": True,
                    "patchType": "JSONPatch",
                    "patch": patch_b64
                }
            })

        return JSONResponse({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "response": {
                "uid": uid,
                "allowed": True
            }
        })
    except Exception:
        return JSONResponse(status_code=500, content={"error": "Internal Server Error"})
