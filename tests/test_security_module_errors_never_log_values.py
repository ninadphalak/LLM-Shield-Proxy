"""Security module warnings carry the error type, never the error text.

An exception message from Redis, httpx or a crypto backend can quote a key name, a
Vault URL or a secret path. The Vault client, the rate limiters and the FIPS self test
used to write that message to the log.
"""

from __future__ import annotations

import logging

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security import fips_kat, rate_limit
from llm_shield_proxy.security.vault_client import AsyncVaultSecretProvider

SECRET = "vk-secret-path-7e1d"


class _BrokenRedis:
    async def script_load(self, *_a, **_k):
        return "sha"

    async def evalsha(self, *_a, **_k):
        raise ConnectionError(f"Error while writing {SECRET} to socket")


def _redis_store():
    store = object.__new__(rate_limit.RedisVaultStore)
    store._async_client = _BrokenRedis()
    return store


@pytest.mark.asyncio
async def test_rate_limiter_redis_error_logs_type_only(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
    monkeypatch.setattr(rate_limit, "vault_store", _redis_store())
    assert await rate_limit.DistributedRateLimiter().acquire(SECRET) in (True, False)
    assert "degrading to in-memory bucket" in caplog.text
    assert "error_type=ConnectionError" in caplog.text
    assert SECRET not in caplog.text


@pytest.mark.asyncio
async def test_blast_radius_redis_error_logs_type_only(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", True)
    monkeypatch.setattr(rate_limit, "vault_store", _redis_store())
    await rate_limit.DistributedBlastRadiusLimiter().check_blast_radius(SECRET, 1)
    assert "degrading to in-memory limiter" in caplog.text
    assert "error_type=ConnectionError" in caplog.text
    assert SECRET not in caplog.text


@pytest.mark.asyncio
async def test_vault_fetch_error_logs_type_only(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(settings, "VAULT_ADDR", "https://vault.example")
    monkeypatch.setattr(settings, "VAULT_SECRET_PATH", "secret/data/x")
    provider = AsyncVaultSecretProvider()

    async def _boom():
        raise RuntimeError(f"bad token for https://vault.example/{SECRET}")

    monkeypatch.setattr(provider, "_authenticate", _boom)
    with pytest.raises(RuntimeError):
        await provider.fetch_secrets()
    assert "error_type=RuntimeError" in caplog.text
    assert SECRET not in caplog.text and "vault.example" not in caplog.text


def test_fips_self_test_exception_logs_type_only(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)

    def _boom():
        raise RuntimeError(f"backend said {SECRET}")

    monkeypatch.setattr(fips_kat, "test_sha256_kat", _boom)
    assert fips_kat.run_fips_kat_self_test() is False
    assert "error_type=RuntimeError" in caplog.text
    assert SECRET not in caplog.text
