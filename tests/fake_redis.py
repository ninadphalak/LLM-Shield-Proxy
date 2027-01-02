"""An in-process stand-in for the parts of Redis the proxy uses, for tests.

One `FakeRedisServer` holds the data. `sync_client()` and `async_client()` return
clients with the redis-py call shapes the proxy uses (`decode_responses=True`), so a
`RedisVaultStore` can be given both. Every write is recorded in `writes` as
`(command, key, payload_characters)`, so a test can count writes and their size.

Only the commands the proxy calls are implemented. An unknown command raises
AttributeError, so a test notices when the code starts using a new one.

A command that raises a redis-py `ResponseError` inside a pipeline gets the message
redis-py gives it there, which quotes the command and its arguments.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional, Tuple

from redis import client as redis_client
from redis import exceptions as redis_exceptions


class FakeRedisServer:
    """The shared data behind every client of one fake server."""

    def __init__(self) -> None:
        self.strings: Dict[str, str] = {}
        self.hashes: Dict[str, Dict[str, str]] = {}
        self.ttls: Dict[str, int] = {}
        self.writes: List[Tuple[str, str, int]] = []
        self.lock = threading.RLock()

    # -- inspection helpers for tests ---------------------------------------------------

    def everything(self) -> str:
        """Every key and stored value as one string, for "does X appear anywhere" checks."""
        with self.lock:
            parts: List[str] = []
            for key, value in self.strings.items():
                parts.extend([key, value])
            for key, fields in self.hashes.items():
                parts.append(key)
                for field, value in fields.items():
                    parts.extend([field, value])
            return "\n".join(parts)

    def keys(self) -> List[str]:
        with self.lock:
            return sorted(set(self.strings) | set(self.hashes))

    def sync_client(self) -> "FakeSyncRedis":
        return FakeSyncRedis(self)

    def async_client(self) -> "FakeAsyncRedis":
        return FakeAsyncRedis(self)

    # -- commands -----------------------------------------------------------------------

    def _record(self, command: str, key: str, *values: Any) -> None:
        self.writes.append((command, key, sum(len(str(v)) for v in values)))

    def get(self, key: str) -> Optional[str]:
        with self.lock:
            if key in self.hashes:
                raise TypeError("WRONGTYPE Operation against a key holding the wrong kind of value")
            return self.strings.get(key)

    def mget(self, keys: List[str]) -> List[Optional[str]]:
        with self.lock:
            return [self.strings.get(key) for key in keys]

    def set(self, key: str, value: Any, nx: bool = False, ex: Optional[int] = None, xx: bool = False) -> Optional[bool]:
        with self.lock:
            exists = key in self.strings or key in self.hashes
            if (nx and exists) or (xx and not exists):
                return None
            self._record("set", key, value)
            self.strings[key] = str(value)
            if ex is not None:
                self.ttls[key] = int(ex)
            return True

    def setex(self, key: str, ttl: int, value: Any) -> bool:
        with self.lock:
            self._record("setex", key, value)
            self.strings[key] = str(value)
            self.ttls[key] = int(ttl)
            return True

    def expire(self, key: str, ttl: int) -> bool:
        with self.lock:
            if key in self.strings or key in self.hashes:
                self.ttls[key] = int(ttl)
                return True
            return False

    def ttl(self, key: str) -> int:
        with self.lock:
            if key not in self.strings and key not in self.hashes:
                return -2
            return self.ttls.get(key, -1)

    def exists(self, *keys: str) -> int:
        with self.lock:
            return sum(1 for k in keys if k in self.strings or k in self.hashes)

    def delete(self, *keys: str) -> int:
        with self.lock:
            removed = 0
            for key in keys:
                removed += int(self.strings.pop(key, None) is not None)
                removed += int(self.hashes.pop(key, None) is not None)
                self.ttls.pop(key, None)
            return removed

    def hgetall(self, key: str) -> Dict[str, str]:
        with self.lock:
            if key in self.strings:
                raise TypeError("WRONGTYPE Operation against a key holding the wrong kind of value")
            return dict(self.hashes.get(key, {}))

    def hget(self, key: str, field: str) -> Optional[str]:
        with self.lock:
            return self.hashes.get(key, {}).get(field)

    def hmget(self, key: str, fields: List[str]) -> List[Optional[str]]:
        with self.lock:
            return [self.hashes.get(key, {}).get(field) for field in fields]

    def hset(self, key: str, field: Any = None, value: Any = None, mapping: Optional[Dict[str, Any]] = None) -> int:
        with self.lock:
            given = dict(mapping or {}, **({} if field is None else {field: value}))
            fields = self.hashes.setdefault(key, {})
            new = sum(name not in fields for name in given)
            for name, content in given.items():
                self._record("hset", key, name, content)
                fields[name] = str(content)
            return new

    def hdel(self, key: str, *names: str) -> int:
        with self.lock:
            self._record("hdel", key, *names)
            fields = self.hashes.get(key, {})
            return sum(fields.pop(name, None) is not None for name in names)

    def hsetnx(self, key: str, field: str, value: Any) -> bool:
        with self.lock:
            if key in self.strings:
                raise TypeError("WRONGTYPE Operation against a key holding the wrong kind of value")
            fields = self.hashes.setdefault(key, {})
            if field in fields:
                return False
            self._record("hsetnx", key, field, value)
            fields[field] = str(value)
            return True

    def hincrby(self, key: str, field: str, amount: int = 1) -> int:
        with self.lock:
            self._record("hincrby", key, field)
            fields = self.hashes.setdefault(key, {})
            value = int(fields.get(field, "0")) + int(amount)
            fields[field] = str(value)
            return value

    def ping(self) -> bool:
        return True


class _SyncPipeline:
    def __init__(self, server: FakeRedisServer) -> None:
        self._server = server
        self._queued: List[Tuple[str, tuple, dict]] = []
        self._watched: Optional[Tuple[str, Dict[str, str]]] = None  # a hash, as it was at WATCH
        self._immediate = False

    def watch(self, key: str) -> None:
        self._watched, self._immediate = (key, self._server.hgetall(key)), True

    def multi(self) -> None:
        self._immediate = False

    def __getattr__(self, name: str) -> Any:
        command = getattr(self._server, name)  # AttributeError for an unknown command
        if self._immediate:
            return command

        def queue(*args: Any, **kwargs: Any) -> "_SyncPipeline":
            self._queued.append((name, args, kwargs))
            return self

        return queue

    def execute(self) -> List[Any]:
        queued, self._queued = self._queued, []
        watched, self._watched = self._watched, None
        results: List[Any] = []
        with self._server.lock:
            if watched and self._server.hgetall(watched[0]) != watched[1]:
                raise redis_exceptions.WatchError("Watched variable changed.")
            for name, args, kwargs in queued:
                try:
                    results.append(getattr(self._server, name)(*args, **kwargs))
                except redis_exceptions.ResponseError as error:
                    results.append(error)
        # What redis-py does with a server error inside a pipeline: every command runs,
        # then the first error is raised with its message rewritten to quote the failed
        # command and its arguments.
        for number, (result, (name, args, _)) in enumerate(zip(results, queued), start=1):
            if isinstance(result, redis_exceptions.ResponseError):
                redis_client.Pipeline.annotate_exception(None, result, number, (name.upper(), *args))  # type: ignore[arg-type]
                raise result
        return results

    def __enter__(self) -> "_SyncPipeline":
        return self

    def __exit__(self, *exc: Any) -> None:
        self._queued = []


class _AsyncPipeline(_SyncPipeline):
    async def execute(self) -> List[Any]:  # type: ignore[override]
        return _SyncPipeline.execute(self)

    async def __aenter__(self) -> "_AsyncPipeline":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        self._queued = []


class FakeSyncRedis:
    """redis.Redis(decode_responses=True) call shapes over a FakeRedisServer."""

    def __init__(self, server: FakeRedisServer) -> None:
        self.server = server

    def __getattr__(self, name: str) -> Any:
        return getattr(self.server, name)

    def pipeline(self, transaction: bool = True) -> _SyncPipeline:
        return _SyncPipeline(self.server)


class FakeAsyncRedis:
    """redis.asyncio.Redis(decode_responses=True) call shapes over a FakeRedisServer."""

    def __init__(self, server: FakeRedisServer) -> None:
        self.server = server

    def __getattr__(self, name: str) -> Any:
        command = getattr(self.server, name)

        async def call(*args: Any, **kwargs: Any) -> Any:
            return command(*args, **kwargs)

        return call

    def pipeline(self, transaction: bool = True) -> _AsyncPipeline:
        return _AsyncPipeline(self.server)
