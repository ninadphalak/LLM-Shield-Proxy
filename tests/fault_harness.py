"""Fault injection at the HTTP boundary, for the reliability tests.

Three pieces, all on 127.0.0.1 and nothing else:

* ``StubProvider``: a raw HTTP/1.1 server whose behaviour each test writes as a small
  coroutine. It can answer, stall before or after the headers, reset the connection,
  send garbage, or stream for ever. It records every request body it received and
  whether the proxy closed the connection.
* ``FakeRedis``: a small RESP server holding a dict, with switches to make it slow,
  drop connections, or stop listening.
* ``ProxyServer``: the real proxy app under uvicorn, on its own thread and event loop,
  so a test can disconnect mid-stream and then inspect the proxy's own tasks.

No outside network is used.
"""

from __future__ import annotations

import asyncio
import json
import re
import socket
import struct
import threading
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

import uvicorn


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_port(port: int, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"nothing listening on port {port}")


async def _close_server(server: asyncio.Server) -> None:
    """Closes a server on its own loop.

    `asyncio.Server.close()` is not thread-safe. Called from the test thread while the
    loop thread drops the last connection, both threads can run the server's wake-up
    step, and the second one fails with "TypeError: 'NoneType' object is not iterable".
    """
    server.close()


class _LoopThread:
    """An event loop on a daemon thread, for servers the test talks to over sockets."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self._thread.start()

    def run(self, coro: Awaitable[Any], timeout: float = 30.0) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)  # type: ignore[arg-type]

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=10)


# ---------------------------------------------------------------------------------------
# Stub provider
# ---------------------------------------------------------------------------------------


class StubConnection:
    """One accepted connection, handed to the behaviour coroutine."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, request: Dict[str, Any]):
        self.reader = reader
        self.writer = writer
        self.request = request

    @property
    def json(self) -> Any:
        try:
            return json.loads(self.request["body"])
        except ValueError:
            return None

    async def head(self, status: int = 200, headers: Optional[Dict[str, str]] = None) -> None:
        lines = [f"HTTP/1.1 {status} X"]
        merged = {"connection": "close"}
        merged.update(headers or {})
        lines += [f"{k}: {v}" for k, v in merged.items()]
        self.writer.write(("\r\n".join(lines) + "\r\n\r\n").encode())
        await self.writer.drain()

    async def send(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def chunk(self, data: bytes) -> None:
        """One chunk of a chunked body."""
        await self.send(f"{len(data):x}\r\n".encode() + data + b"\r\n")

    async def end_chunks(self) -> None:
        await self.send(b"0\r\n\r\n")

    async def json_reply(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload).encode()
        await self.head(status, {"content-type": "application/json", "content-length": str(len(body))})
        await self.send(body)

    async def sse_head(self) -> None:
        await self.head(200, {"content-type": "text/event-stream", "transfer-encoding": "chunked"})

    def reset(self) -> None:
        """Close with RST, not FIN."""
        sock = self.writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.writer.transport.abort()


Behaviour = Callable[[StubConnection], Awaitable[None]]


def chat_chunk(text: str, index: int = 0) -> bytes:
    payload = {
        "id": "chatcmpl-stub",
        "object": "chat.completion.chunk",
        "created": 1,
        "model": "stub",
        "choices": [{"index": index, "delta": {"content": text}, "finish_reason": None}],
    }
    return f"data: {json.dumps(payload)}\n\n".encode()


def chat_reply(text: str) -> Dict[str, Any]:
    return {
        "id": "chatcmpl-stub",
        "object": "chat.completion",
        "created": 1,
        "model": "stub",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
    }


class StubProvider:
    """A localhost provider with one programmable behaviour per test."""

    def __init__(self) -> None:
        self._loop = _LoopThread()
        self.port = free_port()
        self.behaviour: Optional[Behaviour] = None
        self.requests: List[Dict[str, Any]] = []
        self.open_connections = 0
        # One entry per connection accepted since the last reset(): True while it is open.
        self.connections: List[Dict[str, bool]] = []
        self._server = self._loop.run(asyncio.start_server(self._handle, "127.0.0.1", self.port))

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def reset(self, behaviour: Behaviour) -> None:
        self.behaviour = behaviour
        self.requests.clear()
        self.connections = []

    def all_closed(self) -> bool:
        """Every connection accepted since the last reset() is closed."""
        return not any(c["open"] for c in self.connections)

    def all_received(self) -> str:
        return "\n".join(r["body"].decode("utf-8", "replace") for r in self.requests)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.open_connections += 1
        record = {"open": True}
        self.connections.append(record)
        try:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except (asyncio.IncompleteReadError, ConnectionError):
                return
            lines = head.decode("latin-1").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            body = b""
            if "content-length" in headers:
                body = await reader.readexactly(int(headers["content-length"]))
            request = {"method": method, "path": path, "headers": headers, "body": body}
            self.requests.append(request)
            behaviour = self.behaviour
            if behaviour is None:
                return
            # The proxy sends nothing more after its request, so end-of-file here means it
            # closed the connection: the behaviour is stopped and the connection counted
            # closed at once, even while the behaviour is sleeping.
            acting = asyncio.ensure_future(behaviour(StubConnection(reader, writer, request)))
            watching = asyncio.ensure_future(self._until_eof(reader))
            done, _ = await asyncio.wait({acting, watching}, return_when=asyncio.FIRST_COMPLETED)
            for task in (acting, watching):
                if task not in done:
                    task.cancel()
            await asyncio.gather(acting, watching, return_exceptions=True)
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            self.open_connections -= 1
            record["open"] = False
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    async def _until_eof(reader: asyncio.StreamReader) -> None:
        try:
            while await reader.read(65536):
                pass
        except (ConnectionError, OSError):
            pass

    def close(self) -> None:
        self._loop.run(_close_server(self._server))
        self._loop.stop()


class StalledTLSServer:
    """Accepts TCP and reads the TLS ClientHello without answering it.

    `send_garbage()` then sends bytes that are not TLS: a handshake still in progress
    fails on them and its socket is closed, while a socket that nobody reads any more
    stays open. `connections` records, per connection, whether the proxy has sent its
    first bytes (the ClientHello) and whether it has closed the connection.
    """

    def __init__(self) -> None:
        self._loop = _LoopThread()
        self.port = free_port()
        self.connections: List[Dict[str, bool]] = []
        self._writers: List[asyncio.StreamWriter] = []
        self._server = self._loop.run(asyncio.start_server(self._handle, "127.0.0.1", self.port))

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def all_closed(self) -> bool:
        return not any(c["open"] for c in self.connections)

    def handshake_started(self) -> bool:
        return any(c["hello"] for c in self.connections)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        record = {"open": True, "hello": False}
        self.connections.append(record)
        self._writers.append(writer)
        try:
            while await reader.read(65536):
                record["hello"] = True
        except (ConnectionError, OSError):
            pass
        finally:
            record["open"] = False
            writer.close()

    def send_garbage(self) -> None:
        async def send() -> None:
            for writer in self._writers:
                if not writer.is_closing():
                    writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")

        self._loop.run(send())

    def close(self) -> None:
        async def shutdown() -> None:
            for writer in self._writers:
                writer.close()
            await _close_server(self._server)

        self._loop.run(shutdown())
        self._loop.stop()


# ---------------------------------------------------------------------------------------
# Fake Redis
# ---------------------------------------------------------------------------------------


class FakeRedis:
    """A RESP server over a dict. `delay` slows every reply; `drop` closes every connection.

    Covers the commands the vault and the health probe send (strings, hashes, TTLs,
    WATCH/MULTI/EXEC). A command on a key of the wrong type answers WRONGTYPE, as Redis
    does. An unknown command answers +OK, so a client that sends a setup command still
    works. `fail_commands` makes chosen commands fail. `HELLO 3` switches the connection
    to RESP3, as Redis 6 and later do: redis-py 8 asks for it on every new connection
    and fails when the server refuses. Under RESP3 a hash comes back as a map.
    """

    def __init__(self) -> None:
        self._loop = _LoopThread()
        self.port = free_port()
        self.data: Dict[str, Any] = {}
        self.delay = 0.0
        self.drop = False
        # Command name -> the error line to answer it with (for example a READONLY or OOM
        # error), or None to cut the connection when that command arrives.
        self.fail_commands: Dict[str, Optional[str]] = {}
        self.commands: List[Tuple[str, ...]] = []
        self._writers: set = set()
        self._server: Optional[asyncio.base_events.Server] = None
        self.start()

    @property
    def url(self) -> str:
        return f"redis://127.0.0.1:{self.port}/0"

    def start(self) -> None:
        self._server = self._loop.run(asyncio.start_server(self._handle, "127.0.0.1", self.port))

    def stop_listening(self) -> None:
        """Redis is down: no listener, and open connections are cut."""
        assert self._server is not None
        self.drop = True

        async def cut() -> None:
            assert self._server is not None
            self._server.close()
            for writer in list(self._writers):
                writer.close()

        self._loop.run(cut())

    def close(self) -> None:
        self.drop = True

        async def shutdown() -> None:
            if self._server is not None:
                self._server.close()
            for writer in list(self._writers):
                writer.close()
            await asyncio.sleep(0.05)

        self._loop.run(shutdown())
        self._loop.stop()

    # The null reply of the connection being answered: RESP3 has its own type for it.
    _nil = b"$-1\r\n"

    def _bulk(self, value: Optional[str]) -> bytes:
        if value is None:
            return self._nil
        raw = value.encode()
        return b"$%d\r\n%s\r\n" % (len(raw), raw)

    _WRONGTYPE = b"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"
    _STRING_COMMANDS = ("GET",)
    _HASH_COMMANDS = ("HSET", "HSETNX", "HGET", "HMGET", "HGETALL", "HINCRBY", "HDEL")

    def _reply(self, args: List[str], resp3: bool = False) -> bytes:
        # Safe as an attribute: every connection is answered on the one loop thread, and
        # nothing here awaits.
        self._nil = b"_\r\n" if resp3 else b"$-1\r\n"
        cmd = args[0].upper()
        self.commands.append(tuple(args))
        d = self.data
        if cmd == "PING":
            return b"+PONG\r\n"
        if cmd in self._STRING_COMMANDS and isinstance(d.get(args[1]), dict):
            return self._WRONGTYPE
        if cmd in self._HASH_COMMANDS and isinstance(d.get(args[1]), str):
            return self._WRONGTYPE
        if cmd == "TYPE":
            v = d.get(args[1])
            return b"+none\r\n" if v is None else (b"+hash\r\n" if isinstance(v, dict) else b"+string\r\n")
        if cmd == "HMGET":
            h = d.get(args[1], {})
            out = b"*%d\r\n" % (len(args) - 2)
            for name in args[2:]:
                out += self._bulk(h.get(name))
            return out
        if cmd == "HDEL":
            h = d.get(args[1], {})
            return b":%d\r\n" % sum(1 for name in args[2:] if h.pop(name, None) is not None)
        if cmd == "GET":
            v = d.get(args[1])
            return self._bulk(v if isinstance(v, str) else None)
        if cmd == "MGET":
            values = [d.get(name) for name in args[1:]]
            return b"*%d\r\n" % len(values) + b"".join(self._bulk(v if isinstance(v, str) else None) for v in values)
        if cmd in ("SET",):
            d[args[1]] = args[2]
            return b"+OK\r\n"
        if cmd == "SETEX":
            d[args[1]] = args[3]
            return b"+OK\r\n"
        if cmd in ("SETNX",):
            if args[1] in d:
                return b":0\r\n"
            d[args[1]] = args[2]
            return b":1\r\n"
        if cmd in ("EXPIRE", "PEXPIRE"):
            return b":1\r\n" if args[1] in d else b":0\r\n"
        if cmd == "TTL":
            return b":100\r\n" if args[1] in d else b":-2\r\n"
        if cmd == "DEL":
            n = sum(1 for k in args[1:] if d.pop(k, None) is not None)
            return b":%d\r\n" % n
        if cmd == "EXISTS":
            return b":%d\r\n" % sum(1 for k in args[1:] if k in d)
        if cmd in ("HSET", "HSETNX"):
            h = d.setdefault(args[1], {})
            if cmd == "HSETNX":
                if args[2] in h:
                    return b":0\r\n"
                h[args[2]] = args[3]
                return b":1\r\n"
            added = 0
            for i in range(2, len(args) - 1, 2):
                added += args[i] not in h
                h[args[i]] = args[i + 1]
            return b":%d\r\n" % added
        if cmd == "HGET":
            h = d.get(args[1], {})
            return self._bulk(h.get(args[2]) if isinstance(h, dict) else None)
        if cmd == "HGETALL":
            h = d.get(args[1], {})
            if not isinstance(h, dict):
                h = {}
            out = b"%%%d\r\n" % len(h) if resp3 else b"*%d\r\n" % (2 * len(h))
            for k, v in h.items():
                out += self._bulk(k) + self._bulk(v)
            return out
        if cmd == "HINCRBY":
            h = d.setdefault(args[1], {})
            current = h.get(args[2], "0")
            if not re.fullmatch(r"0|-?[1-9][0-9]*", current):
                return b"-ERR hash value is not an integer\r\n"
            h[args[2]] = str(int(current) + int(args[3]))
            return b":%s\r\n" % h[args[2]].encode()
        if cmd == "INCR":
            d[args[1]] = str(int(d.get(args[1], "0")) + 1)
            return b":%s\r\n" % d[args[1]].encode()
        return b"+OK\r\n"

    def _hello(self, args: List[str]) -> Tuple[bytes, bool]:
        """The reply to HELLO, and whether the connection now speaks RESP3."""
        version = args[1] if len(args) > 1 else "2"
        if version not in ("2", "3"):
            return b"-NOPROTO unsupported protocol version\r\n", False
        resp3 = version == "3"
        fields = (("server", "redis"), ("version", "7.4.0"), ("mode", "standalone"))
        body = b"".join(self._bulk(name) + self._bulk(value) for name, value in fields)
        body += self._bulk("proto") + b":%s\r\n" % version.encode()
        head = b"%%%d\r\n" % (len(fields) + 1) if resp3 else b"*%d\r\n" % (2 * (len(fields) + 1))
        return head + body, resp3

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._writers.add(writer)
        # Commands queued between MULTI and EXEC on this connection.
        queued: Optional[List[Any]] = None
        resp3 = False
        try:
            while True:
                if self.drop:
                    return
                line = await reader.readline()
                if not line:
                    return
                if not line.startswith(b"*"):
                    continue
                count = int(line[1:].strip())
                args: List[str] = []
                for _ in range(count):
                    size = int((await reader.readline())[1:].strip())
                    args.append((await reader.readexactly(size + 2))[:-2].decode())
                if self.delay:
                    await asyncio.sleep(self.delay)
                if self.drop:
                    return
                cmd = args[0].upper()
                if cmd in self.fail_commands:
                    error = self.fail_commands[cmd]
                    if error is None:
                        return
                    reply = b"-" + error.encode() + b"\r\n"
                    if queued is not None:
                        queued.append(reply)
                        reply = b"+QUEUED\r\n"
                elif cmd == "HELLO":
                    reply, resp3 = self._hello(args)
                elif cmd in ("WATCH", "UNWATCH"):
                    reply = b"+OK\r\n"
                elif cmd == "MULTI":
                    queued = []
                    reply = b"+OK\r\n"
                elif cmd == "DISCARD":
                    queued = None
                    reply = b"+OK\r\n"
                elif cmd == "EXEC":
                    results = [q if isinstance(q, bytes) else self._reply(q, resp3) for q in queued or []]
                    queued = None
                    reply = b"*%d\r\n" % len(results) + b"".join(results)
                elif queued is not None:
                    queued.append(args)
                    reply = b"+QUEUED\r\n"
                else:
                    reply = self._reply(args, resp3)
                writer.write(reply)
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError, ValueError):
            pass
        finally:
            self._writers.discard(writer)
            writer.close()


# ---------------------------------------------------------------------------------------
# The proxy under uvicorn
# ---------------------------------------------------------------------------------------


class ProxyServer:
    """The proxy app under uvicorn on its own thread, with its event loop reachable."""

    def __init__(self, app: Any, **config: Any) -> None:
        self.port = free_port()
        self.loop = asyncio.new_event_loop()
        self.config = uvicorn.Config(
            app, host="127.0.0.1", port=self.port, log_level="warning", loop="asyncio", **config
        )
        self.server = uvicorn.Server(self.config)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        wait_for_port(self.port, timeout=60.0)

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_until_complete(self.server.serve())

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def tasks(self) -> int:
        """Tasks alive on the proxy's loop, other than uvicorn's own server task."""

        async def count() -> int:
            return len([t for t in asyncio.all_tasks() if not t.done()]) - 1

        return asyncio.run_coroutine_threadsafe(count(), self.loop).result(10)

    def stop(self) -> None:
        self.server.should_exit = True
        self._thread.join(timeout=30)


def wait_until(predicate: Callable[[], bool], timeout: float = 10.0, step: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return predicate()


def sse_events(text: str) -> List[Any]:
    """The JSON bodies of the `data:` lines of an SSE reply; [DONE] as the string."""
    events: List[Any] = []
    for line in text.splitlines():
        if line.startswith("data:"):
            body = line[5:].strip()
            if body == "[DONE]":
                events.append("[DONE]")
                continue
            try:
                events.append(json.loads(body))
            except ValueError:
                events.append(body)
    return events
