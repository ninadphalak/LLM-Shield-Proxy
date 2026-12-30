"""POST /v1/guard/delete and `llm-shield-proxy delete-values`: the real values that the proxy stores for one
session, or for the turns of one Responses API conversation, are gone after the call. In memory and in Redis."""

from __future__ import annotations

import asyncio
import json
import logging

import httpx
import pytest

from llm_shield_proxy import cli
from llm_shield_proxy.api import guard_router, previous_turns
from llm_shield_proxy.api import main as proxy_main
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger
from tests.recipe_harness import CLIENT_KEY, StubHandler, running_proxy, running_stub
from tests.test_a_follow_up_turn_finds_its_values import ADA, BOB, KEY, store, talk  # noqa: F401  (fixtures)

OTHER_KEY = "client-key-two"
SESSION = "chat-0e6f"


@pytest.fixture
def delete(store, talk, monkeypatch):  # noqa: F811
    """delete(session, response_id, key=...) -> (status, answer)."""
    monkeypatch.setattr(guard_router, "vault_store", store)
    from fastapi.testclient import TestClient

    client = TestClient(proxy_main.app, raise_server_exceptions=False)

    def call(session=None, response_id=None, key=KEY, body=None, header="Authorization"):
        headers = {header: f"Bearer {key}" if header == "Authorization" else key} if key else {}
        if session:
            headers["X-Session-ID"] = session
        sent = body if body is not None else {} if response_id is None else {"response_id": response_id}
        answer = client.post("/v1/guard/delete", headers=headers, json=sent)
        return answer.status_code, answer.json()

    return call


@pytest.fixture
def audit(monkeypatch):
    """The audit records, as written."""
    lines = []
    monkeypatch.setattr(AuditLogger, "_enqueue_log", staticmethod(lambda _level, entry: lines.append(entry)))
    return lines


def _held(store) -> str:  # noqa: F811
    """Everything that is stored, as text."""
    if store.fake:
        return store.fake.everything()
    copies = previous_turns.memory_store._copies
    return json.dumps([vault.original_to_token for vault in store._sessions.values()]) + b"".join(copies.values()).decode()


def test_the_values_of_a_session_are_gone(talk, delete, store):  # noqa: F811
    in_session = {"headers": {"X-Session-ID": SESSION}}
    talk(f"mail {ADA}", **in_session)
    talk(f"mail {BOB}", headers={"X-Session-ID": "another-chat"})
    assert ADA in _held(store)

    assert delete(SESSION) == (200, {"session_deleted": True, "turns_deleted": 0})
    assert ADA not in _held(store) and BOB in _held(store)
    # The provider still repeats the stand-in of turn one. Nothing knows its value any more.
    text, _ = talk("who?", **in_session)
    assert ADA not in text
    assert delete("a-third-chat") == (200, {"session_deleted": False, "turns_deleted": 0})


def test_all_turns_up_to_the_named_reply_are_gone(talk, delete, store):  # noqa: F811
    talk(f"mail {ADA}")
    talk(f"and {BOB}", "resp_1")
    talk("thanks", "resp_2")
    talk("mail cy@acme-corp.com")  # another conversation

    assert delete(response_id="resp_3") == (200, {"session_deleted": False, "turns_deleted": 3})
    held = _held(store)
    assert ADA not in held and BOB not in held and "cy@acme-corp.com" in held
    assert delete(response_id="resp_3") == (200, {"session_deleted": False, "turns_deleted": 0})
    # The marker stays, so a request that names a deleted turn is refused and not answered with a made-up value.
    error, how = talk("who?", "resp_3")
    assert how == "refused" and error["code"] == "earlier_turn_expired"


def test_a_later_turn_and_another_branch_stay(talk, delete, store):  # noqa: F811
    """What the page says: name the last reply. A later turn has a copy of the values of its own."""
    talk(f"mail {ADA}")
    talk("a", "resp_1")
    talk("b", "resp_1")
    assert delete(response_id="resp_2")[1]["turns_deleted"] == 2
    text, _ = talk("who?", "resp_3")
    assert ADA in text
    assert delete(response_id="resp_4")[1]["turns_deleted"] == 2
    assert ADA not in _held(store)


def test_a_copy_of_an_earlier_version_ends_the_chain(talk, delete, store, monkeypatch):  # noqa: F811
    written = previous_turns._copy_of

    def as_before(vault, complete, earlier=None):
        state = json.loads(written(vault, complete, earlier))
        del state["earlier"]
        return json.dumps(state).encode()

    monkeypatch.setattr(previous_turns, "_copy_of", as_before)
    talk(f"mail {ADA}")
    talk("and?", "resp_1")
    assert delete(response_id="resp_2")[1]["turns_deleted"] == 1


@pytest.mark.parametrize("header", ["Authorization", "x-api-key", "x-goog-api-key"])
def test_a_key_deletes_only_what_it_stored(talk, delete, store, header):  # noqa: F811
    talk(f"mail {ADA}", headers={"X-Session-ID": SESSION})
    talk(f"mail {BOB}")
    nothing = {"session_deleted": False, "turns_deleted": 0}
    assert delete(SESSION, "resp_2", key=OTHER_KEY, header=header) == (200, nothing)
    assert ADA in _held(store) and BOB in _held(store)
    assert delete(SESSION, "resp_2", header=header) == (200, {"session_deleted": True, "turns_deleted": 1})
    assert ADA not in _held(store) and BOB not in _held(store)


@pytest.mark.parametrize("key", ["", "sk-not-one-of-them"])
def test_without_a_key_of_the_proxy_nothing_is_deleted(talk, delete, store, monkeypatch, key):  # noqa: F811
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    talk(f"mail {ADA}", headers={"X-Session-ID": SESSION})
    assert delete(SESSION, key=key)[0] == 401
    assert ADA in _held(store)


@pytest.mark.parametrize("key", ["", "any-key"])
def test_with_client_keys_turned_off(talk, delete, store, monkeypatch, key):  # noqa: F811
    monkeypatch.setattr(settings, "valid_virtual_keys_set", set())
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    talk(f"mail {ADA}", key=key, headers={"X-Session-ID": SESSION})
    assert ADA in _held(store)
    assert delete(SESSION, key=key)[1]["session_deleted"] is True
    assert ADA not in _held(store)


@pytest.mark.parametrize("body", [{}, {"response_id": 7}, {"response_id": ""}, {"response_id": ["resp_1"]}, []])
def test_a_request_that_names_nothing_is_refused(delete, body, audit):
    status, answer = delete(body=body)
    assert status == 400 and answer["error"]["type"] == "invalid_request_error"
    assert audit == []


def test_the_audit_record_says_what_was_deleted_and_no_value(talk, delete, audit):  # noqa: F811
    raw = f"chat of {ADA}"
    talk(f"mail {ADA}", headers={"X-Session-ID": raw})
    talk(f"mail {BOB}")
    audit.clear()
    delete(raw, "resp_2")
    [record] = audit
    assert record["event"] == "STORED_VALUES_DELETED"
    assert (record["session_deleted"], record["turns_deleted"], record["path"]) == (True, 1, "v1/guard/delete")
    assert record["virtual_key_id"] and record["request_id"] != "n/a"
    written = json.dumps(record)
    assert ADA not in written and BOB not in written and "resp_2" not in written and KEY not in written


def test_an_audit_record_that_cannot_be_written_is_said(talk, delete, store, monkeypatch):  # noqa: F811
    talk(f"mail {ADA}", headers={"X-Session-ID": SESSION})

    def full(*_args):
        raise OSError("no space for " + ADA)

    monkeypatch.setattr(AuditLogger, "_enqueue_log", staticmethod(full))
    status, answer = delete(SESSION)
    assert status == 500 and answer["error"]["type"] == "audit_error" and "were deleted" in answer["error"]["message"]
    assert ADA not in json.dumps(answer) and ADA not in _held(store)


def test_a_store_that_fails_is_a_503(talk, delete, store, audit, caplog, monkeypatch):  # noqa: F811
    if not store.fake:
        pytest.skip("a store in memory does not fail")
    import redis

    async def fails(*_args, **_kwargs):
        raise redis.exceptions.ConnectionError(f"DEL {SESSION}")

    monkeypatch.setattr(store, "clear_session_async", fails)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    with caplog.at_level(logging.ERROR):
        status, answer = delete(SESSION)
    assert status == 503 and answer["error"]["type"] == "session_store_unavailable"
    assert SESSION not in caplog.text and audit == []


@pytest.mark.parametrize("fault", ["fails", "hangs"])
@pytest.mark.parametrize("step", ["_read", "_take"])
def test_a_store_that_stops_midway_is_a_503_and_asking_again_deletes_the_rest(
    talk, delete, store, audit, monkeypatch, step, fault  # noqa: F811
):
    if not store.fake:
        pytest.skip("a store in memory does not fail")
    talk(f"mail {ADA}")
    talk(f"and {BOB}", "resp_1")
    talk("thanks", "resp_2")
    monkeypatch.setattr(previous_turns, "_STORE_WAIT_SECONDS", 0.05)
    as_it_is, calls = getattr(previous_turns.Turn, step), []

    async def second_call(self, name):
        calls.append(name)
        if len(calls) != 2:
            return await as_it_is(self, name)
        if fault == "fails":
            raise ConnectionError("redis")
        await asyncio.sleep(60)

    monkeypatch.setattr(previous_turns.Turn, step, second_call)
    audit.clear()
    status, answer = delete(response_id="resp_3")
    assert status == 503 and answer["error"]["type"] == "session_store_unavailable" and audit == []
    assert delete(response_id="resp_3")[0] == 503 and len(calls) == 2  # the store is not asked during the pause

    monkeypatch.setattr(previous_turns, "_paused_until", 0.0)
    left = 3 if step == "_read" else 2
    assert delete(response_id="resp_3") == (200, {"session_deleted": False, "turns_deleted": left})
    held = _held(store)
    assert ADA not in held and BOB not in held


class Echo(StubHandler):
    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        message = {"role": "assistant", "content": body["messages"][-1]["content"]}
        self._json({"id": "1", "object": "chat.completion", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})


def test_the_command_on_a_running_proxy(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")  # the command does not go through it
    with running_stub(Echo) as stub, running_proxy(stub.url, tmp_path) as url:

        def restored() -> bool:
            headers = {"Authorization": f"Bearer {CLIENT_KEY}", "X-Session-ID": SESSION}
            with httpx.Client(trust_env=False, headers=headers, timeout=30) as client:
                body = {"model": "m", "messages": [{"role": "user", "content": f"mail {ADA}"}]}
                return ADA in client.post(f"{url}/v1/chat/completions", json=body).text

        command = ["delete-values", "--url", url + "/", "--session-id", SESSION]
        assert restored()
        assert cli.operator_main(command) == 2  # no key
        said = capsys.readouterr()
        assert "HTTP 401" in said.err and "LLM_SHIELD_PROXY_API_KEY" in said.err

        monkeypatch.setenv("SHIELD_KEY", CLIENT_KEY)
        command += ["--key-env", "SHIELD_KEY"]
        assert cli.operator_main(command) == 0
        assert capsys.readouterr().out == "Session: deleted.\n"
        assert cli.operator_main(command + ["--json"]) == 1
        assert json.loads(capsys.readouterr().out) == {"session_deleted": False, "turns_deleted": 0}
        assert cli.operator_main(["delete-values", "--url", url + "/v1", "--session-id", SESSION, "--key-env", "SHIELD_KEY"]) == 2
        assert "HTTP 404" in capsys.readouterr().err
    assert cli.operator_main(command) == 2
    said = capsys.readouterr()
    assert "No usable answer" in said.err and CLIENT_KEY not in said.err and SESSION not in said.err


def test_the_command_needs_an_id(capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.operator_main(["delete-values"])
    assert stopped.value.code == 2 and "--session-id" in capsys.readouterr().err
