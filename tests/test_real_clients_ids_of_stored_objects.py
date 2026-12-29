"""Real SDKs through a running proxy, under each SHIELD_PROFILE: the ids of stored objects.

The client sends such an id on its next request, so one changed character is an object it cannot use. The
stand-in provider makes a new random id, as long as a real one, for every reply. The detectors take only
some of them for a key, so each case runs ROUNDS times. The rest of the reply is still scanned: an
address in a search result is replaced under `strict` only.

The SDKs are installed in the `container-tests` job of ci.yml, which sets SHIELD_REQUIRE_SDKS=1: a
missing SDK then fails the run. Everywhere else it is a skip.
"""

from __future__ import annotations

import importlib
import json
import os
import random
import string
from typing import Any, Iterator

import pytest

from tests.recipe_harness import CLIENT_KEY, MODEL, StubHandler, running_proxy, running_stub

ROUNDS = 40
SEED = os.environ.get("REAL_CLIENTS_SEED") or str(random.SystemRandom().randrange(10**9))
LETTERS = string.ascii_letters + string.digits
ADDRESS = "marta.kowalczyk@example.org"
TIMES = {"createTime": "2026-12-01T10:00:00Z", "updateTime": "2026-12-01T10:00:00Z", "expireTime": "2026-12-01T11:00:00Z"}


def _sdk(name: str) -> Any:
    try:
        return importlib.import_module(name)
    except ImportError:
        if os.environ.get("SHIELD_REQUIRE_SDKS") == "1":
            raise
        pytest.skip(f"{name} is not installed")


class Provider(StubHandler):
    rng: random.Random
    made: list[str] = []  # the ids of the last reply, in order

    def _new(self, prefix: str, length: int, letters: str = LETTERS) -> str:
        self.made.append(prefix + "".join(self.rng.choices(letters, k=length)))
        return self.made[-1]

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        self.made.clear()
        if path.endswith("/cachedContents"):  # v1 or v1beta, as the SDK's version chooses
            name = self._new("cachedContents/", 40, string.ascii_lowercase + string.digits)
            self._json({"name": name, "model": f"models/{MODEL}", **TIMES, "usageMetadata": {"totalTokenCount": 4096}})
        elif path.startswith("/v1/vector_stores/vs_1/search"):
            found = [
                {"file_id": self._new("file-", 22), "filename": "notes.txt", "score": 0.9, "attributes": {"author": "ops"},
                 "content": [{"type": "text", "text": f"Write to {ADDRESS} about it."}]}
                for _ in range(2)
            ]  # fmt: skip
            page = {"object": "vector_store.search_results.page", "search_query": ["notes"], "data": found}
            self._json({**page, "has_more": False, "next_page": None})
        elif path.endswith("/realtime/client_secrets"):
            self._json({"value": self._new("ek_", 40), "expires_at": 1, "session": {"type": "realtime", "object": "realtime.session"}})
        else:
            self._json({"error": {"message": f"the stub has no {path}"}}, 404)

    def do_GET(self) -> None:
        path, cache = self.path.split("?")[0], self.made[-1] if self.made else ""
        if "/cachedContents/" in path:
            known = path.endswith(f"/{cache}")
            self._json({"name": cache, **TIMES} if known else {"error": {"code": 404, "message": "no such cache"}}, 200 if known else 404)
            return
        if path.endswith("/results"):  # the SDK takes the address out of the batch
            message = {"id": "msg_1", "type": "message", "role": "assistant", "model": MODEL, "content": [], "usage": {"input_tokens": 1, "output_tokens": 1}}
            found = {"custom_id": "mail-0", "result": {"type": "succeeded", "message": message}}
            self._json(found if f"{self.server.url}{path}" == self.made[-1] else {}, 200)
            return
        self.made.clear()
        if path.startswith("/v1/messages/batches/"):
            batch = self._new("msgbatch_01", 22)
            self.made.append(f"{self.server.url}/v1/messages/batches/{batch}/results")
            counts = {"processing": 0, "succeeded": 1, "errored": 0, "canceled": 0, "expired": 0}
            self._json({"id": batch, "type": "message_batch", "processing_status": "ended", "request_counts": counts, "results_url": self.made[-1],
                        "created_at": "2026-12-01T10:00:00Z", "expires_at": "2026-12-02T10:00:00Z"})  # fmt: skip
            return
        files = [self._new("file-", 22) for _ in range(3)]
        self._json({
            "id": "ftjob-1", "object": "fine_tuning.job", "created_at": 1, "finished_at": 2, "model": MODEL, "seed": 1, "error": None,
            "fine_tuned_model": None, "status": "succeeded", "hyperparameters": {"n_epochs": 3}, "trained_tokens": 5, "integrations": [],
            "training_file": files[0], "validation_file": files[1], "result_files": files[2:], "metadata": {"contact": ADDRESS},
            "organization_id": self._new("org-", 24),
        })  # fmt: skip


@pytest.fixture(scope="module", params=["balanced", "strict", "permissive"])
def shield(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[str, str]]:
    """(profile, the root URL of a proxy that runs with it)."""
    print(f"REAL_CLIENTS_SEED={SEED}")
    Provider.rng = random.Random(f"{SEED} {request.param}")
    with running_stub(Provider) as stub:
        with running_proxy(stub.url, tmp_path_factory.mktemp(request.param), SHIELD_PROFILE=request.param) as url:
            yield request.param, url


def _openai(url: str) -> Any:
    return _sdk("openai").OpenAI(base_url=f"{url}/v1", api_key=CLIENT_KEY, max_retries=0, timeout=30)


def _changed(sent: list[str], got: list[Any]) -> bool:
    assert len(sent) == len(got)
    return sent != got


def _assert_none(changed: list[bool]) -> None:
    assert not sum(changed), f"{sum(changed)} of {len(changed)} replies came back with another id (seed {SEED})"


def test_a_new_gemini_cache_can_be_used(shield):
    client = _sdk("google.genai").Client(api_key=CLIENT_KEY, http_options={"base_url": shield[1]})
    changed = []
    for _ in range(ROUNDS):
        cache = client.caches.create(model=MODEL, config={"contents": "a long text", "ttl": "3600s"})
        changed.append(_changed(Provider.made, [cache.name]))
        if not changed[-1]:
            assert client.caches.get(name=cache.name).name == cache.name
    _assert_none(changed)


def test_the_files_of_a_vector_store_search(shield):
    profile, url = shield
    changed = []
    for _ in range(ROUNDS):
        found = list(_openai(url).vector_stores.search("vs_1", query="notes"))
        changed.append(_changed(Provider.made, [one.file_id for one in found]))
        assert (ADDRESS in json.dumps([one.model_dump() for one in found])) is (profile != "strict")
    _assert_none(changed)


def test_the_ids_of_a_fine_tuning_job(shield):
    profile, url = shield
    changed = []
    for _ in range(ROUNDS):
        job = _openai(url).fine_tuning.jobs.retrieve("ftjob-1")
        changed.append(_changed(Provider.made, [job.training_file, job.validation_file, *job.result_files, job.organization_id]))
        assert (job.metadata["contact"] == ADDRESS) is (profile != "strict")
    _assert_none(changed)


def test_the_results_link_of_a_message_batch(shield):
    client = _sdk("anthropic").Anthropic(base_url=shield[1], api_key=CLIENT_KEY, max_retries=0, timeout=30)
    changed = []
    for _ in range(ROUNDS):
        batch = client.messages.batches.retrieve("msgbatch_1")
        changed.append(_changed(Provider.made, [batch.id, batch.results_url]))
        if not changed[-1]:
            assert [line.custom_id for line in client.messages.batches.results("msgbatch_1")] == ["mail-0"]
    _assert_none(changed)


def test_the_secret_of_a_realtime_session(shield):
    changed = []
    for _ in range(ROUNDS):
        made = _openai(shield[1]).realtime.client_secrets.create(session={"type": "realtime"})
        changed.append(_changed(Provider.made, [made.value]))
    _assert_none(changed)
