"""A change to config.yaml or .env is applied while the proxy runs, however the file was saved.

Each test starts the real command from a folder it prepares, with a localhost stub provider
behind it, and looks at the status a client gets. No outside network is used.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator, List

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import Settings
from llm_shield_proxy.core.config import settings as live_settings
from tests.fault_harness import free_port, wait_until
from tests.test_first_hour_startup import (  # noqa: F401 (fixtures)
    CLIENT_KEY,
    _chat,
    _env,
    _lines_naming,
    _serving,
    app_dir,
    stub,
)
from tests.test_refused_start_with_several_workers import _stop_workers

KEPT, REMOVED, ADDED = (f"{CLIENT_KEY}-{name}" for name in ("kept", "removed", "added"))
INTERVAL = 1
FILES = ("config.yaml", ".env")
RELOADED = "settings reloaded"


def _text(file: str, *keys: str, more: str = "") -> str:
    joined = ",".join(keys)
    return (f'VALID_VIRTUAL_KEYS: "{joined}"\n' if file == "config.yaml" else f"VALID_VIRTUAL_KEYS={joined}\n") + more


def _in_place(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")


def _replace(path: Path, text: str) -> None:
    """How vim, sed -i and Ansible save: a new file, renamed over the old one."""
    new = path.with_name(path.name + ".new")
    new.write_text(text, encoding="utf-8")
    for attempt in range(50):  # Windows refuses while the proxy has the old file open
        try:
            os.replace(new, path)
            return
        except PermissionError:
            time.sleep(0.02)
    os.replace(new, path)


def _symlink_swap(path: Path, text: str) -> None:
    """How a Kubernetes ConfigMap volume is updated: `..data` is pointed at a new folder."""
    folder = path.parent
    version = folder / f"..{time.time_ns()}"
    version.mkdir()
    (version / path.name).write_text(text, encoding="utf-8")
    try:
        os.symlink(version.name, folder / "..data_tmp", target_is_directory=True)
        if os.name == "nt" and (folder / "..data").is_symlink():
            (folder / "..data").rmdir()  # Windows does not rename over a link to a folder
        os.replace(folder / "..data_tmp", folder / "..data")
        if not path.is_symlink():
            os.symlink(os.path.join("..data", path.name), path)
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1314:  # Windows: this account may not make links
            raise
        pytest.skip("this Windows account may not make symbolic links")


@contextmanager
def _running(folder: Path, stub, output: List[str], **extra: str) -> Iterator[int]:  # noqa: F811
    """The proxy started from `folder`; what it printed is in `output` afterwards."""
    port = free_port()
    env = _env(
        UPSTREAM_BASE_URL=stub.url,
        UPSTREAM_API_KEY="unused",
        POLICIES_RELOAD_INTERVAL_SECONDS=str(INTERVAL),
        **extra,
    )
    command = [sys.executable, "-m", "llm_shield_proxy.cli", "--host", "127.0.0.1", "--port", str(port)]
    log = folder.parent / "proxy.log"  # a file: a pipe nobody reads fills up and stops the proxy
    with open(log, "wb") as sink:
        proc = subprocess.Popen(command, cwd=folder, env=env, stdout=sink, stderr=subprocess.STDOUT)
    try:
        assert _serving(proc, port), log.read_text(encoding="utf-8", errors="replace")[-3000:]
        yield port
    finally:
        _stop_workers(proc)
        proc.wait(timeout=30)
        output.append(log.read_text(encoding="utf-8", errors="replace"))


def _becomes(port: int, key: str, status: int) -> bool:
    return wait_until(lambda: _chat(port, key) == status, INTERVAL + 5, 0.1)


@pytest.mark.parametrize("saves", ([_in_place, _replace], [_symlink_swap]), ids=("file saves", "ConfigMap swap"))
@pytest.mark.parametrize("file", FILES)
def test_a_removed_key_stops_and_an_added_key_starts(file, saves, app_dir, stub):  # noqa: F811
    path, output = app_dir / file, []
    saves[0](path, _text(file, KEPT, REMOVED))
    with _running(app_dir, stub, output) as port:
        for save in saves:
            assert [_chat(port, key) for key in (KEPT, REMOVED, ADDED)] == [200, 200, 401]
            save(path, _text(file, KEPT, ADDED))
            assert _becomes(port, REMOVED, 401), save
            assert [_chat(port, key) for key in (KEPT, ADDED)] == [200, 200]
            save(path, _text(file, KEPT, REMOVED))
            assert _becomes(port, REMOVED, 200) and _chat(port, ADDED) == 401
        time.sleep(3 * INTERVAL)  # later looks at the same file say nothing
    lines = _lines_naming(output[0], RELOADED)
    assert len(lines) == 2 * len(saves), output[0][-3000:]
    assert all(str(path) in line and "accepted: 2" in line for line in lines)
    for key in (KEPT, REMOVED, ADDED):
        assert key not in output[0]


@pytest.mark.parametrize("file", FILES)
def test_a_broken_or_deleted_file_changes_nothing_and_is_logged_once(file, app_dir, stub):  # noqa: F811
    path, output = app_dir / file, []
    _replace(path, _text(file, KEPT))
    more = "PORT: eighty\n" if file == "config.yaml" else "PORT=eighty\n"
    with _running(app_dir, stub, output) as port:
        _replace(path, _text(file, ADDED, more=more))
        time.sleep(4 * INTERVAL)
        assert [_chat(port, key) for key in (KEPT, ADDED)] == [200, 401]
        path.unlink()
        time.sleep(4 * INTERVAL)
        assert [_chat(port, key) for key in (KEPT, ADDED)] == [200, 401]
        _replace(path, _text(file, ADDED))
        assert _becomes(port, ADDED, 200) and _chat(port, KEPT) == 401
    assert len(_lines_naming(output[0], "Rejected configuration reload", "PORT")) == 1, output[0][-3000:]
    assert len(_lines_naming(output[0], str(path), "is gone")) == 1, output[0][-3000:]
    assert len(_lines_naming(output[0], RELOADED)) == 1, output[0][-3000:]
    assert KEPT not in output[0] and ADDED not in output[0]


def test_every_worker_applies_the_change(app_dir, stub):  # noqa: F811
    path, output = app_dir / "config.yaml", []
    log = app_dir.parent / "proxy.log"

    def all_applied() -> bool:
        # On Windows an idle worker can wait in accept(): a request, not time alone, wakes it.
        _chat(port, KEPT)
        return len(_lines_naming(log.read_text(encoding="utf-8", errors="replace"), RELOADED)) == 3

    _replace(path, _text("config.yaml", KEPT, REMOVED))
    with _running(app_dir, stub, output, WORKERS="3") as port:
        _replace(path, _text("config.yaml", KEPT))
        assert wait_until(all_applied, INTERVAL + 15, 0.1)
        # Each request opens its own connection, so the requests spread over the workers.
        assert {_chat(port, REMOVED) for _ in range(40)} == {401}
        assert {_chat(port, KEPT) for _ in range(5)} == {200}


def test_only_the_files_found_at_start_are_read(app_dir, stub):  # noqa: F811
    """A deleted `.env` does not let one of a parent folder in, nor does a new config.yaml count."""
    env, output = app_dir / ".env", []
    _in_place(env, _text(".env", KEPT))
    _in_place(app_dir.parent / ".env", _text(".env", ADDED, more="OVERRIDE_CLIENT_AUTH=true\n"))
    with _running(app_dir, stub, output) as port:
        assert [_chat(port, key) for key in (KEPT, ADDED)] == [200, 401]
        env.unlink()
        time.sleep(3 * INTERVAL)
        assert [_chat(port, key) for key in (KEPT, ADDED, "nobody")] == [200, 401, 401]
        _in_place(app_dir / "config.yaml", _text("config.yaml", ADDED, more="OVERRIDE_CLIENT_AUTH: true\n"))
        time.sleep(3 * INTERVAL)
        assert [_chat(port, key) for key in (KEPT, ADDED, "nobody")] == [200, 401, 401]
        _in_place(env, _text(".env", REMOVED))  # back, with another key
        assert _becomes(port, KEPT, 401)
        assert [_chat(port, key) for key in (REMOVED, ADDED, "nobody")] == [200, 401, 401]
    assert len(_lines_naming(output[0], str(env), "is gone")) == 1, output[0][-3000:]
    assert len(_lines_naming(output[0], str(app_dir / "config.yaml"), "was not there when the proxy started")) == 1
    assert len(_lines_naming(output[0], RELOADED)) == 1, output[0][-3000:]


def _settings(folder: Path, monkeypatch) -> Settings:
    for name in ("VALID_VIRTUAL_KEYS", "PORT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(folder)
    settings = Settings()
    settings.watch_settings_files()
    settings.reload()
    return settings


def _look(settings: Settings) -> bool:
    change = settings.read_changed_files()
    if change is not None:
        settings.apply_changed_files(change)
    return change is not None


def test_a_file_that_was_not_there_at_start_is_named_not_read(app_dir, monkeypatch, caplog):  # noqa: F811
    settings = _settings(app_dir, monkeypatch)
    before = settings.model_dump()
    _in_place(app_dir / ".env", _text(".env", ADDED))
    assert not _look(settings) and not _look(settings)
    assert settings.model_dump() == before
    assert len([m for m in caplog.messages if "was not there when the proxy started" in m]) == 1


@pytest.mark.parametrize("deleted, edited", [FILES, FILES[::-1]])
def test_what_a_deleted_file_set_stays_when_another_file_changes(deleted, edited, app_dir, monkeypatch):  # noqa: F811
    monkeypatch.delenv("MAX_RETRIES", raising=False)
    _in_place(app_dir / deleted, _text(deleted, KEPT))
    _in_place(app_dir / edited, "MAX_RETRIES: 1\n")
    settings = _settings(app_dir, monkeypatch)
    (app_dir / deleted).unlink()
    assert not _look(settings)
    _in_place(app_dir / edited, "MAX_RETRIES: 3\n" if edited == "config.yaml" else "MAX_RETRIES=3\n")
    assert _look(settings)
    assert (settings.valid_virtual_keys_set, settings.MAX_RETRIES) == ({KEPT}, 3)


def test_a_parent_dotenv_is_not_looked_at_beside_a_config_yaml(app_dir, monkeypatch, caplog):  # noqa: F811
    _in_place(app_dir / "config.yaml", _text("config.yaml", KEPT))
    _in_place(app_dir.parent / ".env", _text(".env", ADDED))
    settings = _settings(app_dir, monkeypatch)
    _in_place(app_dir.parent / ".env", _text(".env", REMOVED))
    assert not _look(settings)
    assert settings.valid_virtual_keys_set == {KEPT} and RELOADED not in caplog.text.lower()


def test_a_look_gives_the_settings_a_fresh_start_gives(app_dir, monkeypatch):  # noqa: F811
    """The content is parsed from memory after a change; quotes, comments, lists and so on read the same."""
    text = (
        "# comment\r\nexport max_retries='4'\r\nALLOWED_ISSUERS=[\"https://a.example\", \"https://b.example\"]\r\n"
        "UPSTREAM_BASE_URL=\"https://x.example/${NAME_IN_FILE}\"  # why\nNAME_IN_FILE=v1\n"
        "NAME_IN_FILE=v2\nCANARY_TOKEN='two\nlines \u00e9'\nPORT=\"9000\"\nNO_VALUE\nOPENAI_API_KEY=\n"
    )
    for name in ("MAX_RETRIES", "ALLOWED_ISSUERS", "UPSTREAM_BASE_URL", "CANARY_TOKEN", "OPENAI_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    _in_place(app_dir / ".env", "MAX_RETRIES=1\n")
    _in_place(app_dir / "config.yaml", "HTTP_TIMEOUT_SECONDS: 5\n")
    settings = _settings(app_dir, monkeypatch)
    (app_dir / ".env").write_bytes(text.encode())
    _in_place(app_dir / "config.yaml", "http_timeout_seconds: 7\nPORT: 9001\n")
    assert _look(settings)
    fresh = _settings(app_dir, monkeypatch)
    assert settings.model_dump() == fresh.model_dump()
    assert settings.model_fields_set == fresh.model_fields_set
    assert (settings.MAX_RETRIES, settings.PORT, settings.HTTP_TIMEOUT_SECONDS) == (4, 9001, 7)


def test_a_changed_working_folder_does_not_change_which_file_is_which(app_dir, tmp_path, monkeypatch, caplog):  # noqa: F811
    monkeypatch.delenv("MAX_RETRIES", raising=False)
    _in_place(app_dir / "config.yaml", _text("config.yaml", KEPT))
    _in_place(app_dir / ".env", _text(".env", ADDED, more="MAX_RETRIES=1\n"))
    settings = _settings(app_dir, monkeypatch)
    other = tmp_path / "other"
    other.mkdir()
    _in_place(other / "config.yaml", _text("config.yaml", ADDED))
    monkeypatch.chdir(other)
    assert not _look(settings) and not caplog.messages
    _in_place(app_dir / "config.yaml", _text("config.yaml", REMOVED))
    assert _look(settings)
    assert (settings.valid_virtual_keys_set, settings.MAX_RETRIES) == ({REMOVED}, 1)


def test_files_are_read_and_checked_off_the_event_loop(monkeypatch):
    """Validating a changed file takes a part of a second. The result is put in force on the loop."""
    threads: Dict[str, set] = {"read": set(), "apply": set()}

    def read(self):
        threads["read"].add(threading.get_ident())
        return "a change"

    def apply(self, change):
        assert change == "a change"
        asyncio.get_running_loop()  # raises anywhere but on the loop's thread
        threads["apply"].add(threading.get_ident())

    monkeypatch.setattr(Settings, "read_changed_files", read)
    monkeypatch.setattr(Settings, "apply_changed_files", apply)
    monkeypatch.setattr(live_settings, "POLICIES_RELOAD_INTERVAL_SECONDS", 0.05)
    with TestClient(app):
        time.sleep(0.5)  # the look before the first request, and those of the loop after it
    assert len(threads["apply"]) == 1 and threads["read"]
    assert not threads["read"] & threads["apply"]


def test_an_older_file_put_back_is_applied(app_dir, monkeypatch):  # noqa: F811
    """`cp -p` and `mv` of a backup give the file an older time than the one it replaces."""
    path = app_dir / "config.yaml"
    _in_place(path, _text("config.yaml", KEPT, REMOVED))
    settings = _settings(app_dir, monkeypatch)
    _replace(path, _text("config.yaml", KEPT))
    os.utime(path, (1, 1))
    _look(settings)
    assert settings.valid_virtual_keys_set == {KEPT}


def test_a_change_between_start_and_first_look_is_applied(app_dir, monkeypatch):  # noqa: F811
    _in_place(app_dir / ".env", _text(".env", KEPT))
    settings = _settings(app_dir, monkeypatch)
    _in_place(app_dir / ".env", _text(".env", ADDED))
    _look(settings)
    assert settings.valid_virtual_keys_set == {ADDED}


def test_a_dotenv_in_a_parent_folder_is_looked_at_too(app_dir, monkeypatch):  # noqa: F811
    parent = app_dir.parent / ".env"
    _in_place(parent, _text(".env", KEPT, REMOVED))
    settings = _settings(app_dir, monkeypatch)
    assert settings.valid_virtual_keys_set == {KEPT, REMOVED}
    _replace(parent, _text(".env", KEPT))
    _look(settings)
    assert settings.valid_virtual_keys_set == {KEPT}


def test_settings_that_come_from_no_file_are_never_replaced(app_dir, monkeypatch):  # noqa: F811
    """The `demo` command runs on built-in defaults, whatever files are around."""
    settings = _settings(app_dir, monkeypatch)
    settings.use_settings_of(Settings(_env_file=None, VALID_VIRTUAL_KEYS=KEPT))  # type: ignore[call-arg]
    _in_place(app_dir / ".env", _text(".env", ADDED))
    _look(settings)
    assert settings.valid_virtual_keys_set == {KEPT}
