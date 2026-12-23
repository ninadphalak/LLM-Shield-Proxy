"""A change to config.yaml or .env is applied while the proxy runs, however the file was saved.

Each test starts the real command from a folder it prepares, with a localhost stub provider
behind it, and looks at the status a client gets. No outside network is used.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, List

import pytest

from llm_shield_proxy.core.config import Settings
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
        os.replace(folder / "..data_tmp", folder / "..data")
        if not path.is_symlink():
            os.symlink(os.path.join("..data", path.name), path)
    except OSError as exc:
        if os.name != "nt":
            raise
        pytest.skip(f"symbolic links are not available here ({type(exc).__name__}); this runs on Linux CI")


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
    _replace(path, _text("config.yaml", KEPT, REMOVED))
    with _running(app_dir, stub, output, WORKERS="3") as port:
        _replace(path, _text("config.yaml", KEPT))
        time.sleep(INTERVAL + 3)
        # Each request opens its own connection, so the requests spread over the workers.
        assert {_chat(port, REMOVED) for _ in range(40)} == {401}
        assert {_chat(port, KEPT) for _ in range(5)} == {200}
    assert len(_lines_naming(output[0], RELOADED)) == 3, output[0][-3000:]


def _settings(folder: Path, monkeypatch) -> Settings:
    for name in ("VALID_VIRTUAL_KEYS", "PORT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(folder)
    settings = Settings()
    settings.watch_settings_files()
    settings.reload()
    return settings


def test_an_older_file_put_back_is_applied(app_dir, monkeypatch):  # noqa: F811
    """`cp -p` and `mv` of a backup give the file an older time than the one it replaces."""
    path = app_dir / "config.yaml"
    _in_place(path, _text("config.yaml", KEPT, REMOVED))
    settings = _settings(app_dir, monkeypatch)
    _replace(path, _text("config.yaml", KEPT))
    os.utime(path, (1, 1))
    settings.reload_if_files_changed()
    assert settings.valid_virtual_keys_set == {KEPT}


def test_a_change_between_start_and_first_look_is_applied(app_dir, monkeypatch):  # noqa: F811
    _in_place(app_dir / ".env", _text(".env", KEPT))
    settings = _settings(app_dir, monkeypatch)
    _in_place(app_dir / ".env", _text(".env", ADDED))
    settings.reload_if_files_changed()
    assert settings.valid_virtual_keys_set == {ADDED}


def test_a_dotenv_in_a_parent_folder_is_looked_at_too(app_dir, monkeypatch):  # noqa: F811
    parent = app_dir.parent / ".env"
    _in_place(parent, _text(".env", KEPT, REMOVED))
    settings = _settings(app_dir, monkeypatch)
    assert settings.valid_virtual_keys_set == {KEPT, REMOVED}
    _replace(parent, _text(".env", KEPT))
    settings.reload_if_files_changed()
    assert settings.valid_virtual_keys_set == {KEPT}


def test_settings_that_come_from_no_file_are_never_replaced(app_dir, monkeypatch):  # noqa: F811
    """The `demo` command runs on built-in defaults, whatever files are around."""
    settings = _settings(app_dir, monkeypatch)
    settings.use_settings_of(Settings(_env_file=None, VALID_VIRTUAL_KEYS=KEPT))  # type: ignore[call-arg]
    _in_place(app_dir / ".env", _text(".env", ADDED))
    settings.reload_if_files_changed()
    assert settings.valid_virtual_keys_set == {KEPT}
