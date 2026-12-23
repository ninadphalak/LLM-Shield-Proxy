"""The folder of the Envoy listener's Unix socket: the proxy sets its mode, so it has to own it."""

from __future__ import annotations

import os
import stat

import pytest

from llm_shield_proxy.api.main import _start_ext_proc

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the listener has no Unix socket on Windows")


@pytest.fixture
def mounted(tmp_path, monkeypatch) -> str:
    """A folder another user owns: anyone may write in it, and its mode cannot be changed."""
    folder = str(tmp_path)
    os.chmod(folder, 0o777)
    real = os.chmod

    def chmod(path, mode, **kwargs):
        if os.fspath(path) == folder:
            raise PermissionError(1, "Operation not permitted")
        real(path, mode, **kwargs)

    monkeypatch.setattr(os, "chmod", chmod)
    return folder


@pytest.mark.asyncio
async def test_the_proxy_makes_and_closes_a_subfolder(mounted):
    """The path the Helm chart sets. A second start finds the folder and the socket of the first."""
    path = os.path.join(mounted, "envoy", "ext_proc.sock")

    async def serve(sock_path: str) -> str:
        assert stat.S_IMODE(os.stat(os.path.dirname(sock_path)).st_mode) == 0o1770
        assert not os.path.exists(sock_path)
        with open(sock_path, "w"):
            pass
        return "running"

    for _ in range(2):
        assert await _start_ext_proc(serve, path) == "running"
        assert stat.S_IMODE(os.stat(path).st_mode) & 0o117 == 0


@pytest.mark.asyncio
async def test_no_socket_is_opened_in_a_folder_the_proxy_cannot_close(mounted):
    async def serve(sock_path: str) -> None:
        pytest.fail("the listener started in an open folder")

    with pytest.raises(PermissionError):
        await _start_ext_proc(serve, os.path.join(mounted, "ext_proc.sock"))
