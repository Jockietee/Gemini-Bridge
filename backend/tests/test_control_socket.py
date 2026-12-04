"""Local control channel tests (POSIX unix socket)."""
import os
import threading
import time

import pytest

from gemini_bridge import control_socket
from gemini_bridge.control_store import Store


@pytest.mark.skipif(os.name == "nt", reason="unix socket variant")
def test_control_socket_roundtrip_and_permissions(tmp_path):
    Store(tmp_path / "control.sqlite3")
    stop = threading.Event()
    control_socket.start(tmp_path, stop)
    try:
        assert control_socket.wait_ready(tmp_path, timeout=5)
        path = control_socket.socket_path(tmp_path)
        assert os.stat(path).st_mode & 0o777 == 0o600

        reply = control_socket.client_call(tmp_path, {"op": "dashboard.get"})
        assert reply["ok"] is True
        assert reply["data"]["mode"] == "local"

        bad = control_socket.client_call(tmp_path, {"op": "not.an.op"})
        assert bad["ok"] is False
        assert bad["error"]["code"] == "unsupported"
    finally:
        stop.set()
        time.sleep(0.7)


@pytest.mark.skipif(os.name == "nt", reason="unix socket variant")
def test_socket_replaces_stale_file(tmp_path):
    Store(tmp_path / "control.sqlite3")
    stale = tmp_path / "control.sock"
    stale.write_text("stale", encoding="utf-8")
    stop = threading.Event()
    control_socket.start(tmp_path, stop)
    try:
        assert control_socket.wait_ready(tmp_path, timeout=5)
    finally:
        stop.set()
        time.sleep(0.7)


@pytest.mark.skipif(os.name != "nt", reason="named pipe variant")
def test_control_pipe_roundtrip(tmp_path):
    Store(tmp_path / "control.sqlite3")
    stop = threading.Event()
    control_socket.start(tmp_path, stop)
    try:
        assert control_socket.wait_ready(tmp_path, timeout=5)
        reply = control_socket.client_call(tmp_path, {"op": "dashboard.get"})
        assert reply["ok"] is True
    finally:
        stop.set()
        time.sleep(0.7)
