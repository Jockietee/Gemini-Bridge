"""Event hook tests: outbox, delivery, signing, retry policy."""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from gemini_bridge import hooks
from gemini_bridge.control_store import Store


class _Receiver:
    def __init__(self):
        self.messages = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                outer.messages.append(
                    {"body": body, "signature": self.headers.get("X-GB-Signature")}
                )
                self.send_response(200)
                self.end_headers()

            def log_message(self, *_args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return "http://127.0.0.1:%d/events" % self.server.server_address[1]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def state(tmp_path, config=None):
    if config is not None:
        (tmp_path / "hooks.json").write_text(json.dumps(config), encoding="utf-8")
    hooks._cache.update({"mtime": None, "config": None, "directory": None})
    return Store(tmp_path / "control.sqlite3")


def outbox(tmp_path):
    import sqlite3

    connection = sqlite3.connect(str(tmp_path / "control.sqlite3"))
    connection.row_factory = sqlite3.Row
    try:
        return connection.execute("SELECT * FROM hook_outbox ORDER BY seq").fetchall()
    finally:
        connection.close()


def test_no_config_keeps_outbox_empty(tmp_path):
    store = state(tmp_path)
    with store.tx() as db:
        store.event(db, None, "link-a", "demo", "read_file", "succeeded", "read_file · /tmp/x")
    assert outbox(tmp_path) == []
    assert hooks.drain_once(tmp_path)["delivered"] == 0


def test_jsonl_sink_records_and_delivers(tmp_path):
    store = state(tmp_path, {"jsonl": {"enabled": True, "path": "hooks.jsonl"}})
    with store.tx() as db:
        store.event(db, "apr-1", "link-a", "demo", "run_command", "pending", "run_command · /srv")
    rows = outbox(tmp_path)
    assert len(rows) == 1 and rows[0]["kind"] == "approval.created"
    assert hooks.drain_once(tmp_path)["delivered"] == 1
    assert outbox(tmp_path)[0]["delivered"] == 1
    lines = (tmp_path / "hooks.jsonl").read_text(encoding="utf-8").splitlines()
    event = json.loads(lines[0])
    assert event["v"] == 1 and event["seq"] == 1 and event["kind"] == "approval.created"
    assert event["data"]["connectionId"] == "link-a"


def test_webhook_signature_and_payload(tmp_path):
    receiver = _Receiver()
    try:
        store = state(
            tmp_path,
            {"webhook": {"enabled": True, "url": receiver.url, "secret": "s3cret"}, "maxAttempts": 1},
        )
        with store.tx() as db:
            store.event(db, "apr-2", "link-a", "demo", "write_file", "pending", "write_file · /srv/a")
        assert hooks.drain_once(tmp_path)["delivered"] == 1
        assert len(receiver.messages) == 1
        message = receiver.messages[0]
        assert hooks.verify("s3cret", message["body"], message["signature"])
        assert not hooks.verify("other", message["body"], message["signature"])
        event = json.loads(message["body"])
        assert event["kind"] == "approval.created"
        assert event["data"]["approvalId"] == "apr-2"
    finally:
        receiver.close()


def test_failed_delivery_becomes_dead_letter(tmp_path):
    store = state(
        tmp_path,
        {"webhook": {"enabled": True, "url": "http://127.0.0.1:1/events", "secret": "x"}, "maxAttempts": 1},
    )
    with store.tx() as db:
        store.event(db, None, "link-a", "demo", "read_file", "succeeded", "read_file · /tmp/y")
    stats = hooks.drain_once(tmp_path)
    assert stats["dead"] == 1
    assert outbox(tmp_path)[0]["delivered"] == -1


def test_kind_mapping():
    assert hooks.event_kind("run_command", "pending") == "approval.created"
    assert hooks.event_kind("run_command", "denied") == "approval.decided"
    assert hooks.event_kind("read_file", "succeeded") == "tool.finished"
    assert hooks.event_kind("policy.save", "succeeded") == "policy.saved"


def test_ping_requires_enabled_webhook(tmp_path):
    state(tmp_path)
    with pytest.raises(hooks.HookError):
        hooks.ping(tmp_path)
