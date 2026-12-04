"""Event hook tests: outbox, delivery, signing, retry, approval events."""
import json
import sqlite3
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from gemini_bridge import hooks
from gemini_bridge.control_store import Store

INSTANCE = "https://gb.example.com"
CONNECTION = "link-test"


class _Receiver:
    """Tiny HTTP endpoint that records every webhook body and signature."""

    def __init__(self, delay=0.0):
        self.messages = []
        self.delay = delay
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                outer.messages.append(
                    {"body": body, "signature": self.headers.get("X-GB-Signature")}
                )
                if outer.delay:
                    time.sleep(outer.delay)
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


class HookTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.directory = Path(self._tmp.name)
        hooks._cache.update({"mtime": None, "config": None, "directory": None})
        self.store = Store(self.directory / "control.sqlite3")

    def tearDown(self):
        hooks._worker_stop.set()
        self._tmp.cleanup()

    # ---------------------------------------------------------------- helpers
    def configure(self, config):
        (self.directory / "hooks.json").write_text(json.dumps(config), encoding="utf-8")
        hooks._cache.update({"mtime": None, "config": None, "directory": None})

    def outbox(self):
        connection = sqlite3.connect(str(self.directory / "control.sqlite3"))
        connection.row_factory = sqlite3.Row
        try:
            return connection.execute("SELECT * FROM hook_outbox ORDER BY seq").fetchall()
        finally:
            connection.close()

    def kinds(self):
        return [row["kind"] for row in self.outbox()]

    def link_connection(self, project="demo"):
        with self.store.tx() as db:
            db.execute("INSERT OR REPLACE INTO connections VALUES (?,?)", (CONNECTION, "Gemini · test"))
            db.execute("INSERT OR REPLACE INTO current_links VALUES (?,?)", (INSTANCE, CONNECTION))
            db.execute(
                "INSERT OR REPLACE INTO policies VALUES (?,?,?,?)",
                (
                    CONNECTION,
                    project,
                    0,
                    json.dumps({
                        "connectionId": CONNECTION,
                        "read": "allow", "write": "ask", "delete": "deny",
                        "push": "deny", "power": "deny",
                        "command": "ask", "commandAllowPrefixes": [],
                        "tasks": {}, "plugins": {},
                    }),
                ),
            )

    def enqueue(self, action="write_file", permissions=("write",)):
        with self.store.tx() as db:
            return self.store.enqueue(
                db, INSTANCE, CONNECTION, "demo", action,
                ["/tmp/target"], "impact", "diff",
                {"path": "/tmp/target"}, {"signature": [], "permissions": list(permissions)}, 0,
            )


class HookDeliveryTests(HookTestCase):
    def test_no_config_keeps_outbox_empty(self):
        with self.store.tx() as db:
            self.store.event(db, None, CONNECTION, "demo", "read_file", "succeeded", "read · /tmp/x")
        self.assertEqual(self.outbox(), [])
        self.assertEqual(hooks.drain_once(self.directory)["delivered"], 0)

    def test_jsonl_sink_records_and_delivers(self):
        self.configure({"jsonl": {"enabled": True, "path": "hooks.jsonl"}})
        with self.store.tx() as db:
            self.store.event(db, "apr-1", CONNECTION, "demo", "run_command", "pending", "run · /srv")
        rows = self.outbox()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["kind"], "approval.created")
        self.assertEqual(hooks.drain_once(self.directory)["delivered"], 1)
        self.assertEqual(self.outbox()[0]["delivered"], 1)
        event = json.loads((self.directory / "hooks.jsonl").read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(event["v"], 1)
        self.assertEqual(event["seq"], 1)
        self.assertEqual(event["kind"], "approval.created")
        self.assertEqual(event["data"]["connectionId"], CONNECTION)

    def test_webhook_signature_and_payload(self):
        receiver = _Receiver()
        try:
            self.configure({
                "webhook": {"enabled": True, "url": receiver.url, "secret": "s3cret"},
                "maxAttempts": 1,
            })
            with self.store.tx() as db:
                self.store.event(db, "apr-2", CONNECTION, "demo", "write_file", "pending", "write · /srv/a")
            self.assertEqual(hooks.drain_once(self.directory)["delivered"], 1)
            self.assertEqual(len(receiver.messages), 1)
            message = receiver.messages[0]
            self.assertTrue(hooks.verify("s3cret", message["body"], message["signature"]))
            self.assertFalse(hooks.verify("other", message["body"], message["signature"]))
            event = json.loads(message["body"])
            self.assertEqual(event["kind"], "approval.created")
            self.assertEqual(event["data"]["approvalId"], "apr-2")
        finally:
            receiver.close()

    def test_failed_delivery_becomes_dead_letter(self):
        self.configure({
            "webhook": {"enabled": True, "url": "http://127.0.0.1:1/events", "secret": "x"},
            "maxAttempts": 1,
        })
        with self.store.tx() as db:
            self.store.event(db, None, CONNECTION, "demo", "read_file", "succeeded", "read · /tmp/y")
        self.assertEqual(hooks.drain_once(self.directory)["dead"], 1)
        self.assertEqual(self.outbox()[0]["delivered"], -1)

    def test_slow_receiver_does_not_block_writers(self):
        receiver = _Receiver(delay=2.0)
        try:
            self.configure({
                "webhook": {"enabled": True, "url": receiver.url, "secret": "s", "timeout": 10},
                "maxAttempts": 1,
            })
            with self.store.tx() as db:
                self.store.event(db, None, CONNECTION, "demo", "read_file", "succeeded", "a")
                self.store.event(db, None, CONNECTION, "demo", "read_file", "succeeded", "b")
            worker = threading.Thread(target=hooks.drain_once, args=(self.directory,), daemon=True)
            worker.start()
            time.sleep(0.3)  # let the first HTTP call start
            started = time.monotonic()
            with self.store.tx() as db:
                self.store.event(db, None, CONNECTION, "demo", "read_file", "succeeded", "c")
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 1.5, "writer was blocked by the delivery transaction")
            worker.join(timeout=15)
        finally:
            receiver.close()

    def test_oversized_event_is_truncated(self):
        self.configure({"jsonl": {"enabled": True, "path": "hooks.jsonl"}})
        self.link_connection()
        huge = "x" * (1024 * 1024)
        with self.store.tx() as db:
            db.execute(
                "INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
                (
                    "apr-big", INSTANCE, CONNECTION, "demo", "write_file",
                    json.dumps(["/tmp/big"]), "impact", huge, json.dumps({"path": "/tmp/big"}),
                    json.dumps({"signature": [], "permissions": ["write"]}), 0,
                    time.time(), time.time() + 600, "pending",
                ),
            )
            self.store.event(db, "apr-big", CONNECTION, "demo", "write_file", "pending", "big write")
        self.assertEqual(hooks.drain_once(self.directory)["delivered"], 1)
        event = json.loads((self.directory / "hooks.jsonl").read_text(encoding="utf-8").splitlines()[0])
        self.assertTrue(event["data"].get("truncated"))
        self.assertIsNone(event["data"].get("diff"))
        self.assertLess(len(json.dumps(event).encode("utf-8")), hooks.MAX_BODY_BYTES)


class ApprovalEventTests(HookTestCase):
    def setUp(self):
        super().setUp()
        self.configure({"jsonl": {"enabled": True, "path": "hooks.jsonl"}})
        self.link_connection()

    def test_allow_once_emits_decided(self):
        approval = self.enqueue()
        self.assertEqual(self.kinds()[-1], "approval.created")
        self.store.decide(approval, "allow_once", instance=INSTANCE)
        self.assertEqual(self.kinds()[-1], "approval.decided")
        with self.store.tx() as db:
            row = db.execute("SELECT status, args, snapshot FROM approvals WHERE id=?", (approval,)).fetchone()
        self.assertEqual(row["status"], "approved")
        # args/snapshot must survive the decision: the deferred worker needs them
        # to re-validate the policy before executing; finish() clears them later.
        self.assertIsNotNone(row["args"])
        self.assertIsNotNone(row["snapshot"])

    def test_allow_all_emits_decided_and_policy_saved(self):
        approval = self.enqueue()
        self.store.decide(approval, "allow_all", instance=INSTANCE)
        kinds = self.kinds()
        self.assertIn("policy.saved", kinds)
        self.assertEqual(kinds[-1], "approval.decided")
        with self.store.tx() as db:
            policy = json.loads(
                db.execute(
                    "SELECT data FROM policies WHERE cid=? AND project=?", (CONNECTION, "demo")
                ).fetchone()[0]
            )
        self.assertEqual(policy["write"], "allow")

    def test_deny_emits_decided(self):
        approval = self.enqueue()
        self.store.decide(approval, "deny", instance=INSTANCE)
        self.assertEqual(self.kinds()[-1], "approval.decided")


class SessionPassthroughTests(HookTestCase):
    """0.1.3 adds a display-only session label; the payload must carry it."""

    def setUp(self):
        super().setUp()
        self.configure({"jsonl": {"enabled": True, "path": "hooks.jsonl"}})
        self.link_connection()

    def insert_approval(self, approval_id, snapshot):
        with self.store.tx() as db:
            db.execute(
                "INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
                (
                    approval_id, INSTANCE, CONNECTION, "demo", "write_file",
                    json.dumps(["/tmp/a"]), "impact", "diff", json.dumps({"path": "/tmp/a"}),
                    json.dumps(snapshot), 0, time.time(), time.time() + 600, "pending",
                ),
            )
            self.store.event(db, approval_id, CONNECTION, "demo", "write_file", "pending", "x")

    def last_event(self):
        self.assertEqual(hooks.drain_once(self.directory)["delivered"], 1)
        lines = (self.directory / "hooks.jsonl").read_text(encoding="utf-8").splitlines()
        return json.loads(lines[-1])

    def test_label_from_column(self):
        # Row first, then simulate the 0.1.3 schema addition: the column wins
        # over any label that happens to sit in the snapshot.
        self.insert_approval("apr-s1", {"signature": [], "permissions": ["write"], "session": "ignored"})
        with self.store.tx() as db:
            db.execute("ALTER TABLE approvals ADD COLUMN session TEXT")
            db.execute("UPDATE approvals SET session=? WHERE id=?", ("Gemini · A", "apr-s1"))
        event = self.last_event()
        self.assertEqual(event["data"]["session"], "Gemini · A")

    def test_label_from_snapshot(self):
        self.insert_approval(
            "apr-s2",
            {"signature": [], "permissions": ["write"], "sessionLabel": "Gemini · B"},
        )
        event = self.last_event()
        self.assertEqual(event["data"]["sessionLabel"], "Gemini · B")

    def test_credentials_are_never_forwarded(self):
        self.insert_approval("apr-s3", {"signature": [], "permissions": ["write"]})
        with self.store.tx() as db:
            db.execute("ALTER TABLE approvals ADD COLUMN session_token TEXT")
            db.execute(
                "UPDATE approvals SET session_token=? WHERE id=?", ("secret-token-value", "apr-s3")
            )
        event = self.last_event()
        self.assertNotIn("session_token", event["data"])
        self.assertNotIn("secret-token-value", json.dumps(event))


class KindMappingTests(unittest.TestCase):
    def test_kind_mapping(self):
        self.assertEqual(hooks.event_kind("run_command", "pending"), "approval.created")
        self.assertEqual(hooks.event_kind("run_command", "denied"), "approval.decided")
        self.assertEqual(hooks.event_kind("read_file", "succeeded"), "tool.finished")
        self.assertEqual(hooks.event_kind("policy.save", "succeeded"), "policy.saved")

    def test_ping_requires_enabled_webhook(self):
        with TemporaryDirectory() as directory:
            hooks._cache.update({"mtime": None, "config": None, "directory": None})
            with self.assertRaises(hooks.HookError):
                hooks.ping(directory)


if __name__ == "__main__":
    unittest.main()
