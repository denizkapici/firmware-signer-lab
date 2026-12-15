"""The read-only dashboard (v0.19): what it shows, that it escapes and never
writes, and how its server answers."""

import hashlib
import http.client
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import helpers  # noqa: F401  (makes signer_lab importable)
from signer_lab import dashboard, tlog
from signer_lab.keys import key_id
from signer_lab.protocol import approval_message, confirmation_code
from signer_lab.store import Approval, ApprovalStore

NOW = 1_800_000_000
FIELDS = {"digest": "d" * 64, "target": "production", "expires_at": NOW + 3600}


def raw(private_key):
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class Lab:
    """A database with one pending and one consumed operation, a policy, a
    log with a counter gap, and a gate state."""

    def __init__(self, directory):
        self.directory = Path(directory)
        self.keys = {"alice": Ed25519PrivateKey.generate(), "bob": Ed25519PrivateKey.generate()}
        self.public = {name: raw(key) for name, key in self.keys.items()}
        self.policy = self.directory / "policy.json"
        self.policy.write_text(json.dumps({
            "version": 1,
            "devices": {name: key.hex() for name, key in self.public.items()},
            "targets": {"production": {"approvers": ["alice", "bob"], "required": 2}},
        }))
        self.database = self.directory / "approvals.sqlite3"
        store = ApprovalStore(self.database)
        self.pending_id, self.consumed_id = "1" * 32, "2" * 32
        store.register(self.pending_id, now=NOW - 10, **FIELDS)
        store.register(self.consumed_id, now=NOW - 20, **FIELDS)
        counters = {"alice": 1, "bob": 3}
        approvals = [
            Approval(self.public[name], counter, self.keys[name].sign(
                approval_message(request_id=self.consumed_id, counter=counter, **FIELDS)))
            for name, counter in counters.items()
        ]
        store.consume(self.consumed_id, FIELDS["digest"], FIELDS["target"],
                      expires_at=FIELDS["expires_at"], approvals=approvals,
                      allowed_keys=set(self.public.values()), required=2, now=NOW - 5)
        self.log = self.directory / "log"
        log = tlog.TransparencyLog.create(self.log)
        log.append({"protocol": "SIGNER-LAB-V3-QUORUM", "request_id": self.consumed_id,
                    **FIELDS, "approvals": [
                        {"key_id": key_id(self.public[name]), "counter": counter,
                         "signature": "0" * 128} for name, counter in counters.items()]})
        self.log_key = self.log / "log.pub"
        self.gate = self.directory / "gate-production.json"
        self.gate.write_text(json.dumps({
            "version": 2, "target": "production",
            "counters": {key_id(self.public["alice"]): 1, key_id(self.public["bob"]): 3},
            "deployed": [{"request_id": self.consumed_id, "digest": FIELDS["digest"],
                          "deployed_at": NOW - 1}],
            "log": {"size": 1, "root": "ab" * 32},
        }))

    def sources(self, **changes):
        values = {"database": self.database, "policy": self.policy, "log": self.log,
                  "log_key": self.log_key, "gate_states": [self.gate]}
        values.update(changes)
        return dashboard.Sources(**values)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.lab = Lab(directory.name)

    def test_everything_is_shown(self):
        state = dashboard.snapshot(self.lab.sources(), now=NOW)
        self.assertEqual(state["errors"], [])
        [pending] = state["pending"]
        self.assertEqual(pending["request_id"], self.lab.pending_id)
        self.assertEqual(pending["code"], confirmation_code(self.lab.pending_id, **FIELDS))
        self.assertEqual(pending["needs"], "2 of alice, bob")
        self.assertFalse(pending["expired"])
        [consumed] = state["consumed"]
        self.assertEqual(consumed["approvals"], [{"device": "alice", "counter": 1},
                                                 {"device": "bob", "counter": 3}])
        self.assertEqual(state["devices"], [{"device": "alice", "last_counter": 1},
                                            {"device": "bob", "last_counter": 3}])
        self.assertTrue(state["log"]["verified"])
        self.assertEqual(state["log"]["size"], 1)
        # bob's counters 1 and 2 were signed but never logged (threat T7b).
        self.assertEqual(state["log"]["gaps"], [{"device": "bob", "counters": "1-2"}])
        [gate] = state["gates"]
        self.assertEqual((gate["target"], gate["deployed"], gate["log_size"]),
                         ("production", 1, 1))

    def test_expired_and_without_policy(self):
        state = dashboard.snapshot(self.lab.sources(policy=None), now=NOW + 7200)
        [pending] = state["pending"]
        self.assertTrue(pending["expired"])
        self.assertIsNone(pending["needs"])
        self.assertTrue(state["devices"][0]["device"].startswith("ED25519-SHA256-"))

    def test_a_broken_source_is_reported_not_hidden(self):
        (self.lab.log / "entries.jsonl").write_text("{}\n")
        self.lab.gate.write_text("not json")
        state = dashboard.snapshot(self.lab.sources(), now=NOW)
        self.assertFalse(state["log"]["verified"])
        self.assertIn("error", state["gates"][0])
        self.assertEqual(len(state["pending"]), 1)
        missing = dashboard.snapshot(self.lab.sources(database=self.lab.directory / "no"),
                                     now=NOW)
        self.assertIn("No approval database", missing["errors"][0])

    def test_the_database_is_never_written(self):
        before = hashlib.sha256(self.lab.database.read_bytes()).hexdigest()
        for _ in range(3):
            dashboard.snapshot(self.lab.sources(), now=NOW)
        self.assertEqual(hashlib.sha256(self.lab.database.read_bytes()).hexdigest(), before)
        self.assertFalse(Path(str(self.lab.database) + "-journal").exists())

    def test_log_without_key_is_refused(self):
        with self.assertRaises(ValueError):
            self.lab.sources(log_key=None)


class RenderTests(unittest.TestCase):
    def test_every_value_is_escaped(self):
        state = {
            "generated_at": NOW, "errors": ["<script>alert(1)</script>"], "policy": None,
            "pending": [{"code": "<b>", "target": "<img src=x>", "digest": "<" * 64,
                         "request_id": "\"onload=", "needs": "<i>", "expired": False,
                         "expires_at": NOW}],
            "consumed": [], "devices": [{"device": "<svg>", "last_counter": 1}],
            "log": {"verified": False, "error": "</p><script>"},
            "gates": [{"file": "<x>", "error": "<y>"}],
        }
        page = dashboard.render(state)
        for raw_text in ("<script", "<img", "<svg", "<b>", "<i>", "<x>", "<y>", '"onload'):
            self.assertNotIn(raw_text, page)
        self.assertIn("&lt;script&gt;", page)

    def test_the_style_matches_the_policy(self):
        page = dashboard.render(dashboard.snapshot(dashboard.Sources(Path("/nonexistent"))))
        self.assertIn(f"<style>{dashboard.STYLE}</style>", page)
        self.assertIn(f"'sha256-{dashboard.STYLE_HASH}'",
                      dashboard.SECURITY_HEADERS["Content-Security-Policy"])
        self.assertNotIn("<script", page)
        self.assertNotIn("<form", page)


class ServerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.lab = Lab(directory.name)
        self.server = dashboard.make_server(self.lab.sources(), port=0)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        dashboard.serve_in_thread(self.server)
        self.port = self.server.server_address[1]

    def request(self, method, path, host=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(connection.close)
        headers = {} if host is None else {"Host": host}
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        return response, response.read().decode()

    def test_page_and_api(self):
        response, page = self.request("GET", "/")
        self.assertEqual(response.status, 200)
        self.assertIn(confirmation_code(self.lab.pending_id, **FIELDS), page)
        for name, value in dashboard.SECURITY_HEADERS.items():
            self.assertEqual(response.getheader(name), value)
        response, body = self.request("GET", "/api/status")
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(body)["pending"][0]["request_id"], self.lab.pending_id)

    def test_read_only_and_nothing_else(self):
        self.assertEqual(self.request("POST", "/")[0].status, 405)
        self.assertEqual(self.request("DELETE", "/api/status")[0].status, 405)
        self.assertEqual(self.request("GET", "/../approvals.sqlite3")[0].status, 404)

    def test_other_host_names_are_refused(self):
        # A page on evil.example that resolves its name to 127.0.0.1 (DNS
        # rebinding) sends Host: evil.example.
        self.assertEqual(self.request("GET", "/", host=f"evil.example:{self.port}")[0].status,
                         421)
        self.assertEqual(self.request("GET", "/", host=f"localhost:{self.port}")[0].status, 200)

    def test_no_login_so_loopback_only(self):
        with self.assertRaisesRegex(ValueError, "not a loopback address"):
            dashboard.make_server(self.lab.sources(), bind="0.0.0.0", port=0)


if __name__ == "__main__":
    unittest.main()
