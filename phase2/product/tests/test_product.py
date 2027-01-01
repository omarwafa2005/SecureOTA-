"""End-to-end tests of the runnable product over real HTTP.

Provisions a fresh SECUREOTA_HOME in a temporary folder, runs the backend
server with uvicorn on a free port, and drives a simulated vehicle against it.

Run from the phase2 folder:
    python -m unittest discover -s product/tests -t . -v
"""
from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

import requests
import uvicorn

from product import config
from product.provision import provision

VIN = "VIN-DEMO-0001"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ProductTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls._env = {k: os.environ.get(k) for k in (config.HOME_ENV, config.PASSPHRASE_ENV)}
        os.environ[config.HOME_ENV] = cls._tmp.name
        os.environ[config.PASSPHRASE_ENV] = "unit-test-passphrase"
        cls.port = free_port()
        cls.url = f"http://127.0.0.1:{cls.port}"
        provision(quiet=True, backend_url=cls.url)
        cls.passwords = {}
        for line in (Path(cls._tmp.name) / "credentials.txt").read_text().splitlines()[1:]:
            user, password = line.split()[:2]
            cls.passwords[user] = password
        from product.server import build
        cls.server = uvicorn.Server(uvicorn.Config(build(), host="127.0.0.1", port=cls.port,
                                                   log_level="error"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        for _ in range(100):
            try:
                if requests.get(cls.url + "/health", timeout=1).ok:
                    break
            except requests.RequestException:
                time.sleep(0.1)
        from product.vehicle_sim import VehicleNode
        cls.node = VehicleNode(config.vehicle_dir(VIN), cls.url)
        cls.node.startup()
        cls.tokens = {u: cls.login(u) for u in config.USERS}

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=5)
        for k, v in cls._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        cls._tmp.cleanup()

    # ------------------------------------------------------------ helpers
    @classmethod
    def login(cls, user):
        r = requests.post(cls.url + "/api/login",
                          json={"username": user, "password": cls.passwords[user]})
        assert r.status_code == 200, r.text
        return r.json()["token"]

    def call(self, user, method, path, **kw):
        headers = kw.pop("headers", {})
        headers["Authorization"] = "Bearer " + self.tokens[user]
        return requests.request(method, self.url + path, headers=headers, timeout=10, **kw)

    def release(self, version, ecu="ECU-A", hw="HW-A-REV2"):
        data = config.firmware_image(ecu, hw, version)
        r = self.call("bob", "POST", f"/artifacts?ecu_id={ecu}&hardware_id={hw}", data=data)
        self.assertEqual(r.status_code, 201, r.text)
        r = self.call("bob", "POST", "/releases",
                      json={"artifact_id": r.json()["artifact_id"], "version": version})
        rid = r.json()["release_id"]
        self.assertEqual(self.call("carol", "POST", f"/releases/{rid}/approve").status_code, 200)
        return rid

    def campaign(self, rid, targets=(VIN,)):
        r = self.call("dave", "POST", "/campaigns", json={
            "release_ids": [rid], "targets": list(targets),
            "policy": {"expires_in_s": 3600, "require_safe_state": True}})
        self.assertEqual(r.status_code, 201, r.text)
        cmp_id = r.json()["campaign_id"]
        self.assertEqual(self.call("dave", "POST", f"/campaigns/{cmp_id}/start").status_code, 200)
        return cmp_id

    def assignment(self, cmp_id, ecu="ECU-A"):
        cat = self.call("erin", "GET", "/api/catalog").json()
        c = next(c for c in cat["campaigns"] if c["campaign_id"] == cmp_id)
        return next(a for a in c["assignments"] if a["vehicle_id"] == VIN and a["ecu_id"] == ecu)

    def fleet_version(self, ecu="ECU-A"):
        fleet = self.call("dave", "GET", "/api/fleet").json()["vehicles"]
        return next(v for v in fleet if v["vehicle_id"] == VIN)["ecus"][ecu]["active_version"]

    # ------------------------------------------------------------ tests
    def test_1_login_and_security_headers(self):
        r = requests.post(self.url + "/api/login", json={"username": "bob", "password": "wrong"})
        self.assertEqual(r.status_code, 401)
        r = requests.get(self.url + "/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
        me = self.call("carol", "GET", "/api/me").json()
        self.assertEqual(me["roles"], ["release_approver"])
        self.assertEqual(requests.get(self.url + "/api/fleet").status_code, 401)

    def test_2_full_update_with_attacks(self):
        self.assertEqual(self.fleet_version(), 1)
        data = config.firmware_image("ECU-A", "HW-A-REV2", 2)
        art = self.call("bob", "POST", "/artifacts?ecu_id=ECU-A&hardware_id=HW-A-REV2",
                        data=data).json()
        rid = self.call("bob", "POST", "/releases", json={"artifact_id": art["artifact_id"],
                                                          "version": 2}).json()["release_id"]
        # separation of duties: the creator cannot approve, the operator cannot release
        self.assertEqual(self.call("bob", "POST", f"/releases/{rid}/approve").status_code, 403)
        self.assertEqual(self.call("dave", "POST", f"/releases/{rid}/approve").status_code, 403)
        self.assertEqual(self.call("carol", "POST", f"/releases/{rid}/approve").status_code, 200)

        first = self.campaign(rid)
        self.assertTrue(self.node.check()["ok"])
        out = self.node.attack("tampered-firmware")
        self.assertEqual(out["result"]["reason"], "DIGEST_MISMATCH")
        self.assertTrue(out["ecu_untouched"])
        self.assertEqual(self.assignment(first)["state"], "REJECTED")
        self.assertEqual(self.assignment(first)["reason"], "DIGEST_MISMATCH")

        second = self.campaign(rid)
        self.node.check()
        self.assertIn("staged in slot B", self.node.install()["message"])
        self.assertEqual(self.assignment(second)["state"], "STAGED")
        out = self.node.attack("drive-activation")
        self.assertEqual(out["result"]["status"], "POSTPONED")
        self.assertIn("SPEED_NONZERO", out["detail"])
        self.assertTrue(out["ecu_untouched"])
        self.assertTrue(self.node.activate("ECU-A")["ok"])
        self.assertEqual(self.assignment(second)["state"], "INSTALLED")
        self.assertTrue(self.node.health("ECU-A", True)["ok"])
        self.assertEqual(self.assignment(second)["state"], "CONFIRMED")
        self.assertEqual(self.fleet_version(), 2)
        self.assertEqual(self.node.ecus["ECU-A"].active_slot, "B")

    def test_3_forgery_attacks(self):
        expected = {"forged-metadata": "BAD_SIGNATURE", "attacker-key": "UNTRUSTED_KEY",
                    "malicious-keyset": "BAD_SIGNATURE"}
        for kind, reason in expected.items():
            out = self.node.attack(kind)
            self.assertEqual(out["result"]["reason"], reason, kind)
            self.assertTrue(out["ecu_untouched"], kind)
            self.assertTrue(out["trust_unchanged"], kind)

    def test_4_health_failure_rolls_back_then_replay_is_refused(self):
        rid = self.release(3)
        cmp_id = self.campaign(rid)
        self.node.check()
        self.node.install()
        self.node.activate("ECU-A")
        out = self.node.health("ECU-A", False)
        self.assertIn("rolled back", out["message"])
        self.assertEqual(self.assignment(cmp_id)["state"], "ROLLED_BACK")
        self.assertEqual(self.fleet_version(), 2)
        out = self.node.attack("replay-old")
        self.assertEqual(out["result"]["reason"], "REPLAYED_METADATA")
        self.assertTrue(out["ecu_untouched"])

    def test_5_incompatible_hardware_and_audit_chain(self):
        rid = self.release(4, ecu="ECU-B", hw="HW-B-REV1")
        r = self.call("dave", "POST", "/campaigns", json={
            "release_ids": [rid], "targets": ["VIN-DEMO-0003"],
            "policy": {"expires_in_s": 3600, "require_safe_state": True}})
        self.assertEqual(r.json()["code"], "INCOMPATIBLE_TARGET")
        audit = self.call("erin", "GET", "/audit").json()
        self.assertTrue(audit["chain_intact"])
        self.assertTrue(any(e["outcome"] == "DENIED" and e["action"] == "approve_release"
                            for e in audit["events"]))
        self.assertEqual(self.call("dave", "GET", "/audit").status_code, 403)

    def test_6_state_survives_restart(self):
        from product.server import build
        app = build()
        service = app.state.service
        self.assertTrue(service.audit.verify()[0])
        self.assertGreaterEqual(len(service._db["releases"]), 1)
        self.assertEqual(set(service._blobs), set(service._db["artifacts"]))


if __name__ == "__main__":
    unittest.main()
