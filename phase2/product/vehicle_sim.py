#!/usr/bin/env python3
"""Simulated vehicle with a live dashboard, talking to the backend over HTTP.

Run (from the phase2 folder, after provisioning and with the server running):

    python -m product.vehicle_sim VIN-DEMO-0001          # http://127.0.0.1:8101
    python -m product.vehicle_sim VIN-DEMO-0002 --auto   # installs updates by itself

The vehicle uses the Phase 2 gateway and ECUs unchanged: it trusts only
release keys from a key set signed by the factory-provisioned root key,
verifies every signed field, downloads with bounded timeouts, checks length
and SHA-256, stages to the inactive A/B slot, activates only in a safe state,
and rolls back when the health check fails or does not arrive in time.

The dashboard also has an attack panel. Each attack is run against the real
gateway of this vehicle and shows the gateway's rejection reason and that the
ECU state did not change.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Optional

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from security import SigningService, TrustStore
from security.keys import load_public, make_keyset, sign_keyset
from vehicle import AuditLog, Ecu, Gateway, Reason, UpdateState, VehicleConditions
from vehicle.ecu import atomic_write
from vehicle.metadata import sign_envelope

from . import config
from .server import SECURITY_HEADERS

HEALTH_TIMEOUT_S = 120
CHUNK = 64 * 1024
LOG_KEEP = 200
AUTO_CHECK_S = 10

ATTACKS = {
    "tampered-firmware": {
        "title": "Tampered firmware in transit",
        "story": "An attacker on the network changes one byte of the firmware while it downloads. "
                 "The signed metadata is genuine.",
        "control": "SHA-256 digest in the signed metadata (SR-02)",
        "needs": "pending"},
    "forged-metadata": {
        "title": "Forged update metadata",
        "story": "The attacker edits a genuine signed offer: higher version, digest of their own "
                 "image. The original signature is kept.",
        "control": "Ed25519 signature over every field (SR-03)",
        "needs": None},
    "attacker-key": {
        "title": "Update signed with the attacker's own key",
        "story": "The attacker builds a complete, correctly signed offer, but with a key the "
                 "vehicle was never told to trust.",
        "control": "Only release keys from the root-signed key set are trusted (SR-04, SR-17)",
        "needs": None},
    "malicious-keyset": {
        "title": "Fake key set that trusts the attacker",
        "story": "The attacker sends a new trusted key set that adds their key, claiming to be "
                 "the root key.",
        "control": "Key sets must verify under the factory root key (SR-16)",
        "needs": None},
    "replay-old": {
        "title": "Replay of an old, genuine update",
        "story": "The attacker re-sends an older offer that was once valid, to push the ECU "
                 "back to old firmware.",
        "control": "metadata_version replay check and anti-rollback (SR-06, SR-07)",
        "needs": "history"},
    "drive-activation": {
        "title": "Activation while driving",
        "story": "A staged update is triggered while the car is moving at 80 km/h in gear D.",
        "control": "Activation safety policy (SAF-03, SAF-04)",
        "needs": "staged"},
}


def _cid() -> str:
    return uuid.uuid4().hex


class VehicleNode:
    def __init__(self, vdir: Path, backend_url: Optional[str] = None, auto: bool = False,
                 health_timeout_s: float = HEALTH_TIMEOUT_S):
        self.dir = Path(vdir)
        cfg = json.loads((self.dir / "config.json").read_text(encoding="utf-8"))
        self.cfg = cfg
        self.vehicle_id = cfg["vehicle_id"]
        self.backend_url = (backend_url or cfg["backend_url"]).rstrip("/")
        self.lock = threading.RLock()
        self.http = requests.Session()
        self.http.headers["Authorization"] = "Bearer " + cfg["token"]
        self.backend_online = None
        self.last_error = None

        log_path = self.dir / "vehicle_audit.jsonl"
        self.audit = AuditLog(log_path)
        self.recent = deque(maxlen=LOG_KEEP)
        if log_path.exists():
            for line in log_path.read_text(encoding="utf-8").splitlines()[-LOG_KEEP:]:
                try:
                    self.recent.append(json.loads(line))
                except ValueError:
                    pass
        original_record = self.audit.record

        def record(*a, **kw):
            event = original_record(*a, **kw)
            self.recent.append(event)
            return event
        self.audit.record = record

        self.ecus = {e: Ecu(self.dir / "ecus" / e, audit=self.audit,
                            health_timeout_s=health_timeout_s) for e in sorted(cfg["ecus"])}
        self.trust = TrustStore(root_key_id=cfg["root_key_id"],
                                root_public=load_public(cfg["root_public_key"]),
                                state_dir=self.dir / "gateway", clock=time.time)
        keys = SigningService()
        kid = keys.load_key(self.dir / "key" / f"{cfg['manifest_key_id']}.vehicle.pem",
                            repo_root=config.REPO_ROOT)
        self._manifest_key = keys.provision_vehicle_key(kid)
        self._last_manifest = 0
        self._last_auto_check = 0.0
        self._state_path = self.dir / "sim_state.json"
        if self._state_path.exists():
            self.state = json.loads(self._state_path.read_text(encoding="utf-8"))
        else:
            self.state = {"conditions": {"speed_kph": 0, "gear": "P", "battery_v": 12.6,
                                         "ignition": "ON"},
                          "pending": [], "assignments": {}, "history": {},
                          "activated_at": {}, "auto": auto}
        if auto:
            self.state["auto"] = True
        self.gateway = self._make_gateway()

    # ------------------------------------------------------------ plumbing
    def _make_gateway(self) -> Gateway:
        return Gateway(vehicle_id=self.vehicle_id, ecus=self.ecus.values(),
                       trusted_keys=self.trust.keys_for("release"),
                       revoked_key_ids=self.trust.revoked, state_dir=self.dir / "gateway",
                       manifest_key=self._manifest_key,
                       manifest_key_id=self.cfg["manifest_key_id"], audit=self.audit)

    def _save(self) -> None:
        atomic_write(self._state_path, json.dumps(self.state, sort_keys=True).encode())

    def _log(self, cid: str, action: str, outcome: str, **fields) -> None:
        self.audit.record(cid, "vehicle", action, outcome, **fields)

    def _call(self, method: str, path: str, cid: str, body=None, stream: bool = False):
        headers = {"X-Correlation-ID": cid}
        try:
            resp = self.http.request(method, self.backend_url + path, json=body, headers=headers,
                                     timeout=(5, 15), stream=stream)
        except requests.RequestException:
            self.backend_online = False
            self.last_error = "Backend unreachable"
            raise ConnectionError("NETWORK_ERROR") from None
        self.backend_online = True
        return resp

    def _json(self, method: str, path: str, cid: str, body=None) -> tuple[int, dict]:
        resp = self._call(method, path, cid, body)
        try:
            data = resp.json()
        except ValueError:
            data = {}
        return resp.status_code, data

    def _fetch(self, cid: str):
        def fetch(artifact_id: str, _sha256: str):
            resp = self._call("GET", f"/artifacts/{artifact_id}", cid, stream=True)
            if resp.status_code != 200:
                resp.close()
                raise ConnectionError("DOWNLOAD_REFUSED")
            try:
                for chunk in resp.iter_content(CHUNK):
                    yield chunk
            except requests.RequestException:
                raise ConnectionError("NETWORK_ERROR") from None
            finally:
                resp.close()
        return fetch

    def _report(self, cid: str, ecu_id: str, outcome: str, reason: str = "") -> None:
        a = self.state["assignments"].get(ecu_id)
        if not a:
            return
        body = {"event_id": "evt-" + uuid.uuid4().hex[:16], "campaign_id": a["campaign_id"],
                "ecu_id": ecu_id, "outcome": outcome, "metadata_version": a["metadata_version"]}
        if reason:
            body["reason"] = reason[:64]
        try:
            status, data = self._json("POST", f"/vehicles/{self.vehicle_id}/events", cid, body)
        except ConnectionError:
            self._log(cid, "report", "NOT_DELIVERED", ecu_id=ecu_id, outcome_reported=outcome)
            return
        self._log(cid, "report", "DELIVERED" if status == 200 else f"REFUSED_{data.get('code')}",
                  ecu_id=ecu_id, outcome_reported=outcome)
        if outcome in ("CONFIRMED", "ROLLED_BACK", "REJECTED"):
            self.state["assignments"].pop(ecu_id, None)
            self.state["activated_at"].pop(ecu_id, None)

    def send_manifest(self, cid: str) -> None:
        wait = self._last_manifest + 1 - time.time()
        if wait > 0:
            time.sleep(wait)                     # generated_at must strictly increase
        envelope = self.gateway.build_manifest(cid)
        self._last_manifest = envelope["signed"]["generated_at"]
        try:
            status, data = self._json("POST", f"/vehicles/{self.vehicle_id}/manifest", cid,
                                      envelope)
        except ConnectionError:
            return
        if status != 200:
            self._log(cid, "manifest", "REFUSED", code=data.get("code"))

    # ------------------------------------------------------------ actions
    def sync_keyset(self, cid: Optional[str] = None) -> str:
        cid = cid or _cid()
        with self.lock:
            status, data = self._json("GET", "/keyset", cid)
            if status != 200:
                return "UNAVAILABLE"
            reason = self.trust.apply(data.get("keyset"))
            if reason is None:
                self.gateway = self._make_gateway()
                self._log(cid, "keyset", "UPDATED", version=self.trust.version)
                return "UPDATED"
            if reason is Reason.REPLAYED_METADATA:
                return "CURRENT"
            self._log(cid, "keyset", "REJECTED", reason=reason.value)
            return reason.value

    def startup(self) -> None:
        cid = _cid()
        try:
            self.sync_keyset(cid)
            with self.lock:
                self.send_manifest(cid)
        except ConnectionError:
            pass

    def check(self, cid: Optional[str] = None) -> dict:
        cid = cid or _cid()
        with self.lock:
            status, data = self._json("GET", f"/vehicles/{self.vehicle_id}/instructions", cid)
            if status != 200:
                self._log(cid, "check", "REFUSED", code=data.get("code"))
                return {"ok": False, "message": f"Backend refused: {data.get('code')}"}
            self.state["pending"] = data["bundles"]
            n = sum(len(b["targets"]) for b in data["bundles"])
            self._log(cid, "check", "OFFERS_RECEIVED", count=n)
            self._save()
            return {"ok": True, "message": f"{n} update(s) offered" if n else "No updates"}

    def install(self, cid: Optional[str] = None) -> dict:
        """Verify, download and stage every pending offer; report each outcome."""
        cid = cid or _cid()
        with self.lock:
            bundles = self.state["pending"]
            if not bundles:
                return {"ok": False, "message": "No pending update. Check for updates first."}
            summary = []
            for bundle in bundles:
                results = self.gateway.process_bundle(bundle, self._fetch(cid), cid)
                for env in bundle["targets"]:
                    s = env["signed"]
                    ecu_id = s["ecu_id"]
                    r = results.get(ecu_id) or results["*"]
                    self.state["assignments"][ecu_id] = {"campaign_id": bundle["campaign_id"],
                                                         "metadata_version": s["metadata_version"],
                                                         "version": s["version"]}
                    if r.ok and r.reason is Reason.ALREADY_APPLIED:
                        summary.append(f"{ecu_id}: already staged")
                        continue
                    hist = self.state["history"].setdefault(ecu_id, [])
                    if r.ok:
                        hist.append(env)
                        del hist[:-5]
                    self._report(cid, ecu_id, "STAGED" if r.ok else "REJECTED",
                                 "" if r.ok else r.reason.value)
                    summary.append(f"{ecu_id} v{s['version']}: "
                                   f"{'staged in slot ' + self.ecus[ecu_id].inactive_slot if r.ok else 'REJECTED ' + r.reason.value}")
            self.state["pending"] = []
            self.send_manifest(cid)
            self._save()
            return {"ok": True, "message": "; ".join(summary)}

    def conditions(self) -> VehicleConditions:
        c = self.state["conditions"]
        return VehicleConditions(speed_kph=c["speed_kph"], gear=c["gear"],
                                 battery_v=c["battery_v"], ignition=c["ignition"])

    def set_conditions(self, body: dict) -> dict:
        with self.lock:
            c = dict(self.state["conditions"])
            try:
                if "speed_kph" in body:
                    c["speed_kph"] = max(0.0, min(250.0, float(body["speed_kph"])))
                if "battery_v" in body:
                    c["battery_v"] = max(9.0, min(15.0, float(body["battery_v"])))
            except (TypeError, ValueError):
                return {"ok": False, "message": "Invalid number"}
            if body.get("gear") in ("P", "R", "N", "D"):
                c["gear"] = body["gear"]
            if body.get("ignition") in ("OFF", "ACC", "ON"):
                c["ignition"] = body["ignition"]
            self.state["conditions"] = c
            self._save()
            return {"ok": True, "message": "Vehicle conditions updated"}

    def activate(self, ecu_id: str, cid: Optional[str] = None,
                 conditions: Optional[VehicleConditions] = None) -> dict:
        cid = cid or _cid()
        with self.lock:
            if ecu_id not in self.ecus:
                return {"ok": False, "message": "Unknown ECU"}
            r = self.gateway.activate(ecu_id, conditions or self.conditions(), cid)
            if r.ok:
                self.state["activated_at"][ecu_id] = time.time()
                self._report(cid, ecu_id, "INSTALLED")
                slot = self.ecus[ecu_id].boot(cid)
                msg = f"{ecu_id}: switched to slot {slot}, booting. Waiting for health check."
            elif r.reason is Reason.ACTIVATION_POSTPONED:
                self._report(cid, ecu_id, "POSTPONED", ",".join(r.detail))
                msg = f"{ecu_id}: activation postponed - {', '.join(r.detail)}"
            else:
                msg = f"{ecu_id}: {r.reason.value}"
            self.send_manifest(cid)
            self._save()
            return {"ok": r.ok, "message": msg, "reason": r.reason.value,
                    "detail": list(r.detail)}

    def health(self, ecu_id: str, healthy: bool, cid: Optional[str] = None) -> dict:
        cid = cid or _cid()
        with self.lock:
            ecu = self.ecus.get(ecu_id)
            if ecu is None:
                return {"ok": False, "message": "Unknown ECU"}
            r = ecu.confirm_health(healthy, cid)
            if r.ok:
                self._report(cid, ecu_id, "CONFIRMED")
                msg = f"{ecu_id}: v{ecu.active_version} confirmed in slot {ecu.active_slot}"
            elif r.reason is Reason.HEALTH_FAILED:
                self._report(cid, ecu_id, "ROLLED_BACK", "HEALTH_CHECK_FAILED")
                msg = (f"{ecu_id}: health check failed - rolled back to v{ecu.active_version} "
                       f"in slot {ecu.active_slot}")
            else:
                msg = f"{ecu_id}: {r.reason.value}"
            self.send_manifest(cid)
            self._save()
            return {"ok": r.ok, "message": msg}

    def reboot(self, ecu_id: str, cid: Optional[str] = None) -> dict:
        """Simulate a crash/reboot. Too many boots without confirmation roll back."""
        cid = cid or _cid()
        with self.lock:
            ecu = self.ecus.get(ecu_id)
            if ecu is None:
                return {"ok": False, "message": "Unknown ECU"}
            before = ecu.update_state
            slot = ecu.boot(cid)
            if before is UpdateState.INSTALLED and ecu.update_state is UpdateState.ROLLED_BACK:
                self._report(cid, ecu_id, "ROLLED_BACK", "BOOT_ATTEMPTS_EXCEEDED")
                msg = f"{ecu_id}: boot limit exceeded - rolled back to slot {slot}"
            elif ecu.update_state is UpdateState.INSTALLED:
                msg = (f"{ecu_id}: rebooted into slot {slot} "
                       f"(attempt {ecu.boot_attempts} of {ecu.max_boot_attempts})")
            else:
                msg = f"{ecu_id}: rebooted into slot {slot}"
            self.send_manifest(cid)
            self._save()
            return {"ok": True, "message": msg}

    def tick(self) -> None:
        """Background work: health watchdog and auto mode."""
        with self.lock:
            now = time.time()
            for ecu_id, ecu in self.ecus.items():
                started = self.state["activated_at"].get(ecu_id)
                if started and ecu.watchdog(now - started, _cid()):
                    cid = _cid()
                    self._report(cid, ecu_id, "ROLLED_BACK", "HEALTH_TIMEOUT")
                    self.send_manifest(cid)
                    self._save()
        if not self.state.get("auto") or time.time() - self._last_auto_check < AUTO_CHECK_S:
            return
        self._last_auto_check = time.time()
        try:
            self.check()
            if self.state["pending"]:
                self.install()
            for ecu_id, ecu in self.ecus.items():
                if ecu.update_state is UpdateState.STAGED:
                    self.activate(ecu_id)
                elif (ecu.update_state is UpdateState.INSTALLED
                      and time.time() - self.state["activated_at"].get(ecu_id, 0) > 4):
                    self.health(ecu_id, True)
        except ConnectionError:
            pass

    def set_auto(self, on: bool) -> dict:
        with self.lock:
            self.state["auto"] = bool(on)
            self._save()
        return {"ok": True, "message": "Auto mode " + ("on" if on else "off")}

    # ------------------------------------------------------------ attacks
    def _snapshots(self) -> dict:
        snap = {e: ecu.snapshot() for e, ecu in self.ecus.items()}
        snap["_trust"] = self.trust.version
        snap["_keys"] = sorted(self.trust.keys_for("release"))
        return snap

    def _template(self) -> Optional[dict]:
        for bundle in self.state["pending"]:
            if bundle["targets"]:
                return bundle["targets"][0]
        for hist in self.state["history"].values():
            if hist:
                return hist[-1]
        return None

    def attack(self, kind: str) -> dict:
        if kind not in ATTACKS:
            return {"ok": False, "message": "Unknown attack"}
        spec = ATTACKS[kind]
        cid = _cid()
        with self.lock:
            before = self._snapshots()
            self._log(cid, "attack", "STARTED", attack=kind)
            outcome = self._run_attack(kind, cid)
            if outcome.get("skipped"):
                return {"ok": False, "message": outcome["message"], "attack": kind, **spec}
            after = self._snapshots()
            untouched = all(before[e] == after[e] for e in self.ecus)
            self._save()
            return {"ok": True, "attack": kind, **spec, **outcome,
                    "ecu_untouched": untouched, "trust_unchanged":
                    before["_trust"] == after["_trust"] and before["_keys"] == after["_keys"],
                    "correlation_id": cid}

    def _run_attack(self, kind: str, cid: str) -> dict:
        malicious = b"MALWARE" * 4096
        if kind == "tampered-firmware":
            bundle = next((b for b in self.state["pending"] if b["targets"]), None)
            if not bundle:
                return {"skipped": True, "message": "Needs a pending update: start a campaign "
                        "for this vehicle in the console, then press Check for updates."}
            env = bundle["targets"][0]
            real = self._fetch(cid)

            def tampered(artifact_id, sha):
                first = True
                for chunk in real(artifact_id, sha):
                    if first and chunk:
                        chunk = bytes([chunk[0] ^ 0xFF]) + chunk[1:]
                        first = False
                    yield chunk
            r = self.gateway.process_update(env, tampered, cid, bundle["campaign_id"])
            ecu_id = env["signed"]["ecu_id"]
            self.state["assignments"][ecu_id] = {"campaign_id": bundle["campaign_id"],
                                                 "metadata_version":
                                                     env["signed"]["metadata_version"],
                                                 "version": env["signed"]["version"]}
            self._report(cid, ecu_id, "REJECTED", r.reason.value)
            bundle["targets"] = [t for t in bundle["targets"] if t is not env]
            self.state["pending"] = [b for b in self.state["pending"] if b["targets"]]
            return {"result": r.public(), "reported": True,
                    "message": "The gateway downloaded the image, computed its SHA-256 and "
                               "rejected it before anything was written to the ECU. The backend "
                               "was told (assignment REJECTED)."}

        template = self._template() or {"signed": {
            "artifact_id": "art-0000000000000000", "campaign_id": "CMP-9999",
            "vehicle_id": self.vehicle_id, "ecu_id": sorted(self.ecus)[0],
            "hardware_id": self.ecus[sorted(self.ecus)[0]].hardware_id, "version": 2,
            "metadata_version": 1, "length": 1, "sha256": "0" * 64,
            "expires_at": int(time.time()) + 3600}, "key_id": config.RELEASE_KEY_ID,
            "sig": "00" * 64}
        payload = copy.deepcopy(template["signed"])
        payload.update(version=payload["version"] + 50,
                       metadata_version=payload["metadata_version"] + 1000,
                       length=len(malicious), sha256=hashlib.sha256(malicious).hexdigest(),
                       expires_at=int(time.time()) + 3600)

        def serve_malware(_aid, _sha):
            yield malicious

        if kind == "forged-metadata":
            forged = {"signed": payload, "key_id": template["key_id"], "sig": template["sig"]}
            r = self.gateway.process_update(forged, serve_malware, cid)
            return {"result": r.public(), "message": "Changing any signed field invalidates the "
                    "Ed25519 signature, so the offer was rejected before any download."}
        if kind == "attacker-key":
            attacker = Ed25519PrivateKey.generate()
            env = sign_envelope(payload, attacker, "release-key-attacker")
            r = self.gateway.process_update(env, serve_malware, cid)
            return {"result": r.public(), "message": "The signature is mathematically valid, "
                    "but the key is not in the root-signed key set, so it is not trusted."}
        if kind == "malicious-keyset":
            attacker = Ed25519PrivateKey.generate()
            fake = sign_keyset(make_keyset(version=self.trust.version + 100,
                                           expires_at=int(time.time()) + 3600,
                                           keys={"release-key-attacker":
                                                 ("release", attacker.public_key())}),
                               attacker, self.cfg["root_key_id"])
            reason = self.trust.apply(fake)
            self._log(cid, "keyset", "REJECTED" if reason else "UPDATED",
                      reason=reason.value if reason else None)
            return {"result": {"status": "REJECTED" if reason else "OK",
                               "reason": reason.value if reason else "OK",
                               "correlation_id": cid},
                    "message": "The key set does not verify under the root public key that was "
                               "provisioned at the factory, so the trusted keys stay the same."}
        if kind == "replay-old":
            for ecu_id, hist in self.state["history"].items():
                accepted = self.gateway.accepted_metadata_version(ecu_id)
                old = [e for e in hist if e["signed"]["metadata_version"] < accepted]
                if old:
                    r = self.gateway.process_update(old[0], self._fetch(cid), cid)
                    return {"result": r.public(), "message": f"The offer for {ecu_id} "
                            f"v{old[0]['signed']['version']} is genuinely signed, but its "
                            f"metadata_version is older than the last accepted one "
                            f"({accepted}), so it is a replay."}
            return {"skipped": True, "message": "Needs at least two installed updates on one "
                    "ECU (for example v2 then v3), so there is an old offer to replay."}
        if kind == "drive-activation":
            staged = [e for e, ecu in self.ecus.items() if ecu.update_state is UpdateState.STAGED]
            if not staged:
                return {"skipped": True, "message": "Needs a staged update: Check for updates, "
                        "then Download and verify."}
            moving = VehicleConditions(speed_kph=80, gear="D", battery_v=12.6, ignition="ON")
            r = self.gateway.activate(staged[0], moving, cid)
            if r.reason is Reason.ACTIVATION_POSTPONED:
                self._report(cid, staged[0], "POSTPONED", ",".join(r.detail))
            return {"result": r.public(), "detail": list(r.detail),
                    "message": f"{staged[0]} stays on its current slot. The staged update waits "
                               f"until the vehicle is parked."}
        return {"skipped": True, "message": "Unknown attack"}

    # ------------------------------------------------------------ view
    def view(self) -> dict:
        with self.lock:
            ecus = []
            for ecu_id, ecu in self.ecus.items():
                slots = {}
                for s in ("A", "B"):
                    rec = ecu.slot_record(s)
                    slots[s] = None if not rec else {
                        "version": rec["version"], "sha256": rec["sha256"][:12],
                        "valid": ecu.slot_image_valid(s)}
                started = self.state["activated_at"].get(ecu_id)
                ecus.append({
                    "ecu_id": ecu_id, "title": config.ECU_TITLES.get(ecu_id, ecu_id),
                    "hardware_id": ecu.hardware_id, "active_slot": ecu.active_slot,
                    "confirmed_slot": ecu.confirmed_slot, "update_state": ecu.update_state.value,
                    "staged_version": ecu.staged_version, "active_version": ecu.active_version,
                    "trusted_min_version": ecu.trusted_min_version,
                    "boot_attempts": ecu.boot_attempts, "max_boot_attempts": ecu.max_boot_attempts,
                    "slots": slots, "assignment": self.state["assignments"].get(ecu_id),
                    "health_deadline": (started + ecu.health_timeout_s) if started else None,
                    "accepted_metadata_version": self.gateway.accepted_metadata_version(ecu_id)})
            pending = [dict(env["signed"], campaign_id=b["campaign_id"])
                       for b in self.state["pending"] for env in b["targets"]]
            replay_ready = any(any(e["signed"]["metadata_version"]
                                   < self.gateway.accepted_metadata_version(k) for e in h)
                               for k, h in self.state["history"].items())
            return {"vehicle_id": self.vehicle_id, "backend_url": self.backend_url,
                    "backend_online": self.backend_online, "trust_version": self.trust.version,
                    "trusted_release_keys": sorted(self.trust.keys_for("release")),
                    "conditions": self.state["conditions"],
                    "blockers": list(self.ecus[sorted(self.ecus)[0]].policy
                                     .blocking_reasons(self.conditions())),
                    "auto": bool(self.state.get("auto")), "ecus": ecus, "pending": pending,
                    "attacks": [{"id": k, **v, "ready": (
                        v["needs"] is None
                        or (v["needs"] == "pending" and bool(pending))
                        or (v["needs"] == "staged" and any(
                            e["update_state"] == "STAGED" for e in ecus))
                        or (v["needs"] == "history" and replay_ready))}
                        for k, v in ATTACKS.items()],
                    "log": list(self.recent)[-60:][::-1], "now": time.time()}


def build_app(node: VehicleNode) -> FastAPI:
    app = FastAPI(title=f"SecureOTA-V vehicle {node.vehicle_id}", docs_url=None, redoc_url=None,
                  openapi_url=None)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    def run(fn, *args):
        try:
            return JSONResponse(fn(*args))
        except ConnectionError:
            return JSONResponse({"ok": False, "message": "Backend unreachable"}, status_code=502)

    async def body(request: Request) -> dict:
        try:
            data = json.loads(await request.body() or b"{}")
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    @app.get("/")
    def index():
        return FileResponse(config.STATIC_DIR / "vehicle.html")

    app.mount("/static", StaticFiles(directory=config.STATIC_DIR), name="static")

    @app.get("/api/state")
    def state():
        return JSONResponse(node.view())

    @app.post("/api/check")
    def check():
        return run(node.check)

    @app.post("/api/install")
    def install():
        return run(node.install)

    @app.post("/api/conditions")
    async def conditions(request: Request):
        return run(node.set_conditions, await body(request))

    @app.post("/api/auto")
    async def auto(request: Request):
        return run(node.set_auto, (await body(request)).get("on") is True)

    @app.post("/api/ecu/{ecu_id}/activate")
    def activate(ecu_id: str):
        return run(node.activate, ecu_id)

    @app.post("/api/ecu/{ecu_id}/health")
    async def health(ecu_id: str, request: Request):
        return run(node.health, ecu_id, (await body(request)).get("healthy") is True)

    @app.post("/api/ecu/{ecu_id}/reboot")
    def reboot(ecu_id: str):
        return run(node.reboot, ecu_id)

    @app.post("/api/keyset/sync")
    def sync():
        return run(lambda: {"ok": True, "message": "Key set " + node.sync_keyset()})

    @app.post("/api/attack/{kind}")
    def attack(kind: str):
        return run(node.attack, kind)

    return app


def run_ticker(node: VehicleNode, every: float = 3.0) -> threading.Thread:
    def loop():
        while True:
            try:
                node.tick()
            except Exception as exc:        # keep the vehicle alive; record the failure
                node.last_error = type(exc).__name__
            time.sleep(every)
    t = threading.Thread(target=loop, daemon=True, name=f"tick-{node.vehicle_id}")
    t.start()
    return t


def main(argv=None) -> int:
    import uvicorn

    ap = argparse.ArgumentParser(description="SecureOTA-V simulated vehicle")
    ap.add_argument("vehicle_id", choices=sorted(config.FLEET))
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int)
    ap.add_argument("--backend-url", help="override the URL stored at provisioning")
    ap.add_argument("--auto", action="store_true", help="install offered updates automatically")
    args = ap.parse_args(argv)
    if not config.passphrase_set():
        raise SystemExit(f"Set {config.PASSPHRASE_ENV} to unlock the vehicle key.")
    vdir = config.vehicle_dir(args.vehicle_id)
    if not (vdir / "config.json").exists():
        raise SystemExit("Not provisioned. Run: python -m product.provision")
    import os
    node = VehicleNode(vdir, args.backend_url or os.environ.get("SECUREOTA_BACKEND_URL"),
                       auto=args.auto)
    node.startup()
    run_ticker(node)
    port = args.port or node.cfg["port"]
    print(f"Vehicle {node.vehicle_id}: http://{args.host}:{port}/")
    uvicorn.run(build_app(node), host=args.host, port=port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
