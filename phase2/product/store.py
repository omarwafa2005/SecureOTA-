"""Durable backend state, user accounts and sessions for the runnable product.

PersistentBackend keeps every rule of oem_backend.BackendService (authorization,
transactions, one audit event per call, signing only approved releases) and
adds durability: after every call the data store and the hash-chained audit
trail are written atomically to disk, and artifact blobs are stored as files.
Restarting the server loses nothing except login sessions.

Read-only console views (fleet, catalog) check roles first and audit every
denial. Successful reads are not audited, because the console refreshes them
every few seconds and would flood the trail.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
import threading
import time
from pathlib import Path
from typing import Optional

from oem_backend import ApiError, AuditTrail, Authenticator, BackendService, Principal
from oem_backend.auth import ROLES
from vehicle.ecu import atomic_write

from .config import SESSION_LIFETIME_S

STAFF_ROLES = ("registrar", "release_creator", "release_approver", "campaign_operator",
               "auditor")
READ_MATRIX = {
    "view_fleet": STAFF_ROLES,
    "view_catalog": STAFF_ROLES,
}


class PersistentBackend(BackendService):
    STATE_FILE = "state.json"

    def __init__(self, data_dir, **kwargs):
        super().__init__(**kwargs)
        self._dir = Path(data_dir)
        self._blob_dir = self._dir / "blobs"
        self._blob_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        path = self._dir / self.STATE_FILE
        if path.exists():
            saved = json.loads(path.read_text(encoding="utf-8"))
            self._db = saved["db"]
            self.audit._raw.extend(saved["audit"])
            ok, bad = self.audit.verify(saved.get("audit_head"))
            if not ok:
                raise RuntimeError(f"audit chain broken at event {bad}; refusing to start")
            for aid in self._db["artifacts"]:
                self._blobs[aid] = (self._blob_dir / f"{aid}.bin").read_bytes()

    # ------------------------------------------------------------ persistence
    def _save(self) -> None:
        for aid, data in self._blobs.items():
            blob = self._blob_dir / f"{aid}.bin"
            if not blob.exists():
                atomic_write(blob, data)
        state = {"db": self._db, "audit": self.audit.events, "audit_head": self.audit.head()}
        atomic_write(self._dir / self.STATE_FILE, json.dumps(state, sort_keys=True).encode())

    def _op(self, p, action, obj, cid, fn, vehicle_id=None):
        with self._lock:
            try:
                return super()._op(p, action, obj, cid, fn, vehicle_id)
            finally:
                self._save()          # also persists DENIED / FAILED audit events

    # ------------------------------------------------------------ read views
    def _read(self, p: Principal, action: str, cid: str, fn):
        with self._lock:
            if not p.roles.intersection(READ_MATRIX[action]):
                self.audit.record(actor=p.name, action=action, obj="-", outcome="DENIED",
                                  correlation_id=cid)
                self._save()
                raise ApiError("FORBIDDEN")
            result = copy.deepcopy(fn())
            return result

    def fleet(self, p: Principal, cid: str) -> dict:
        def run():
            rows = []
            for v in sorted(self._db["vehicles"].values(), key=lambda v: v["vehicle_id"]):
                rows.append({"vehicle_id": v["vehicle_id"], "ecus": v["ecus"],
                             "last_manifest_at": v["last_manifest_at"],
                             "manifest_key_id": v["manifest_key_id"]})
            return {"vehicles": rows}
        return self._read(p, "view_fleet", cid, run)

    def catalog(self, p: Principal, cid: str) -> dict:
        def run():
            campaigns = []
            for c in self._db["campaigns"].values():
                rows = [a for a in self._db["assignments"].values()
                        if a["campaign_id"] == c["campaign_id"]]
                counts: dict[str, int] = {}
                for a in rows:
                    counts[a["state"]] = counts.get(a["state"], 0) + 1
                campaigns.append({**{k: c[k] for k in ("campaign_id", "release_ids", "targets",
                                                         "policy", "ecu_order", "state",
                                                         "created_by")},
                                  "counts": counts,
                                  "assignments": [{k: a[k] for k in (
                                      "vehicle_id", "ecu_id", "state", "reason", "history",
                                      "metadata_version")} for a in rows]})
            return {"artifacts": list(self._db["artifacts"].values()),
                    "releases": list(self._db["releases"].values()),
                    "campaigns": campaigns}
        return self._read(p, "view_catalog", cid, run)


# ---------------------------------------------------------------- passwords
def hash_password(password: str, salt: Optional[bytes] = None) -> dict:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1)
    return {"salt": salt.hex(), "scrypt": digest.hex()}


def check_password(password: str, record: dict) -> bool:
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(record["salt"]),
                            n=2 ** 14, r=8, p=1)
    return hmac.compare_digest(digest.hex(), record["scrypt"])


class SessionAuthenticator(Authenticator):
    """Bearer tokens with expiry for console sessions; long-lived vehicle tokens.

    Only SHA-256 hashes of tokens are held. Vehicle token hashes come from
    provisioning (backend/vehicle_tokens.json); session tokens are created at
    login and expire after SESSION_LIFETIME_S.
    """

    MAX_FAILURES = 5
    LOCKOUT_S = 60

    def __init__(self, users_file: Path, vehicle_tokens_file: Path, clock=time.time):
        super().__init__()
        self._clock = clock
        self._expires: dict[str, float] = {}
        self._failures: dict[str, list] = {}
        self._users = json.loads(Path(users_file).read_text(encoding="utf-8"))
        for digest, entry in json.loads(Path(vehicle_tokens_file).read_text(encoding="utf-8")).items():
            self._by_hash[digest] = Principal(entry["name"], frozenset(entry["roles"]),
                                              entry.get("vehicle_id"))

    def login(self, username: str, password: str) -> Optional[dict]:
        now = self._clock()
        fails = [t for t in self._failures.get(username, []) if now - t < self.LOCKOUT_S]
        self._failures[username] = fails
        if len(fails) >= self.MAX_FAILURES:
            raise ApiError("FORBIDDEN", "ACCOUNT_LOCKED")
        user = self._users.get(username)
        if user is None or not check_password(password, user["password"]):
            fails.append(now)
            return None
        self._failures.pop(username, None)
        roles = frozenset(r for r in user["roles"] if r in ROLES)
        token = secrets.token_urlsafe(32)
        self.add(token, Principal(username, roles))
        digest = hashlib.sha256(token.encode()).hexdigest()
        self._expires[digest] = now + SESSION_LIFETIME_S
        return {"token": token, "user": username, "roles": sorted(roles),
                "expires_at": int(now + SESSION_LIFETIME_S)}

    def logout(self, token: str) -> None:
        digest = hashlib.sha256(token.encode()).hexdigest()
        if digest in self._expires:
            self._expires.pop(digest)
            self._by_hash.pop(digest, None)

    def authenticate(self, token):
        if token:
            digest = hashlib.sha256(token.encode()).hexdigest()
            exp = self._expires.get(digest)
            if exp is not None and exp <= self._clock():
                self._expires.pop(digest)
                self._by_hash.pop(digest, None)
        return super().authenticate(token)
