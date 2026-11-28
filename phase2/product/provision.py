#!/usr/bin/env python3
"""Factory provisioning for the runnable SecureOTA-V product.

Run once (from the phase2 folder):

    export SECUREOTA_KEY_PASSPHRASE='choose-a-long-passphrase'
    python -m product.provision

It creates, under SECUREOTA_HOME (default ~/.secureota, outside the repository):
  * the root key (offline/), used only here to sign the trusted key set
  * the release key (keys/), the only private key the backend loads
  * one vehicle key per vehicle, stored with that vehicle
  * the root-signed trusted key set (keyset.json), served to vehicles
  * console user accounts with random passwords (credentials.txt)
  * the demo fleet: every vehicle registered in the backend, every ECU
    provisioned with factory firmware v1 in slot A
  * sample firmware v2 and v3 files to upload from the console

All private keys are written encrypted with SECUREOTA_KEY_PASSPHRASE.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import shutil
import sys
import time

from oem_backend import Principal
from security import SigningService, TrustStore, public_hex
from vehicle.ecu import Ecu

from . import config
from .store import PersistentBackend, hash_password

OWNED = ("keys", "offline", "backend", "vehicles", "sample_firmware", "keyset.json",
         "credentials.txt")


def vehicle_key_id(vehicle_id: str) -> str:
    return "vehicle-key-" + vehicle_id


def provision(*, reset: bool = False, backend_url: str = "http://127.0.0.1:8000",
              quiet: bool = False) -> dict:
    if not config.passphrase_set():
        raise SystemExit(f"Set {config.PASSPHRASE_ENV} first; it encrypts every private key.")
    home = config.home()
    if (home / "backend" / "state.json").exists():
        if not reset:
            raise SystemExit(f"{home} is already provisioned. Use --reset to start over.")
        for name in OWNED:
            target = home / name
            if target.is_dir():
                shutil.rmtree(target)
            elif target.exists():
                target.unlink()
    home.mkdir(parents=True, exist_ok=True)
    log = (lambda *_: None) if quiet else print

    # 1. keys
    signer = SigningService()
    signer.generate(config.ROOT_KEY_ID, "root")
    signer.generate(config.RELEASE_KEY_ID, "release")
    for vid in config.FLEET:
        signer.generate(vehicle_key_id(vid), "vehicle")
    signer.export_key(config.ROOT_KEY_ID, home / "offline", repo_root=config.REPO_ROOT)
    signer.export_key(config.RELEASE_KEY_ID, home / "keys", repo_root=config.REPO_ROOT)
    log("keys: root (offline), release, and one vehicle key per vehicle - encrypted")

    # 2. root-signed trusted key set
    include = {config.RELEASE_KEY_ID: "release"}
    include.update({vehicle_key_id(v): "vehicle" for v in config.FLEET})
    keyset = signer.sign_keyset(version=1, expires_at=int(time.time()) + config.KEYSET_LIFETIME_S,
                                include=include, root_key_id=config.ROOT_KEY_ID)
    (home / "keyset.json").write_text(json.dumps(keyset, indent=2), encoding="utf-8")
    log("trusted key set v1 signed by the root key")

    # 3. console users and vehicle tokens
    backend_dir = home / "backend"
    backend_dir.mkdir(parents=True, exist_ok=True)
    users, creds = {}, []
    for name, roles in config.USERS.items():
        password = secrets.token_urlsafe(9)
        users[name] = {"roles": list(roles), "password": hash_password(password)}
        creds.append(f"{name:<6} {password:<14} {config.USER_TITLES[name]} ({', '.join(roles)})")
    (backend_dir / "users.json").write_text(json.dumps(users, indent=2), encoding="utf-8")
    (home / "credentials.txt").write_text(
        "SecureOTA-V console accounts (user  password  role)\n" + "\n".join(creds) + "\n",
        encoding="utf-8")
    vehicle_tokens, tokens = {}, {}
    for vid in config.FLEET:
        tokens[vid] = secrets.token_urlsafe(32)
        vehicle_tokens[hashlib.sha256(tokens[vid].encode()).hexdigest()] = {
            "name": "gw:" + vid, "roles": ["vehicle"], "vehicle_id": vid}
    (backend_dir / "vehicle_tokens.json").write_text(json.dumps(vehicle_tokens, indent=2),
                                                     encoding="utf-8")

    # 4. register the fleet in the backend
    backend = PersistentBackend(backend_dir, signer=signer, release_key_id=config.RELEASE_KEY_ID)
    factory = Principal("factory-provisioning", frozenset({"registrar"}))
    for n, (vid, ecus) in enumerate(config.FLEET.items(), start=1):
        backend.register_vehicle(factory, {
            "vehicle_id": vid,
            "ecus": [{"ecu_id": e, "hardware_id": hw} for e, hw in ecus.items()],
            "manifest_key_id": vehicle_key_id(vid),
            "manifest_public_key": public_hex(signer.public(vehicle_key_id(vid)))},
            f"provision-{n:04d}")

    # 5. vehicles: ECUs with factory firmware, trust store, vehicle key, config
    for vid, ecus in config.FLEET.items():
        vdir = config.vehicle_dir(vid)
        for ecu_id, hw in ecus.items():
            Ecu.provision(vdir / "ecus" / ecu_id, ecu_id=ecu_id, hardware_id=hw,
                          version=config.FACTORY_VERSION,
                          image=config.firmware_image(ecu_id, hw, config.FACTORY_VERSION))
        (vdir / "gateway").mkdir(parents=True, exist_ok=True)
        trust = TrustStore(root_key_id=config.ROOT_KEY_ID,
                           root_public=signer.public(config.ROOT_KEY_ID), state_dir=vdir / "gateway",
                           clock=time.time)
        reason = trust.apply(keyset)
        if reason:
            raise RuntimeError(f"factory key set rejected: {reason.value}")
        signer.export_key(vehicle_key_id(vid), vdir / "key", repo_root=config.REPO_ROOT)
        (vdir / "config.json").write_text(json.dumps({
            "vehicle_id": vid,
            "backend_url": backend_url,
            "token": tokens[vid],
            "root_key_id": config.ROOT_KEY_ID,
            "root_public_key": public_hex(signer.public(config.ROOT_KEY_ID)),
            "manifest_key_id": vehicle_key_id(vid),
            "ecus": ecus,
            "port": config.vehicle_port(vid),
        }, indent=2), encoding="utf-8")
        log(f"vehicle {vid}: {', '.join(f'{e} ({hw})' for e, hw in ecus.items())} at v1")

    # 6. sample firmware for the console upload form
    sample = home / "sample_firmware"
    sample.mkdir(parents=True, exist_ok=True)
    pairs = sorted({(e, hw) for ecus in config.FLEET.values() for e, hw in ecus.items()})
    for ecu_id, hw in pairs:
        for version in (2, 3):
            (sample / f"{ecu_id}_{hw}_v{version}.bin").write_bytes(
                config.firmware_image(ecu_id, hw, version))
    log(f"sample firmware: {sample}")
    log(f"console accounts: {home / 'credentials.txt'}")
    return {"home": str(home), "tokens": tokens}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--reset", action="store_true", help="delete existing product data first")
    ap.add_argument("--backend-url", default="http://127.0.0.1:8000",
                    help="URL the vehicles use to reach the backend")
    args = ap.parse_args(argv)
    provision(reset=args.reset, backend_url=args.backend_url)
    print("\n" + (config.home() / "credentials.txt").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
