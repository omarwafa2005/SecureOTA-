#!/usr/bin/env python3
"""Start the whole SecureOTA-V product with one command.

    cd phase2
    python -m product.demo            # add --reset to start from a fresh factory state

Starts the backend and console on :8000 and one simulated vehicle per fleet
entry on :8101, :8102, ... VIN-DEMO-0001 is manual (for the live demo); the
other vehicles install updates automatically so the fleet view moves.
Press Ctrl+C to stop everything.
"""
from __future__ import annotations

import argparse
import getpass
import os
import signal
import socket
import subprocess
import sys
import time

import requests

from . import config
from .provision import provision


def port_in_use(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait_for(url: str, seconds: float = 20) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        try:
            if requests.get(url, timeout=1).status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.3)
    return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run backend, console and simulated fleet")
    ap.add_argument("--reset", action="store_true", help="re-provision from scratch")
    ap.add_argument("--manual", action="store_true", help="no vehicle in auto mode")
    args = ap.parse_args(argv)

    if not config.passphrase_set():
        if not sys.stdin.isatty():
            raise SystemExit(f"Set {config.PASSPHRASE_ENV}.")
        os.environ[config.PASSPHRASE_ENV] = getpass.getpass(
            "Key passphrase (encrypts all private keys; use the same one every time): ")
    busy = [p for p in [8000] + [config.vehicle_port(v) for v in config.FLEET] if port_in_use(p)]
    if busy:
        raise SystemExit(f"Port(s) {busy} already in use. Stop the program using them (an old server?) and try again.")

    home = config.home()
    if args.reset or not (home / "backend" / "state.json").exists():
        print("Provisioning factory state ...")
        provision(reset=args.reset)

    def stop(_sig, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)       # stop the children on kill as well as Ctrl+C

    procs = []
    py = sys.executable
    try:
        procs.append(subprocess.Popen([py, "-m", "product.server"], cwd=config.PHASE2_ROOT))
        if not wait_for("http://127.0.0.1:8000/health"):
            raise SystemExit("Backend did not start")
        for i, vid in enumerate(sorted(config.FLEET)):
            cmd = [py, "-m", "product.vehicle_sim", vid]
            if i > 0 and not args.manual:
                cmd.append("--auto")
            procs.append(subprocess.Popen(cmd, cwd=config.PHASE2_ROOT))
        for vid in sorted(config.FLEET):
            wait_for(f"http://127.0.0.1:{config.vehicle_port(vid)}/api/state")
        print("\n" + "=" * 64)
        print(" SecureOTA-V is running")
        print("   Operator console : http://127.0.0.1:8000/")
        for i, vid in enumerate(sorted(config.FLEET)):
            mode = "manual" if i == 0 or args.manual else "auto"
            print(f"   Vehicle {vid}: http://127.0.0.1:{config.vehicle_port(vid)}/  ({mode})")
        print("\n" + (home / "credentials.txt").read_text(encoding="utf-8"))
        print(f" Sample firmware to upload: {home / 'sample_firmware'}")
        print(" Press Ctrl+C to stop.")
        print("=" * 64)
        while all(p.poll() is None for p in procs):
            time.sleep(1)
        print("A component stopped; shutting down.")
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    sys.exit(main())
