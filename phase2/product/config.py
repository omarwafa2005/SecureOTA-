"""Shared configuration for the runnable SecureOTA-V product.

Everything that holds secrets or runtime state lives under SECUREOTA_HOME
(default ~/.secureota), which is outside the source tree. Private keys are
stored encrypted with the passphrase in SECUREOTA_KEY_PASSPHRASE (SR-10).

Layout of SECUREOTA_HOME:
    keys/                 release key (encrypted PEM) - loaded by the backend
    offline/              root key (encrypted PEM) - used only by provisioning
    backend/              backend state.json, artifact blobs, users, vehicle tokens
    keyset.json           root-signed trusted key set served to vehicles
    vehicles/<VIN>/       one folder per simulated vehicle (ECUs, gateway, trust store,
                          vehicle key, config.json with its backend token)
    sample_firmware/      example firmware files to upload from the console
    credentials.txt       console user names and passwords created by provisioning
"""
from __future__ import annotations

import os
from pathlib import Path

PHASE2_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = PHASE2_ROOT.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"

PASSPHRASE_ENV = "SECUREOTA_KEY_PASSPHRASE"
HOME_ENV = "SECUREOTA_HOME"

ROOT_KEY_ID = "root-key-1"
RELEASE_KEY_ID = "release-key-1"
KEYSET_LIFETIME_S = 365 * 24 * 3600
SESSION_LIFETIME_S = 8 * 3600

# Console users: name -> roles (separation of duties, SR-18).
USERS = {
    "alice": ("registrar",),
    "bob": ("release_creator",),
    "carol": ("release_approver",),
    "dave": ("campaign_operator",),
    "erin": ("auditor",),
}
USER_TITLES = {
    "alice": "Vehicle registrar",
    "bob": "Release engineer",
    "carol": "Release approver",
    "dave": "Campaign operator",
    "erin": "Security auditor",
}

# Demo fleet. VIN-DEMO-0003 carries an older ECU-A hardware revision so the
# console can show hardware targeting (INCOMPATIBLE_TARGET).
FLEET = {
    "VIN-DEMO-0001": {"ECU-A": "HW-A-REV2", "ECU-B": "HW-B-REV1"},
    "VIN-DEMO-0002": {"ECU-A": "HW-A-REV2", "ECU-B": "HW-B-REV1"},
    "VIN-DEMO-0003": {"ECU-A": "HW-A-REV1"},
}
ECU_TITLES = {"ECU-A": "Powertrain controller", "ECU-B": "Body / infotainment controller"}
FACTORY_VERSION = 1
FIRST_VEHICLE_PORT = 8101


def home() -> Path:
    return Path(os.environ.get(HOME_ENV, Path.home() / ".secureota")).expanduser().resolve()


def passphrase_set() -> bool:
    return bool(os.environ.get(PASSPHRASE_ENV))


def vehicle_dir(vehicle_id: str) -> Path:
    return home() / "vehicles" / vehicle_id


def vehicle_port(vehicle_id: str) -> int:
    return FIRST_VEHICLE_PORT + sorted(FLEET).index(vehicle_id)


def firmware_image(ecu_id: str, hardware_id: str, version: int, size: int = 48 * 1024) -> bytes:
    """Deterministic simulated firmware image with a readable header."""
    import hashlib

    header = (f"SECUREOTA-FW\nECU={ecu_id}\nHW={hardware_id}\nVERSION={version}\n"
              f"BUILD=sim-{version:03d}\n\n").encode()
    block = hashlib.sha256(header).digest()
    return (header + block * (size // len(block) + 1))[:size]
