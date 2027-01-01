# SecureOTA-V product: backend, operator console and simulated fleet

This folder turns the Phase 2 prototypes into a system you can run and use:

| Component | What it is | Address |
|---|---|---|
| OEM backend | HTTP API from `oem_backend/api.py`, with state saved to disk | `http://127.0.0.1:8000` |
| Operator console | Web UI with sign-in and one role per account | `http://127.0.0.1:8000/` |
| Simulated vehicles | Gateway and A/B ECUs from `vehicle/`, talking to the backend over HTTP, each with a dashboard and an attack lab | `http://127.0.0.1:8101/` to `8103/` |

The security logic is the Phase 2 code, unchanged: `vehicle/`, `security/` and `oem_backend/`.
This folder adds durable storage, sessions, HTTP transport, provisioning and the two web UIs.

## Run it

From the `phase2` folder, with the dependencies from `requirements.txt` installed:

```bash
export SECUREOTA_KEY_PASSPHRASE='a long passphrase you will remember'
python -m product.demo
```

The first run provisions a factory state under `~/.secureota` (set `SECUREOTA_HOME` to change it),
then starts the backend and three vehicles. It prints the console accounts and their random
passwords. You can read them again later in `~/.secureota/credentials.txt`.

- `python -m product.demo --reset` starts again from a fresh factory state.
- `python -m product.demo --manual` turns auto-install off for every vehicle.
- Ctrl+C stops everything.

On Windows PowerShell, set the passphrase with `$env:SECUREOTA_KEY_PASSPHRASE = '...'`.

You can also run each part on its own: `python -m product.provision`,
`python -m product.server`, and `python -m product.vehicle_sim VIN-DEMO-0001 [--auto]`.

### What provisioning creates

| Item | Where | Who uses it |
|---|---|---|
| Root key (encrypted) | `~/.secureota/offline/` | Provisioning only. It signs the trusted key set and is never loaded by the server |
| Release key (encrypted) | `~/.secureota/keys/` | The backend, to sign per-vehicle offers for approved releases |
| Vehicle keys (encrypted) | `~/.secureota/vehicles/<VIN>/key/` | Each vehicle, to sign its version manifest |
| Trusted key set v1 | `~/.secureota/keyset.json` | Served at `/keyset`. Vehicles accept it only if the factory root key signed it |
| Console accounts | `backend/users.json` (scrypt hashes), `credentials.txt` | alice registrar, bob release creator, carol release approver, dave campaign operator, erin auditor |
| Fleet | `vehicles/` | VIN-DEMO-0001 and 0002 have ECU-A (HW-A-REV2) and ECU-B (HW-B-REV1). VIN-DEMO-0003 has an older ECU-A (HW-A-REV1). All start at firmware v1 |
| Sample firmware | `sample_firmware/` | v2 and v3 images for every ECU and hardware pair, ready to upload |

Nothing in this list is inside the repository. All private keys are encrypted with
`SECUREOTA_KEY_PASSPHRASE` (SR-10).

## Ten-minute demo script

Open the console in a normal window and in a private window, so two people can be signed in at once.
Keep the VIN-DEMO-0001 dashboard (`:8101`) open in a third tab.

1. **Release engineer (bob).** Firmware: upload `sample_firmware/ECU-A_HW-A-REV2_v2.bin` for
   `ECU-A · HW-A-REV2`. Releases: create a draft with version 2. Point out that bob's Approve
   button is disabled.
2. **Release approver (carol).** Approve the release. Separation of duties is enforced by the
   server (SR-18). The console only mirrors it.
3. **Campaign operator (dave).** Campaigns: tick the release and VIN-DEMO-0001 and 0002, then
   create the campaign. If you also tick VIN-DEMO-0003, the server refuses with
   `INCOMPATIBLE_TARGET` because of its older hardware.
4. **Fleet overview.** VIN-DEMO-0002 is in auto mode. Within about 10 seconds it downloads,
   verifies, stages, activates and confirms v2.
5. **Vehicle VIN-DEMO-0001.** Press *Check for updates* to show the signed offer. In the
   Attack lab, launch **Tampered firmware in transit**: the result is `BLOCKED · DIGEST_MISMATCH`,
   ECU unchanged. In the console, the campaign now shows `REJECTED · DIGEST_MISMATCH` for
   this vehicle. Press **Retry as new campaign**.
6. Back on the vehicle, press *Check for updates*, then *Download and verify*. v2 is written to
   slot B, and slot A keeps running v1.
7. Drag the speed to 60 or press **Activation while driving**: `POSTPONED`, with the reasons.
   Park, then press *Activate update*. The ECU boots slot B and starts a 120-second health
   watchdog. Press *Health check passed*, and v2 becomes confirmed.
8. Launch **Forged update metadata** (`BAD_SIGNATURE`), **Update signed with the attacker's
   own key** (`UNTRUSTED_KEY`) and **Fake key set** (`BAD_SIGNATURE`). Each one leaves the ECU and
   the trusted keys unchanged.
9. **Rollback.** Release v3, approve it, and run a campaign for VIN-DEMO-0001. Activate it, then
   press *Health check failed*. The ECU returns to v2 in the other slot, and the console shows
   `ROLLED_BACK`. Now **Replay of an old, genuine update** is available: `REPLAYED_METADATA`.
10. **Auditor (erin).** Open the Audit trail. Every action, denial and vehicle report is there,
    and the hash chain is verified. dave cannot open it.

Restart the whole thing with Ctrl+C and `python -m product.demo` (without `--reset`). Releases,
campaigns, audit trail, ECU slots and trusted keys are all still there.

## Tests

```bash
python -m unittest discover -s product/tests -t . -v
```

These tests provision a temporary home, run the server with uvicorn on a free port, and drive a
vehicle over real HTTP. They cover sign-in and security headers, separation of duties, the full
update with tampered-download, driving-activation, forgery and fake-key-set attacks, health-check
rollback followed by a replay attempt, hardware targeting, the audit chain, and a restart from disk.
The Phase 2 package (`python run_all.py`) is unaffected.

## What this is and is not

This is a working system with a real architecture. The vehicles are simulated. Deploying to real
vehicles would still need ECU firmware on real hardware with secure boot, keys in an HSM or secure
element, TLS or mTLS with per-vehicle certificates, a production database and identity provider,
Uptane-style metadata (decision D-03), and the UN R155/R156 and ISO/SAE 21434 processes. The
residual risks in [docs/security_review.md](../docs/security_review.md) §4 still apply. This
product adds session expiry and a login lockout towards D-10, but does not add rate limiting.
