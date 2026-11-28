# SecureOTA-V

Secure over-the-air firmware updates for vehicles: an OEM backend that signs updates, and a vehicle
gateway and A/B-slot ECUs that verify them before installing, with rollback.

| Folder | Contents |
|---|---|
| `backend/`, `gateway/`, `ecu_simulator/`, `tests/` | Phase 1 baseline: a minimal update flow with no security |
| `phase2/` | Phase 2 package: requirements, threat model, traceability, and the security prototypes with tests ([phase2/README.md](phase2/README.md)) |
| `phase2/product/` | The runnable product: backend server, operator console and simulated fleet with an attack lab ([phase2/product/README.md](phase2/product/README.md)) |

## Quick start

```bash
pip install -r requirements.txt
cd phase2
export SECUREOTA_KEY_PASSPHRASE='a long passphrase you will remember'
python -m product.demo
```

Then open http://127.0.0.1:8000/ and sign in with an account printed in the terminal.

To run the Phase 2 verification package instead: `cd phase2 && python run_all.py`.
