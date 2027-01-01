#!/usr/bin/env python3
"""SecureOTA-V OEM backend server with the operator console.

Run (from the phase2 folder, after `python -m product.provision`):

    python -m product.server            # http://127.0.0.1:8000

Serves:
  /                     operator console (web UI)
  /api/login, /api/me   console sessions (scrypt-hashed passwords, expiring tokens)
  /api/fleet, /api/catalog   read views for the console
  /keyset               root-signed trusted key set (public, verified by vehicles)
  everything else       the Phase 2 backend API from oem_backend.api, unchanged

The backend loads only the release key. The root key stays offline (used by
provisioning only).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid

from fastapi import Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from oem_backend.api import CID_RE, create_app
from oem_backend.errors import ApiError
from security import SigningService

from . import config
from .store import PersistentBackend, SessionAuthenticator

SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def build(home=None):
    home = home or config.home()
    backend_dir = home / "backend"
    if not (backend_dir / "state.json").exists():
        raise SystemExit("Not provisioned. Run: python -m product.provision")
    if not config.passphrase_set():
        raise SystemExit(f"Set {config.PASSPHRASE_ENV} to unlock the release key.")
    signer = SigningService()
    signer.load_key(home / "keys" / f"{config.RELEASE_KEY_ID}.release.pem",
                    repo_root=config.REPO_ROOT)
    service = PersistentBackend(backend_dir, signer=signer, release_key_id=config.RELEASE_KEY_ID)
    auth = SessionAuthenticator(backend_dir / "users.json", backend_dir / "vehicle_tokens.json")
    app = create_app(service, auth)
    app.title = "SecureOTA-V OEM backend"
    keyset = json.loads((home / "keyset.json").read_text(encoding="utf-8"))
    vehicle_host = os.environ.get("SECUREOTA_VEHICLE_HOST", "127.0.0.1")

    def cid(request: Request) -> str:
        given = request.headers.get("X-Correlation-ID", "")
        return given if CID_RE.match(given) else uuid.uuid4().hex

    def token_of(request: Request):
        header = request.headers.get("Authorization", "")
        return header[7:] if header.startswith("Bearer ") else None

    def ok(request: Request, body: dict, status: int = 200) -> JSONResponse:
        c = cid(request)
        return JSONResponse(dict(body, correlation_id=c), status_code=status,
                            headers={"X-Correlation-ID": c})

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    @app.get("/")
    def console():
        return FileResponse(config.STATIC_DIR / "console.html")

    app.mount("/static", StaticFiles(directory=config.STATIC_DIR), name="static")

    @app.post("/api/login")
    async def login(request: Request):
        try:
            body = json.loads(await request.body())
            user, password = body["username"], body["password"]
            if not isinstance(user, str) or not isinstance(password, str):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise ApiError("VALIDATION_FAILED", "MALFORMED_JSON") from None
        c = cid(request)
        session = auth.login(user, password)
        service.audit.record(actor=user if user in config.USERS else "unknown-user",
                             action="login", obj="console",
                             outcome="SUCCESS" if session else "DENIED", correlation_id=c)
        service._save()
        if not session:
            raise ApiError("UNAUTHENTICATED", "BAD_CREDENTIALS")
        session["title"] = config.USER_TITLES.get(user, "")
        return ok(request, session)

    @app.post("/api/logout")
    def logout(request: Request):
        token = token_of(request)
        if token:
            auth.logout(token)
        return ok(request, {"logged_out": True})

    @app.get("/api/me")
    def me(request: Request):
        p = auth.authenticate(token_of(request))
        return ok(request, {"user": p.name, "roles": sorted(p.roles),
                            "title": config.USER_TITLES.get(p.name, "")})

    @app.get("/api/fleet")
    def fleet(request: Request):
        p = auth.authenticate(token_of(request))
        body = service.fleet(p, cid(request))
        for v in body["vehicles"]:
            if v["vehicle_id"] in config.FLEET:
                v["simulator_url"] = (f"http://{vehicle_host}:"
                                      f"{config.vehicle_port(v['vehicle_id'])}/")
        return ok(request, body)

    @app.get("/api/catalog")
    def catalog(request: Request):
        p = auth.authenticate(token_of(request))
        return ok(request, service.catalog(p, cid(request)))

    @app.get("/keyset")
    def get_keyset(request: Request):
        return ok(request, {"keyset": keyset})

    app.state.service = service
    app.state.auth = auth
    return app


def main(argv=None) -> int:
    import uvicorn

    ap = argparse.ArgumentParser(description="SecureOTA-V OEM backend and console")
    ap.add_argument("--host", default=os.environ.get("SECUREOTA_BIND", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args(argv)
    app = build()
    print(f"SecureOTA-V console: http://{args.host}:{args.port}/")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
