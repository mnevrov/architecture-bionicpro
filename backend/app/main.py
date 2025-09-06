import os
import time
from typing import Any, Dict, Optional

import requests
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from jose import jwt
from jose.utils import base64url_decode


KEYCLOAK_URL = os.getenv("KEYCLOAK_URL", "http://keycloak:8080")
KEYCLOAK_REALM = os.getenv("KEYCLOAK_REALM", "reports-realm")
ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(",")


def issuer_url() -> str:
    return f"{KEYCLOAK_URL}/realms/{KEYCLOAK_REALM}"


class JWKSCache:
    def __init__(self, ttl_seconds: int = 900) -> None:
        self._ttl = ttl_seconds
        self._jwks: Optional[Dict[str, Any]] = None
        self._fetched_at = 0.0

    def get(self) -> Dict[str, Any]:
        now = time.time()
        if not self._jwks or now - self._fetched_at > self._ttl:
            url = f"{issuer_url()}/protocol/openid-connect/certs"
            resp = requests.get(url, timeout=5)
            if resp.status_code != 200:
                raise RuntimeError("Failed to fetch JWKS")
            self._jwks = resp.json()
            self._fetched_at = now
        return self._jwks  # type: ignore[return-value]


jwks_cache = JWKSCache()


def verify_jwt_and_require_role(token: str, required_role: str) -> Dict[str, Any]:
    # Disable aud and iss checks to avoid dev environment mismatches between
    # container-internal hostnames and external URLs, while still verifying signature/exp.
    options = {"verify_aud": False, "verify_iss": False}

    # jose can accept a JWKS directly as the key parameter
    jwks = jwks_cache.get()
    try:
        claims = jwt.decode(
            token,
            jwks,
            algorithms=["RS256"],
            options=options,
        )
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")

    roles = (
        claims.get("realm_access", {}).get("roles", [])
        if isinstance(claims.get("realm_access"), dict)
        else []
    )
    if required_role not in roles:
        raise HTTPException(status_code=403, detail="Forbidden: missing required role")

    return claims


app = FastAPI(title="Reports API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/reports")
def get_reports(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")

    token = authorization.split(" ", 1)[1].strip()
    claims = verify_jwt_and_require_role(token, required_role="prothetic_user")

    # Simulate some report data
    user = claims.get("preferred_username") or claims.get("sub")
    sample = {
        "generated_at": int(time.time()),
        "user": user,
        "summary": {
            "sessions": 12,
            "active_days": 5,
            "avg_usage_minutes": 37,
        },
        "entries": [
            {"day": "Mon", "minutes": 45},
            {"day": "Tue", "minutes": 12},
            {"day": "Wed", "minutes": 56},
            {"day": "Thu", "minutes": 21},
            {"day": "Fri", "minutes": 31},
        ],
    }

    return sample
