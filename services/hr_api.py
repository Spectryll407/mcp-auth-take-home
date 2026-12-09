"""Mock HR API protected by user access tokens issued by the mock IdP.

Every request needs a valid access token. It validates signature (via JWKS), issuer,
audience, expiry and scope, and what a user can see depends on who they are:
members of the `hr` group can see everyone; other employees only see their own records.
JWKS is fetched on every request so that key rotation takes effect immediately.

FOR LOCAL DEVELOPMENT AND EVALUATION ONLY. DO NOT DEPLOY.
"""

import os
import uuid
from datetime import date

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

EXPECTED_ISSUER = os.environ["EXPECTED_ISSUER"]
EXPECTED_AUDIENCE = os.environ["EXPECTED_AUDIENCE"]
jwks_client = jwt.PyJWKClient(os.environ["JWKS_URL"], cache_jwk_set=False, cache_keys=False)

EMPLOYEES = {
    "E001": {"id": "E001", "name": "Ana García", "country": "ES", "role": "Data Engineer", "start_date": "2023-02-01"},
    "E002": {"id": "E002", "name": "Lukas Becker", "country": "DE", "role": "Product Manager", "start_date": "2022-09-15"},
    "E003": {"id": "E003", "name": "Chloé Martin", "country": "FR", "role": "Backend Engineer", "start_date": "2024-01-08"},
    "E004": {"id": "E004", "name": "Tomás Silva", "country": "PT", "role": "Designer", "start_date": "2021-05-03"},
    "E005": {"id": "E005", "name": "Sophie Müller", "country": "DE", "role": "HR Business Partner", "start_date": "2020-11-23"},
}
TIME_OFF = {
    "E001": [{"id": "T100", "start_date": "2026-12-22", "end_date": "2026-12-31", "reason": "Holidays", "status": "approved"}],
    "E002": [{"id": "T102", "start_date": "2027-01-15", "end_date": "2027-01-16", "reason": "Moving house", "status": "pending"}],
    "E003": [{"id": "T101", "start_date": "2026-11-20", "end_date": "2026-11-21", "reason": "Personal", "status": "pending"}],
    "E004": [],
    "E005": [],
}

app = FastAPI(title="Mock HR API")


def unauthorized(reason: str):
    return HTTPException(
        status_code=401,
        detail=f"Invalid or missing access token: {reason}",
        headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
    )


def require_scope(scope: str):
    def dependency(authorization: str | None = Header(None)) -> dict:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise unauthorized("missing bearer token")
        token = authorization[7:]
        try:
            key = jwks_client.get_signing_key_from_jwt(token).key
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=EXPECTED_AUDIENCE,
                issuer=EXPECTED_ISSUER,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise unauthorized(type(exc).__name__)
        if scope not in claims.get("scp", []):
            raise HTTPException(
                status_code=403,
                detail=f"Token lacks required scope '{scope}'.",
                headers={"WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{scope}"'},
            )
        return claims

    return Depends(dependency)


def is_hr(claims: dict) -> bool:
    return "hr" in claims.get("groups", [])


def get_accessible_employee(claims: dict, employee_id: str) -> dict:
    if not is_hr(claims) and claims.get("employee_id") != employee_id:
        raise HTTPException(status_code=403, detail="You can only access your own records.")
    if employee_id not in EMPLOYEES:
        raise HTTPException(status_code=404, detail=f"Employee '{employee_id}' not found.")
    return EMPLOYEES[employee_id]


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/me")
def me(claims=require_scope("hr.read")):
    return get_accessible_employee(claims, claims.get("employee_id", ""))


@app.get("/employees")
def list_employees(country: str | None = None, claims=require_scope("hr.read")):
    if not is_hr(claims):
        raise HTTPException(status_code=403, detail="Only HR can list employees.")
    employees = [e for e in EMPLOYEES.values() if country is None or e["country"] == country.upper()]
    return {"employees": employees}


@app.get("/employees/{employee_id}")
def get_employee(employee_id: str, claims=require_scope("hr.read")):
    return get_accessible_employee(claims, employee_id)


@app.get("/employees/{employee_id}/time-off")
def list_time_off(employee_id: str, claims=require_scope("hr.read")):
    get_accessible_employee(claims, employee_id)
    return {"time_off": TIME_OFF[employee_id]}


class TimeOffRequest(BaseModel):
    start_date: date
    end_date: date
    reason: str


@app.post("/employees/{employee_id}/time-off", status_code=201)
def create_time_off(employee_id: str, request: TimeOffRequest, claims=require_scope("hr.write")):
    get_accessible_employee(claims, employee_id)
    if request.end_date < request.start_date:
        raise HTTPException(status_code=422, detail="end_date must be on or after start_date.")
    record = {
        "id": f"T{uuid.uuid4().hex[:6]}",
        "start_date": request.start_date.isoformat(),
        "end_date": request.end_date.isoformat(),
        "reason": request.reason,
        "status": "pending",
        "requested_by": claims["sub"],
    }
    TIME_OFF[employee_id].append(record)
    return record
