"""Mock OpenID Connect provider.

Mimics the paths and token shape of an Okta custom authorization server
(`/oauth2/default/...`) so that switching to a real Okta org is a configuration change.

- Authorization code flow with PKCE (S256 required) and a browser login page.
- Single sign-on: after a successful login the browser keeps an IdP session cookie, and
  later authorization requests from that browser complete without asking for the password.
- Refresh tokens, only when `offline_access` is requested. They rotate on every use, and
  reusing a refresh token that was already used revokes the whole session.
- One pre-registered confidential client. No dynamic client registration.

FOR LOCAL DEVELOPMENT AND EVALUATION ONLY. NOT SECURE. DO NOT DEPLOY.
"""

import base64
import hashlib
import html
import json
import os
import secrets
import threading
import time
from collections import deque
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Form, Header, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

PUBLIC_URL = os.environ.get("IDP_PUBLIC_URL", "http://localhost:8080")
AUTH_SERVER_PATH = "/oauth2/default"
ISSUER = PUBLIC_URL + AUTH_SERVER_PATH
AUDIENCE = os.environ.get("TOKEN_AUDIENCE", "api://hr-api")
CLIENT_ID = os.environ["CLIENT_ID"]
CLIENT_SECRET = os.environ["CLIENT_SECRET"]
REDIRECT_URIS = {uri.strip() for uri in os.environ["REDIRECT_URIS"].split(",") if uri.strip()}
SUPPORTED_SCOPES = {"openid", "profile", "email", "offline_access", "hr.read", "hr.write"}
USER_PASSWORD = os.environ.get("USER_PASSWORD", "Passw0rd!")
USERS = {
    "ana.garcia@example.com": {"uid": "00u1ana", "name": "Ana García", "employee_id": "E001", "groups": ["employees"]},
    "lukas.becker@example.com": {"uid": "00u2lukas", "name": "Lukas Becker", "employee_id": "E002", "groups": ["employees"]},
    "sophie.muller@example.com": {"uid": "00u5sophie", "name": "Sophie Müller", "employee_id": "E005", "groups": ["employees", "hr"]},
}
AUTHORIZE_PARAMS = ("response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "nonce")
CODE_TTL_SECONDS = 60
SSO_COOKIE = "mock_idp_sso"

lock = threading.Lock()
config = {
    "access_token_ttl_seconds": int(os.environ.get("ACCESS_TOKEN_TTL_SECONDS", "1800")),
    "session_lifetime_seconds": int(os.environ.get("SESSION_LIFETIME_SECONDS", "86400")),
    "rate_limit_per_minute": int(os.environ.get("TOKEN_RATE_LIMIT_PER_MINUTE", "30")),
    "latency_ms": 0,
    "outage": False,
}
stats = {"authorization_code_grants": 0, "refresh_token_grants": 0, "refresh_token_reuse_detected": 0, "key_rotations": 0}
codes: dict[str, dict] = {}           # authorization code -> request params + username
sessions: dict[str, dict] = {}        # session id -> {"username", "created_at", "active"}
refresh_tokens: dict[str, dict] = {}  # refresh token -> {"session_id", "scope", "used"}
sso_sessions: dict[str, dict] = {}    # SSO cookie value -> {"username", "created_at"}
recent_token_requests: deque[float] = deque()


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048), secrets.token_hex(8)


signing_key, kid = new_signing_key()

app = FastAPI(title="Mock IdP (Okta-compatible paths)")


def sign(claims: dict) -> str:
    return jwt.encode(claims, signing_key, algorithm="RS256", headers={"kid": kid})


def oauth_error(status: int, error: str, description: str, headers: dict | None = None):
    return JSONResponse(status_code=status, content={"error": error, "error_description": description}, headers=headers)


def session_alive(session: dict) -> bool:
    return session["active"] and time.time() < session["created_at"] + config["session_lifetime_seconds"]


# --- Discovery and keys ---


def metadata():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/v1/authorize",
        "token_endpoint": f"{ISSUER}/v1/token",
        "revocation_endpoint": f"{ISSUER}/v1/revoke",
        "jwks_uri": f"{ISSUER}/v1/keys",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "scopes_supported": sorted(SUPPORTED_SCOPES),
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }


@app.get(AUTH_SERVER_PATH + "/.well-known/openid-configuration")
def openid_configuration():
    return metadata()


@app.get(AUTH_SERVER_PATH + "/.well-known/oauth-authorization-server")
def oauth_authorization_server():
    return metadata()


@app.get(AUTH_SERVER_PATH + "/v1/keys")
def keys():
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key()))
    return {"keys": [{**jwk, "kid": kid, "use": "sig", "alg": "RS256"}]}


# --- Authorization endpoint (browser) ---


def redirect_with(uri: str, **query):
    separator = "&" if "?" in uri else "?"
    return RedirectResponse(f"{uri}{separator}{urlencode({k: v for k, v in query.items() if v})}", status_code=302)


def authorize_error(params: dict):
    if params["client_id"] != CLIENT_ID or params["redirect_uri"] not in REDIRECT_URIS:
        # Never redirect to an unregistered URI.
        return HTMLResponse("<h1>400: unknown client_id or unregistered redirect_uri</h1>", status_code=400)
    scopes = set(params["scope"].split())
    if params["response_type"] != "code":
        problem = ("unsupported_response_type", "Only response_type=code is supported.")
    elif not params["code_challenge"] or params["code_challenge_method"] != "S256":
        problem = ("invalid_request", "PKCE with code_challenge_method=S256 is required.")
    elif not scopes or not scopes <= SUPPORTED_SCOPES:
        problem = ("invalid_scope", "Missing or unknown scope.")
    else:
        return None
    return redirect_with(params["redirect_uri"], error=problem[0], error_description=problem[1], state=params["state"])


def issue_code(params: dict, username: str):
    code = secrets.token_urlsafe(32)
    with lock:
        codes[code] = {**params, "username": username, "expires_at": time.time() + CODE_TTL_SECONDS}
    return redirect_with(params["redirect_uri"], code=code, state=params["state"])


def sso_user(cookie: str | None) -> str | None:
    with lock:
        sso = sso_sessions.get(cookie or "")
        if sso and time.time() < sso["created_at"] + config["session_lifetime_seconds"]:
            return sso["username"]
    return None


def login_page(params: dict, error: str = ""):
    hidden = "".join(f'<input type="hidden" name="{name}" value="{html.escape(value)}">' for name, value in params.items())
    error_html = f'<p style="color:#b00020">{html.escape(error)}</p>' if error else ""
    return HTMLResponse(f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Sign in · Mock IdP</title></head>
<body style="font-family:system-ui;max-width:360px;margin:80px auto">
<h2>Sign in</h2><p>Mock identity provider (local testing only)</p>{error_html}
<form method="post">{hidden}
<p><label>Username<br><input name="username" type="email" required style="width:100%"></label></p>
<p><label>Password<br><input name="password" type="password" required style="width:100%"></label></p>
<p><button type="submit">Sign in</button></p>
</form></body></html>""")


def outage_page():
    return HTMLResponse("<h1>503: the identity provider is unavailable</h1>", status_code=503)


@app.get(AUTH_SERVER_PATH + "/v1/authorize")
def authorize(request: Request):
    if config["outage"]:
        return outage_page()
    params = {name: request.query_params.get(name, "") for name in AUTHORIZE_PARAMS}
    if error := authorize_error(params):
        return error
    if username := sso_user(request.cookies.get(SSO_COOKIE)):
        return issue_code(params, username)
    return login_page(params)


@app.post(AUTH_SERVER_PATH + "/v1/authorize")
async def login(request: Request):
    if config["outage"]:
        return outage_page()
    form = await request.form()
    params = {name: str(form.get(name, "")) for name in AUTHORIZE_PARAMS}
    if error := authorize_error(params):
        return error
    username = str(form.get("username", "")).strip().lower()
    if username not in USERS or form.get("password") != USER_PASSWORD:
        return login_page(params, error="Invalid username or password.")
    sso = secrets.token_urlsafe(32)
    with lock:
        sso_sessions[sso] = {"username": username, "created_at": time.time()}
    response = issue_code(params, username)
    response.set_cookie(SSO_COOKIE, sso, httponly=True, samesite="lax", path=AUTH_SERVER_PATH)
    return response


# --- Token endpoint (back channel) ---


def rate_limited():
    now = time.time()
    with lock:
        while recent_token_requests and recent_token_requests[0] < now - 60:
            recent_token_requests.popleft()
        if len(recent_token_requests) >= config["rate_limit_per_minute"]:
            retry_after = int(recent_token_requests[0] + 60 - now) + 1
            return oauth_error(429, "rate_limit_exceeded", "Too many token requests.",
                               headers={"Retry-After": str(retry_after), "X-Rate-Limit-Remaining": "0"})
        recent_token_requests.append(now)
    return None


def client_authenticated(authorization: str | None, client_id: str, client_secret: str) -> bool:
    if authorization and authorization.lower().startswith("basic "):
        try:
            client_id, _, client_secret = base64.b64decode(authorization[6:]).decode().partition(":")
        except ValueError:
            return False
    return client_id == CLIENT_ID and client_secret == CLIENT_SECRET


def pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def token_response(session_id: str, scope: str, nonce: str = ""):
    username = sessions[session_id]["username"]
    user = USERS[username]
    scopes = scope.split()
    now = int(time.time())
    ttl = config["access_token_ttl_seconds"]
    body = {
        "token_type": "Bearer",
        "expires_in": ttl,
        "scope": scope,
        "access_token": sign({
            "iss": ISSUER, "aud": AUDIENCE, "sub": username, "uid": user["uid"], "cid": CLIENT_ID,
            "scp": scopes, "employee_id": user["employee_id"], "groups": user["groups"],
            "iat": now, "exp": now + ttl, "jti": secrets.token_hex(16),
        }),
    }
    if "openid" in scopes:
        id_claims = {"iss": ISSUER, "aud": CLIENT_ID, "sub": username, "name": user["name"], "email": username,
                     "iat": now, "exp": now + 3600}
        if nonce:
            id_claims["nonce"] = nonce
        body["id_token"] = sign(id_claims)
    if "offline_access" in scopes:
        new_refresh_token = secrets.token_urlsafe(32)
        with lock:
            refresh_tokens[new_refresh_token] = {"session_id": session_id, "scope": scope, "used": False}
        body["refresh_token"] = new_refresh_token
    return body


def exchange_code(code: str, redirect_uri: str, code_verifier: str):
    with lock:
        grant = codes.pop(code, None)
    if not grant or grant["expires_at"] < time.time():
        return oauth_error(400, "invalid_grant", "The authorization code is invalid, expired or already used.")
    if redirect_uri != grant["redirect_uri"]:
        return oauth_error(400, "invalid_grant", "redirect_uri does not match the authorization request.")
    if pkce_challenge(code_verifier) != grant["code_challenge"]:
        return oauth_error(400, "invalid_grant", "PKCE verification failed.")
    session_id = secrets.token_urlsafe(16)
    with lock:
        sessions[session_id] = {"username": grant["username"], "created_at": time.time(), "active": True}
        stats["authorization_code_grants"] += 1
    return token_response(session_id, grant["scope"], grant["nonce"])


def use_refresh_token(token_value: str):
    with lock:
        record = refresh_tokens.get(token_value)
        if not record:
            return oauth_error(400, "invalid_grant", "Unknown refresh token.")
        session = sessions[record["session_id"]]
        if record["used"]:
            session["active"] = False
            stats["refresh_token_reuse_detected"] += 1
            return oauth_error(400, "invalid_grant", "Refresh token already used. The session has been revoked.")
        if not session_alive(session):
            return oauth_error(400, "invalid_grant", "The session expired or was revoked. The user must log in again.")
        record["used"] = True
        stats["refresh_token_grants"] += 1
    return token_response(record["session_id"], record["scope"])


@app.post(AUTH_SERVER_PATH + "/v1/token")
def token(
    grant_type: str = Form(""),
    code: str = Form(""),
    redirect_uri: str = Form(""),
    code_verifier: str = Form(""),
    refresh_token: str = Form(""),
    client_id: str = Form(""),
    client_secret: str = Form(""),
    authorization: str | None = Header(None),
):
    if config["outage"]:
        return oauth_error(503, "temporarily_unavailable", "The authorization server is unavailable.")
    if limited := rate_limited():
        return limited
    if config["latency_ms"]:
        time.sleep(config["latency_ms"] / 1000)
    if not client_authenticated(authorization, client_id, client_secret):
        return oauth_error(401, "invalid_client", "Client authentication failed.")
    if grant_type == "authorization_code":
        return exchange_code(code, redirect_uri, code_verifier)
    if grant_type == "refresh_token":
        return use_refresh_token(refresh_token)
    return oauth_error(400, "unsupported_grant_type", "Supported: authorization_code, refresh_token.")


@app.post(AUTH_SERVER_PATH + "/v1/revoke")
def revoke(
    token: str = Form(""),
    client_id: str = Form(""),
    client_secret: str = Form(""),
    authorization: str | None = Header(None),
):
    """Revoking a refresh token ends its session. Access tokens stay valid until they expire."""
    if not client_authenticated(authorization, client_id, client_secret):
        return oauth_error(401, "invalid_client", "Client authentication failed.")
    with lock:
        if record := refresh_tokens.get(token):
            sessions[record["session_id"]]["active"] = False
    return Response(status_code=200)


# --- Admin endpoints: simulate real-world conditions. Not part of the OAuth surface. ---


class Config(BaseModel):
    access_token_ttl_seconds: int | None = None
    session_lifetime_seconds: int | None = None
    rate_limit_per_minute: int | None = None
    latency_ms: int | None = None
    outage: bool | None = None


class RevokeSessions(BaseModel):
    username: str | None = None


@app.post("/admin/config")
def update_config(new_config: Config):
    with lock:
        config.update(new_config.model_dump(exclude_none=True))
        return config


@app.post("/admin/rotate-keys")
def rotate_keys():
    """Replace the signing key. Every access token issued before this call stops validating."""
    global signing_key, kid
    with lock:
        signing_key, kid = new_signing_key()
        stats["key_rotations"] += 1
        return stats


@app.post("/admin/revoke-sessions")
def revoke_sessions(request: RevokeSessions):
    """End refresh-token and SSO sessions, for one user or for everyone. Simulates offboarding."""
    with lock:
        revoked = 0
        for session in sessions.values():
            if session["active"] and request.username in (None, session["username"]):
                session["active"] = False
                revoked += 1
        for cookie in [c for c, s in sso_sessions.items() if request.username in (None, s["username"])]:
            del sso_sessions[cookie]
        return {"revoked_sessions": revoked}


@app.get("/admin/stats")
def get_stats():
    with lock:
        active: dict[str, int] = {}
        for session in sessions.values():
            if session_alive(session):
                active[session["username"]] = active.get(session["username"], 0) + 1
        return {"config": config, "stats": stats, "active_sessions": active}
