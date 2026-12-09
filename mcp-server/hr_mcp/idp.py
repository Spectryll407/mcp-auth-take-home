import base64
import hashlib
import logging
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from hr_mcp.config import Settings

log = logging.getLogger(__name__)

DEFAULT_EXPIRES_IN = 300
CLOCK_SKEW_SECONDS = 60


class IdpError(Exception):
    pass


class SessionEnded(IdpError):
    pass


class IdpUnavailable(IdpError):
    pass


class IdpRateLimited(IdpError):
    def __init__(self, retry_after: int):
        super().__init__(f"identity provider rate limit, retry after {retry_after}s")
        self.retry_after = retry_after


class IdpMisconfigured(IdpError):
    pass


@dataclass
class TokenSet:
    access_token: str = field(repr=False)
    refresh_token: str | None = field(repr=False)
    expires_at: float
    scope: str = ""


@dataclass
class UserIdentity:
    subject: str
    email: str | None
    name: str | None


@dataclass
class Pkce:
    verifier: str = field(repr=False)
    challenge: str

    @classmethod
    def new(cls) -> "Pkce":
        return cls.from_verifier(secrets.token_urlsafe(64))

    @classmethod
    def from_verifier(cls, verifier: str) -> "Pkce":
        digest = hashlib.sha256(verifier.encode()).digest()
        return cls(verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode())


@dataclass
class _Endpoints:
    authorization: str
    token: str
    revocation: str | None
    jwks: str


class IdpClient:
    def __init__(self, settings: Settings, http: httpx.AsyncClient | None = None):
        self._settings = settings
        self._http = http or httpx.AsyncClient()
        self._endpoints: _Endpoints | None = None
        self._jwks: jwt.PyJWKSet | None = None

    async def aclose(self) -> None:
        await self._http.aclose()

    def _internal(self, url: str) -> str:
        base = self._settings.oidc_internal_base_url
        if not base:
            return url
        public = urlsplit(self._settings.oidc_issuer)
        public_origin = f"{public.scheme}://{public.netloc}"
        if url.startswith(public_origin):
            return base.rstrip("/") + url[len(public_origin):]
        return url

    async def _discover(self) -> _Endpoints:
        if self._endpoints:
            return self._endpoints
        issuer = self._settings.oidc_issuer.rstrip("/")
        url = self._internal(f"{issuer}/.well-known/openid-configuration")
        response = await self._send("GET", url)
        if response.status_code >= 500:
            raise IdpUnavailable(f"discovery failed with HTTP {response.status_code}")
        if response.status_code != 200:
            raise IdpMisconfigured(f"discovery failed with HTTP {response.status_code}; check OIDC_ISSUER")
        meta = response.json()
        if meta.get("issuer") != issuer:
            raise IdpMisconfigured("discovery issuer does not match OIDC_ISSUER")
        self._endpoints = _Endpoints(
            authorization=meta["authorization_endpoint"],
            token=self._internal(meta["token_endpoint"]),
            revocation=self._internal(meta["revocation_endpoint"]) if meta.get("revocation_endpoint") else None,
            jwks=self._internal(meta["jwks_uri"]),
        )
        return self._endpoints

    async def _send(self, method: str, url: str, **kwargs) -> httpx.Response:
        try:
            return await self._http.request(method, url, timeout=self._settings.idp_timeout_seconds, **kwargs)
        except httpx.TransportError as exc:
            raise IdpUnavailable(f"identity provider unreachable ({type(exc).__name__})") from None

    async def authorization_url(self, state: str, pkce: Pkce, nonce: str) -> str:
        endpoints = await self._discover()
        query = {
            "response_type": "code",
            "client_id": self._settings.oidc_client_id,
            "redirect_uri": self._settings.callback_url,
            "scope": self._settings.oidc_scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": pkce.challenge,
            "code_challenge_method": "S256",
        }
        return f"{endpoints.authorization}?{urlencode(query)}"

    async def exchange_code(self, code: str, pkce: Pkce, nonce: str) -> tuple[TokenSet, UserIdentity]:
        body = await self._token_request({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self._settings.callback_url,
            "code_verifier": pkce.verifier,
        })
        if not body.get("refresh_token"):
            raise IdpMisconfigured("no refresh token issued; is offline_access in OIDC_SCOPES?")
        identity = await self._verify_id_token(body.get("id_token", ""), nonce)
        return self._token_set(body), identity

    async def refresh(self, refresh_token: str) -> TokenSet:
        body = await self._token_request({"grant_type": "refresh_token", "refresh_token": refresh_token})
        tokens = self._token_set(body)
        if not tokens.refresh_token:
            tokens.refresh_token = refresh_token
        return tokens

    async def revoke(self, refresh_token: str) -> None:
        endpoints = await self._discover()
        if not endpoints.revocation:
            return
        await self._send(
            "POST", endpoints.revocation,
            data={"token": refresh_token, "token_type_hint": "refresh_token"},
            auth=self._client_auth(),
        )

    def _client_auth(self) -> tuple[str, str]:
        return self._settings.oidc_client_id, self._settings.oidc_client_secret.get_secret_value()

    async def _token_request(self, data: dict) -> dict:
        endpoints = await self._discover()
        response = await self._send("POST", endpoints.token, data=data, auth=self._client_auth())
        if response.status_code == 200:
            return response.json()
        self._raise_for_token_error(response, data["grant_type"])

    def _raise_for_token_error(self, response: httpx.Response, grant_type: str) -> None:
        status = response.status_code
        try:
            error = response.json().get("error", "")
        except ValueError:
            error = ""
        log.warning("token request failed grant=%s status=%s error=%s", grant_type, status, error or "-")
        if status == 429:
            raise IdpRateLimited(_retry_after(response))
        if status >= 500 or error == "temporarily_unavailable":
            raise IdpUnavailable(f"identity provider returned HTTP {status}")
        if error == "invalid_grant":
            raise SessionEnded("the sign-in session has ended")
        raise IdpMisconfigured(f"token request rejected: {error or status}")

    def _token_set(self, body: dict) -> TokenSet:
        return TokenSet(
            access_token=body["access_token"],
            refresh_token=body.get("refresh_token"),
            expires_at=time.time() + int(body.get("expires_in") or DEFAULT_EXPIRES_IN),
            scope=body.get("scope", ""),
        )

    async def _verify_id_token(self, id_token: str, nonce: str) -> UserIdentity:
        if not id_token:
            raise IdpMisconfigured("no id_token issued; is openid in OIDC_SCOPES?")
        try:
            kid = jwt.get_unverified_header(id_token).get("kid")
            key = await self._signing_key(kid)
            claims = jwt.decode(
                id_token, key, algorithms=["RS256"],
                audience=self._settings.oidc_client_id,
                issuer=self._settings.oidc_issuer.rstrip("/"),
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise IdpMisconfigured(f"id_token rejected ({type(exc).__name__})") from None
        if claims.get("nonce") != nonce:
            raise IdpMisconfigured("id_token nonce mismatch")
        return UserIdentity(subject=claims["sub"], email=claims.get("email"), name=claims.get("name"))

    async def _signing_key(self, kid: str | None):
        if key := self._cached_key(kid):
            return key
        endpoints = await self._discover()
        response = await self._send("GET", endpoints.jwks)
        if response.status_code != 200:
            raise IdpUnavailable(f"JWKS fetch failed with HTTP {response.status_code}")
        self._jwks = jwt.PyJWKSet.from_dict(response.json())
        if key := self._cached_key(kid):
            return key
        raise jwt.InvalidKeyError("signing key not found")

    def _cached_key(self, kid: str | None):
        for key in self._jwks.keys if self._jwks else []:
            if key.key_id == kid:
                return key.key
        return None


def _retry_after(response: httpx.Response) -> int:
    try:
        return max(1, int(response.headers.get("Retry-After", "5")))
    except ValueError:
        return 5
