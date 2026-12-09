import hashlib
import json
import logging
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from redis.asyncio import Redis

from hr_mcp.config import Settings
from hr_mcp.idp import IdpClient, IdpError, IdpUnavailable, Pkce
from hr_mcp.sessions import TokenManager

log = logging.getLogger(__name__)

MCP_SCOPE = "hr"
PENDING_TTL_SECONDS = 600
CODE_TTL_SECONDS = 300
CLIENT_TTL_SECONDS = 90 * 24 * 3600
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"}


class HrAccessToken(AccessToken):
    user_id: str


class HrAuthorizationCode(AuthorizationCode):
    user_id: str


class HrRefreshToken(RefreshToken):
    user_id: str


@dataclass
class PendingLogin:
    id: str
    client_id: str
    client_name: str
    redirect_uri: str
    redirect_uri_provided_explicitly: bool
    state: str | None
    code_challenge: str
    resource: str | None
    idp_state: str
    idp_nonce: str
    idp_verifier: str


class LoginError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class HrOAuthProvider:
    def __init__(self, settings: Settings, redis: Redis, idp: IdpClient, tokens: TokenManager):
        self._settings = settings
        self._redis = redis
        self._idp = idp
        self._tokens = tokens

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        raw = await self._redis.get(f"mcp-client:{client_id}")
        return OAuthClientInformationFull.model_validate_json(raw) if raw else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        for uri in client_info.redirect_uris or []:
            parts = urlsplit(str(uri))
            if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS):
                raise RegistrationError("invalid_redirect_uri", "redirect URIs must use https or a loopback address")
        await self._redis.set(f"mcp-client:{client_info.client_id}", client_info.model_dump_json(), ex=CLIENT_TTL_SECONDS)
        log.info("client registered client_id=%s name=%s", client_info.client_id, client_info.client_name or "-")

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        pkce = Pkce.new()
        pending = PendingLogin(
            id=secrets.token_urlsafe(32),
            client_id=client.client_id,
            client_name=client.client_name or "Unnamed MCP client",
            redirect_uri=str(params.redirect_uri),
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            state=params.state,
            code_challenge=params.code_challenge,
            resource=params.resource,
            idp_state=secrets.token_urlsafe(32),
            idp_nonce=secrets.token_urlsafe(32),
            idp_verifier=pkce.verifier,
        )
        await self._redis.set(f"mcp-pending:{pending.id}", json.dumps(pending.__dict__), ex=PENDING_TTL_SECONDS)
        return f"{self._settings.public_url.rstrip('/')}/oauth/consent?request={pending.id}"

    async def pending_login(self, pending_id: str) -> PendingLogin:
        raw = await self._redis.get(f"mcp-pending:{pending_id}")
        if not raw:
            raise LoginError("This sign-in link has expired. Start the connection again from your MCP client.")
        return PendingLogin(**json.loads(raw))

    async def approve(self, pending_id: str) -> str:
        pending = await self.pending_login(pending_id)
        await self._redis.set(f"mcp-idp-state:{pending.idp_state}", pending.id, ex=PENDING_TTL_SECONDS)
        pkce = Pkce.from_verifier(pending.idp_verifier)
        try:
            return await self._idp.authorization_url(pending.idp_state, pkce, pending.idp_nonce)
        except IdpUnavailable:
            raise LoginError("The company sign-in service is unavailable. Try again in a few minutes.", 503) from None

    async def deny(self, pending_id: str) -> str:
        pending = await self.pending_login(pending_id)
        await self._redis.delete(f"mcp-pending:{pending.id}")
        return construct_redirect_uri(pending.redirect_uri, error="access_denied", state=pending.state)

    async def complete_login(self, idp_state: str, code: str | None, error: str | None) -> str:
        pending_id = await self._redis.getdel(f"mcp-idp-state:{idp_state}") if idp_state else None
        if not pending_id:
            raise LoginError("This sign-in attempt is unknown or has expired. Start the connection again.")
        pending = await self.pending_login(pending_id.decode())
        await self._redis.delete(f"mcp-pending:{pending.id}")
        if error or not code:
            log.info("IdP sign-in not completed client_id=%s error=%s", pending.client_id, error or "missing_code")
            return construct_redirect_uri(pending.redirect_uri, error="access_denied", state=pending.state)
        pkce = Pkce.from_verifier(pending.idp_verifier)
        try:
            token_set, identity = await self._idp.exchange_code(code, pkce, pending.idp_nonce)
        except IdpUnavailable:
            raise LoginError("The company sign-in service is unavailable. Try again in a few minutes.", 503) from None
        except IdpError as exc:
            log.error("IdP code exchange failed client_id=%s reason=%s", pending.client_id, type(exc).__name__)
            raise LoginError("Sign-in failed. Start the connection again.", 502) from None
        session = await self._tokens.create_session(token_set, identity)
        our_code = HrAuthorizationCode(
            code=secrets.token_urlsafe(32),
            scopes=[MCP_SCOPE],
            expires_at=time.time() + CODE_TTL_SECONDS,
            client_id=pending.client_id,
            code_challenge=pending.code_challenge,
            redirect_uri=pending.redirect_uri,
            redirect_uri_provided_explicitly=pending.redirect_uri_provided_explicitly,
            resource=pending.resource,
            subject=session.user_id,
            user_id=session.user_id,
        )
        await self._redis.set(f"mcp-code:{_hash(our_code.code)}", our_code.model_dump_json(), ex=CODE_TTL_SECONDS)
        log.info("sign-in completed user=%s client_id=%s", session.user_id, pending.client_id)
        return construct_redirect_uri(pending.redirect_uri, code=our_code.code, state=pending.state)

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> HrAuthorizationCode | None:
        raw = await self._redis.get(f"mcp-code:{_hash(authorization_code)}")
        if not raw:
            return None
        code = HrAuthorizationCode.model_validate_json(raw)
        return code if code.client_id == client.client_id else None

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: HrAuthorizationCode) -> OAuthToken:
        if not await self._redis.delete(f"mcp-code:{_hash(authorization_code.code)}"):
            raise TokenError("invalid_grant", "authorization code already used")
        return await self._issue(client.client_id, authorization_code.user_id, authorization_code.resource)

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> HrRefreshToken | None:
        raw = await self._redis.get(f"mcp-rt:{_hash(refresh_token)}")
        if not raw:
            return None
        record = json.loads(raw)
        if record["client_id"] != client.client_id:
            return None
        return HrRefreshToken(token=refresh_token, client_id=record["client_id"], scopes=[MCP_SCOPE],
                              user_id=record["user_id"], subject=record["user_id"], resource=record.get("resource"))

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: HrRefreshToken, scopes: list[str]) -> OAuthToken:
        if not await self._redis.delete(f"mcp-rt:{_hash(refresh_token.token)}"):
            raise TokenError("invalid_grant", "refresh token already used")
        if await self._tokens.get_session(refresh_token.user_id) is None:
            raise TokenError("invalid_grant", "sign-in session ended; sign in again")
        return await self._issue(client.client_id, refresh_token.user_id, refresh_token.resource)

    async def load_access_token(self, token: str) -> HrAccessToken | None:
        raw = await self._redis.get(f"mcp-at:{_hash(token)}")
        if not raw:
            return None
        record = json.loads(raw)
        if await self._tokens.get_session(record["user_id"]) is None:
            return None
        return HrAccessToken(token=token, client_id=record["client_id"], scopes=[MCP_SCOPE], expires_at=record["expires_at"],
                             subject=record["user_id"], user_id=record["user_id"], resource=record.get("resource"))

    async def revoke_token(self, token: HrAccessToken | HrRefreshToken) -> None:
        prefix = "mcp-at" if isinstance(token, AccessToken) else "mcp-rt"
        key = f"{prefix}:{_hash(token.token)}"
        raw = await self._redis.get(key)
        pair = json.loads(raw).get("pair") if raw else None
        await self._redis.delete(key, *([pair] if pair else []))

    async def _issue(self, client_id: str, user_id: str, resource: str | None) -> OAuthToken:
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        ttl = self._settings.mcp_token_ttl_seconds
        expires_at = int(time.time()) + ttl
        common = {"client_id": client_id, "user_id": user_id, "resource": resource}
        access_key, refresh_key = f"mcp-at:{_hash(access)}", f"mcp-rt:{_hash(refresh)}"
        await self._redis.set(access_key, json.dumps({**common, "expires_at": expires_at, "pair": refresh_key}), ex=ttl)
        await self._redis.set(refresh_key, json.dumps({**common, "pair": access_key}), ex=self._settings.session_store_ttl_seconds)
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=ttl, refresh_token=refresh, scope=MCP_SCOPE)

