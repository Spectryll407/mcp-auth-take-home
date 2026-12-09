import hashlib
import json
import logging
import time
from dataclasses import asdict, dataclass, field

from cryptography.fernet import Fernet, InvalidToken
from redis.asyncio import Redis
from redis.exceptions import LockError

from hr_mcp.config import Settings
from hr_mcp.idp import IdpClient, IdpRateLimited, IdpUnavailable, SessionEnded, TokenSet, UserIdentity

log = logging.getLogger(__name__)


class NotSignedIn(Exception):
    pass


@dataclass
class UserSession:
    user_id: str
    subject: str
    email: str | None
    name: str | None
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_at: float
    scope: str
    created_at: float
    token_lifetime: float = 0.0


def user_id_for(issuer: str, subject: str) -> str:
    return hashlib.sha256(f"{issuer}|{subject}".encode()).hexdigest()[:32]


class SessionStore:
    def __init__(self, redis: Redis, encryption_key: str, ttl_seconds: int):
        self._redis = redis
        self._fernet = Fernet(encryption_key)
        self._ttl = ttl_seconds

    @staticmethod
    def _key(user_id: str) -> str:
        return f"idp-session:{user_id}"

    async def get(self, user_id: str) -> UserSession | None:
        raw = await self._redis.get(self._key(user_id))
        if raw is None:
            return None
        try:
            return UserSession(**json.loads(self._fernet.decrypt(raw)))
        except (InvalidToken, ValueError, TypeError):
            log.error("unreadable session record user=%s; deleting it", user_id)
            await self.delete(user_id)
            return None

    async def save(self, session: UserSession) -> None:
        blob = self._fernet.encrypt(json.dumps(asdict(session)).encode())
        await self._redis.set(self._key(session.user_id), blob, ex=self._ttl)

    async def delete(self, user_id: str) -> None:
        await self._redis.delete(self._key(user_id))


class TokenManager:
    COOLDOWN_KEY = "idp-cooldown"

    def __init__(self, settings: Settings, store: SessionStore, idp: IdpClient, redis: Redis):
        self._settings = settings
        self._store = store
        self._idp = idp
        self._redis = redis

    async def create_session(self, tokens: TokenSet, identity: UserIdentity) -> UserSession:
        session = UserSession(
            user_id=user_id_for(self._settings.oidc_issuer, identity.subject),
            subject=identity.subject,
            email=identity.email,
            name=identity.name,
            access_token=tokens.access_token,
            refresh_token=tokens.refresh_token or "",
            expires_at=tokens.expires_at,
            scope=tokens.scope,
            created_at=time.time(),
            token_lifetime=tokens.expires_at - time.time(),
        )
        async with self._lock(session.user_id):
            previous = await self._store.get(session.user_id)
            await self._store.save(session)
        log.info("session created user=%s replaced_previous=%s", session.user_id, previous is not None)
        if previous and previous.refresh_token != session.refresh_token:
            await self._revoke_quietly(previous)
        return session

    async def get_session(self, user_id: str) -> UserSession | None:
        return await self._store.get(user_id)

    async def access_token(self, user_id: str) -> str:
        session = await self._require(user_id)
        if self._fresh(session):
            return session.access_token
        async with self._lock(user_id):
            session = await self._require(user_id)
            if self._fresh(session):
                return session.access_token
            return await self._refresh(session)

    async def access_token_after_rejection(self, user_id: str, rejected_token: str) -> str:
        async with self._lock(user_id):
            session = await self._require(user_id)
            if session.access_token != rejected_token:
                return session.access_token
            return await self._refresh(session, current_token_usable=False)

    async def sign_out(self, user_id: str) -> None:
        async with self._lock(user_id):
            session = await self._store.get(user_id)
            await self._store.delete(user_id)
        if session:
            await self._revoke_quietly(session)
        log.info("signed out user=%s", user_id)

    async def _revoke_quietly(self, session: UserSession) -> None:
        try:
            await self._idp.revoke(session.refresh_token)
        except IdpUnavailable:
            log.warning("could not revoke IdP session user=%s", session.user_id)

    async def _require(self, user_id: str) -> UserSession:
        session = await self._store.get(user_id)
        if session is None:
            raise NotSignedIn("not signed in")
        return session

    def _fresh(self, session: UserSession) -> bool:
        margin = self._settings.refresh_margin_seconds
        if session.token_lifetime > 0:
            margin = min(margin, session.token_lifetime / 4)
        return session.expires_at - margin > time.time()

    async def _refresh(self, session: UserSession, current_token_usable: bool = True) -> str:
        usable_until = session.expires_at if current_token_usable else 0
        cooldown = await self._redis.ttl(self.COOLDOWN_KEY)
        if cooldown > 0:
            return self._fallback(session, usable_until, IdpRateLimited(cooldown))
        try:
            tokens = await self._idp.refresh(session.refresh_token)
        except SessionEnded:
            await self._store.delete(session.user_id)
            log.info("IdP session ended user=%s; local session deleted", session.user_id)
            raise NotSignedIn("sign-in session ended") from None
        except IdpRateLimited as exc:
            await self._redis.set(self.COOLDOWN_KEY, "1", ex=exc.retry_after)
            return self._fallback(session, usable_until, exc)
        except IdpUnavailable as exc:
            return self._fallback(session, usable_until, exc)
        session.access_token = tokens.access_token
        session.refresh_token = tokens.refresh_token or session.refresh_token
        session.expires_at = tokens.expires_at
        session.token_lifetime = tokens.expires_at - time.time()
        session.scope = tokens.scope or session.scope
        await self._store.save(session)
        log.info("access token refreshed user=%s", session.user_id)
        return session.access_token

    def _fallback(self, session: UserSession, usable_until: float, error: Exception) -> str:
        if usable_until > time.time() + 5:
            log.warning("refresh postponed user=%s reason=%s; using current token", session.user_id, type(error).__name__)
            return session.access_token
        raise error

    def _lock(self, user_id: str):
        return _RefreshLock(self._redis, f"idp-refresh-lock:{user_id}", self._settings)


class _RefreshLock:
    def __init__(self, redis: Redis, name: str, settings: Settings):
        self._lock = redis.lock(
            name,
            timeout=settings.refresh_lock_seconds,
            blocking_timeout=settings.refresh_wait_seconds,
            sleep=0.05,
            thread_local=False,
        )

    async def __aenter__(self):
        if not await self._lock.acquire():
            raise IdpUnavailable("token refresh is busy; try again shortly")
        return self

    async def __aexit__(self, *_):
        try:
            await self._lock.release()
        except LockError:
            log.warning("refresh lock expired before release")
