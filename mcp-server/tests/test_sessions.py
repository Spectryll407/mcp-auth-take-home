import asyncio
import time

import fakeredis
import pytest
from cryptography.fernet import Fernet

from hr_mcp.idp import IdpRateLimited, IdpUnavailable, SessionEnded, TokenSet, UserIdentity
from hr_mcp.sessions import NotSignedIn, SessionStore, TokenManager

ANA = UserIdentity(subject="ana.garcia@example.com", email="ana.garcia@example.com", name="Ana Garcia")


class FakeIdp:
    def __init__(self, delay: float = 0.05):
        self.delay = delay
        self.refresh_calls = 0
        self.revoked: list[str] = []
        self.next_error: Exception | None = None
        self.used: set[str] = set()

    async def refresh(self, refresh_token: str) -> TokenSet:
        self.refresh_calls += 1
        await asyncio.sleep(self.delay)
        if self.next_error:
            raise self.next_error
        if refresh_token in self.used:
            raise SessionEnded("reuse detected")
        self.used.add(refresh_token)
        n = self.refresh_calls
        return TokenSet(f"AT-{n}", f"RT-{n}", time.time() + 1800, "hr.read")

    async def revoke(self, refresh_token: str) -> None:
        self.revoked.append(refresh_token)


@pytest.fixture
def server():
    return fakeredis.FakeServer()


@pytest.fixture
def key():
    return Fernet.generate_key().decode()


@pytest.fixture
def idp():
    return FakeIdp()


def make_manager(settings, server, key, idp) -> TokenManager:
    redis = fakeredis.FakeAsyncRedis(server=server)
    return TokenManager(settings, SessionStore(redis, key, 3600), idp, redis)


@pytest.fixture
def manager(settings, server, key, idp):
    return make_manager(settings, server, key, idp)


async def signed_in(manager, expires_in: float = 1800, refresh_token: str = "RT-0"):
    tokens = TokenSet("AT-0", refresh_token, time.time() + expires_in, "hr.read")
    return await manager.create_session(tokens, ANA)


async def test_fresh_token_is_used_without_calling_idp(manager, idp):
    session = await signed_in(manager)

    assert await manager.access_token(session.user_id) == "AT-0"
    assert idp.refresh_calls == 0


async def test_token_close_to_expiry_is_refreshed_and_rotation_is_saved(manager, idp):
    session = await signed_in(manager, expires_in=1800)
    session.expires_at = time.time() + 30
    await manager._store.save(session)

    assert await manager.access_token(session.user_id) == "AT-1"
    stored = await manager.get_session(session.user_id)
    assert stored.refresh_token == "RT-1"


async def test_concurrent_requests_on_two_replicas_refresh_only_once(settings, server, key, idp):
    replica_a = make_manager(settings, server, key, idp)
    replica_b = make_manager(settings, server, key, idp)
    session = await signed_in(replica_a, expires_in=0)

    results = await asyncio.gather(*[
        (replica_a if i % 2 else replica_b).access_token(session.user_id) for i in range(20)
    ])

    assert idp.refresh_calls == 1
    assert set(results) == {"AT-1"}


async def test_session_ended_deletes_session_and_asks_for_sign_in(manager, idp):
    session = await signed_in(manager, expires_in=0)
    idp.next_error = SessionEnded("revoked")

    with pytest.raises(NotSignedIn):
        await manager.access_token(session.user_id)
    assert await manager.get_session(session.user_id) is None


async def test_idp_outage_keeps_session_and_uses_still_valid_token(manager, idp):
    session = await signed_in(manager, expires_in=40)
    idp.next_error = IdpUnavailable("down")

    assert await manager.access_token(session.user_id) == "AT-0"
    assert await manager.get_session(session.user_id) is not None


async def test_idp_outage_with_expired_token_fails_but_keeps_session(manager, idp):
    session = await signed_in(manager, expires_in=0)
    idp.next_error = IdpUnavailable("down")

    with pytest.raises(IdpUnavailable):
        await manager.access_token(session.user_id)
    assert await manager.get_session(session.user_id) is not None

    idp.next_error = None
    assert await manager.access_token(session.user_id) == "AT-2"


async def test_rate_limit_sets_shared_cooldown_so_other_replicas_do_not_hammer_idp(settings, server, key, idp):
    replica_a = make_manager(settings, server, key, idp)
    replica_b = make_manager(settings, server, key, idp)
    session = await signed_in(replica_a, expires_in=0)
    idp.next_error = IdpRateLimited(30)

    with pytest.raises(IdpRateLimited):
        await replica_a.access_token(session.user_id)
    with pytest.raises(IdpRateLimited) as caught:
        await replica_b.access_token(session.user_id)

    assert idp.refresh_calls == 1
    assert 0 < caught.value.retry_after <= 30


async def test_rejected_token_from_many_agents_triggers_one_refresh(manager, idp):
    session = await signed_in(manager)

    results = await asyncio.gather(*[manager.access_token_after_rejection(session.user_id, "AT-0") for _ in range(5)])

    assert idp.refresh_calls == 1
    assert set(results) == {"AT-1"}


async def test_rejected_token_with_idp_down_raises_even_if_not_expired(manager, idp):
    session = await signed_in(manager)
    idp.next_error = IdpUnavailable("down")

    with pytest.raises(IdpUnavailable):
        await manager.access_token_after_rejection(session.user_id, "AT-0")


async def test_unknown_user_is_not_signed_in(manager):
    with pytest.raises(NotSignedIn):
        await manager.access_token("nobody")


async def test_tokens_are_encrypted_at_rest(manager, server):
    session = await signed_in(manager, refresh_token="RT-plain-value")

    raw = await fakeredis.FakeAsyncRedis(server=server).get(f"idp-session:{session.user_id}")

    assert b"RT-plain-value" not in raw and b"AT-0" not in raw


async def test_record_encrypted_with_another_key_is_treated_as_signed_out(settings, server, idp, manager):
    session = await signed_in(manager)
    other = make_manager(settings, server, Fernet.generate_key().decode(), idp)

    with pytest.raises(NotSignedIn):
        await other.access_token(session.user_id)


async def test_second_sign_in_replaces_session_and_revokes_the_old_one(manager, idp):
    first = await signed_in(manager, refresh_token="RT-first")
    second = await signed_in(manager, refresh_token="RT-second")

    assert first.user_id == second.user_id
    assert idp.revoked == ["RT-first"]
    assert (await manager.get_session(first.user_id)).refresh_token == "RT-second"


async def test_sign_out_deletes_and_revokes(manager, idp):
    session = await signed_in(manager, refresh_token="RT-x")

    await manager.sign_out(session.user_id)

    assert await manager.get_session(session.user_id) is None
    assert idp.revoked == ["RT-x"]


async def test_short_lived_tokens_are_not_refreshed_on_every_call(manager, idp):
    session = await signed_in(manager, expires_in=60)

    for _ in range(5):
        await manager.access_token(session.user_id)

    assert idp.refresh_calls == 0
