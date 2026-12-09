import time
from urllib.parse import parse_qs, urlsplit

import fakeredis
import pytest
from cryptography.fernet import Fernet
from mcp.server.auth.provider import AuthorizationParams, RegistrationError, TokenError
from mcp.shared.auth import OAuthClientInformationFull

from hr_mcp.idp import TokenSet, UserIdentity
from hr_mcp.oauth import HrOAuthProvider, LoginError
from hr_mcp.sessions import SessionStore, TokenManager

ANA = UserIdentity(subject="ana.garcia@example.com", email="ana.garcia@example.com", name="Ana Garcia")
REDIRECT = "http://localhost:33418/callback"


class FakeIdp:
    async def authorization_url(self, state, pkce, nonce):
        return f"http://localhost:8080/oauth2/default/v1/authorize?state={state}"

    async def exchange_code(self, code, pkce, nonce):
        return TokenSet("AT-idp", "RT-idp", time.time() + 1800, "hr.read"), ANA

    async def revoke(self, refresh_token):
        pass


@pytest.fixture
def redis():
    return fakeredis.FakeAsyncRedis()


@pytest.fixture
def tokens(settings, redis):
    return TokenManager(settings, SessionStore(redis, Fernet.generate_key().decode(), 3600), FakeIdp(), redis)


@pytest.fixture
def provider(settings, redis, tokens):
    return HrOAuthProvider(settings, redis, FakeIdp(), tokens)


def client(client_id="client-a", redirect=REDIRECT) -> OAuthClientInformationFull:
    return OAuthClientInformationFull(client_id=client_id, client_name="Claude Code", redirect_uris=[redirect],
                                      token_endpoint_auth_method="none")


def params() -> AuthorizationParams:
    return AuthorizationParams(state="client-state", scopes=["hr"], code_challenge="challenge",
                               redirect_uri=REDIRECT, redirect_uri_provided_explicitly=True)


async def start_login(provider, c=None) -> str:
    consent_url = await provider.authorize(c or client(), params())
    pending_id = parse_qs(urlsplit(consent_url).query)["request"][0]
    idp_url = await provider.approve(pending_id)
    return parse_qs(urlsplit(idp_url).query)["state"][0]


async def full_login(provider, c=None):
    c = c or client()
    idp_state = await start_login(provider, c)
    redirect = await provider.complete_login(idp_state, "idp-code", None)
    code = parse_qs(urlsplit(redirect).query)["code"][0]
    loaded = await provider.load_authorization_code(c, code)
    return await provider.exchange_authorization_code(c, loaded)


@pytest.mark.parametrize("uri", ["http://localhost:1234/cb", "http://127.0.0.1:5555/cb", "https://app.example.com/cb"])
async def test_registration_accepts_loopback_and_https(provider, uri):
    await provider.register_client(client(redirect=uri))


async def test_registration_rejects_plain_http_to_other_hosts(provider):
    with pytest.raises(RegistrationError):
        await provider.register_client(client(redirect="http://evil.example.com/cb"))


async def test_authorize_goes_to_consent_page_not_straight_to_idp(provider):
    url = await provider.authorize(client(), params())
    assert url.startswith("http://localhost:8000/oauth/consent?request=")


async def test_full_login_issues_opaque_key_card_not_idp_tokens(provider):
    token = await full_login(provider)

    assert token.access_token not in ("AT-idp", "RT-idp")
    assert (await provider.load_access_token(token.access_token)).user_id


async def test_callback_with_unknown_state_is_rejected(provider):
    with pytest.raises(LoginError):
        await provider.complete_login("forged-state", "idp-code", None)


async def test_callback_cannot_be_replayed(provider):
    idp_state = await start_login(provider)
    await provider.complete_login(idp_state, "idp-code", None)

    with pytest.raises(LoginError):
        await provider.complete_login(idp_state, "idp-code", None)


async def test_idp_error_is_returned_to_client_as_access_denied(provider):
    idp_state = await start_login(provider)

    redirect = await provider.complete_login(idp_state, None, "access_denied")

    assert parse_qs(urlsplit(redirect).query) == {"error": ["access_denied"], "state": ["client-state"]}


async def test_deny_on_consent_page_returns_access_denied(provider):
    pending_id = parse_qs(urlsplit(await provider.authorize(client(), params())).query)["request"][0]

    redirect = await provider.deny(pending_id)

    assert parse_qs(urlsplit(redirect).query)["error"] == ["access_denied"]


async def test_authorization_code_is_bound_to_its_client(provider):
    idp_state = await start_login(provider)
    code = parse_qs(urlsplit(await provider.complete_login(idp_state, "c", None)).query)["code"][0]

    assert await provider.load_authorization_code(client("client-b"), code) is None


async def test_key_card_stops_working_when_idp_session_ends(provider, tokens):
    token = await full_login(provider)
    user_id = (await provider.load_access_token(token.access_token)).user_id

    await tokens._store.delete(user_id)

    assert await provider.load_access_token(token.access_token) is None
    refresh = await provider.load_refresh_token(client(), token.refresh_token)
    with pytest.raises(TokenError):
        await provider.exchange_refresh_token(client(), refresh, ["hr"])


async def test_two_agents_share_one_idp_session(provider):
    first = await full_login(provider, client("client-a"))
    second = await full_login(provider, client("client-b"))

    a = await provider.load_access_token(first.access_token)
    b = await provider.load_access_token(second.access_token)
    assert a.user_id == b.user_id
    assert a.client_id != b.client_id


async def test_key_cards_are_stored_only_as_hashes(provider, redis):
    token = await full_login(provider)

    dump = b" ".join([k for k in await redis.keys("*")] + [v for k in await redis.keys("mcp-*") if (v := await redis.get(k))])

    assert token.access_token.encode() not in dump
    assert token.refresh_token.encode() not in dump


async def test_revoking_refresh_card_also_revokes_its_access_card(provider):
    token = await full_login(provider)

    await provider.revoke_token(await provider.load_refresh_token(client(), token.refresh_token))

    assert await provider.load_access_token(token.access_token) is None
