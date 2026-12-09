import time
import base64
import hashlib
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import respx

from hr_mcp.idp import IdpClient, IdpMisconfigured, IdpRateLimited, IdpUnavailable, Pkce, SessionEnded, TokenSet
from tests.conftest import CLIENT_SECRET, INTERNAL, SigningKey, discovery_document

TOKEN_URL = f"{INTERNAL}/v1/token"
JWKS_URL = f"{INTERNAL}/v1/keys"


@pytest.fixture
def idp_mock():
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"{INTERNAL}/.well-known/openid-configuration").respond(json=discovery_document())
        yield mock


@pytest.fixture
async def idp(settings):
    client = IdpClient(settings)
    yield client
    await client.aclose()


def token_body(**extra) -> dict:
    return {"access_token": "AT-secret", "refresh_token": "RT-secret", "expires_in": 1800, "scope": "openid", **extra}


async def test_browser_url_is_public_and_back_channel_calls_go_internal(idp, idp_mock):
    token_route = idp_mock.post(TOKEN_URL).respond(json=token_body())

    url = await idp.authorization_url("state-1", Pkce.new(), "nonce-1")
    await idp.refresh("RT-old")

    assert url.startswith("http://localhost:8080/oauth2/default/v1/authorize?")
    assert token_route.called


async def test_authorization_url_carries_pkce_state_nonce_and_offline_access(idp, idp_mock):
    pkce = Pkce.new()

    query = parse_qs(urlsplit(await idp.authorization_url("state-1", pkce, "nonce-1")).query)

    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"] == [pkce.challenge]
    assert query["state"] == ["state-1"]
    assert query["nonce"] == ["nonce-1"]
    assert "offline_access" in query["scope"][0].split()
    assert query["redirect_uri"] == ["http://localhost:8000/oauth/callback"]


def test_pkce_challenge_is_s256_of_verifier():
    pkce = Pkce.new()
    expected = base64.urlsafe_b64encode(hashlib.sha256(pkce.verifier.encode()).digest()).rstrip(b"=").decode()
    assert pkce.challenge == expected


async def test_discovery_with_wrong_issuer_is_rejected(settings):
    with respx.mock:
        respx.get(f"{INTERNAL}/.well-known/openid-configuration").respond(json={**discovery_document(), "issuer": "http://evil"})
        client = IdpClient(settings)
        with pytest.raises(IdpMisconfigured):
            await client.authorization_url("s", Pkce.new(), "n")
        await client.aclose()


@pytest.mark.parametrize(
    ("status", "body", "headers", "expected"),
    [
        (400, {"error": "invalid_grant"}, {}, SessionEnded),
        (503, {"error": "temporarily_unavailable"}, {}, IdpUnavailable),
        (502, None, {}, IdpUnavailable),
        (429, {"error": "rate_limit_exceeded"}, {"Retry-After": "7"}, IdpRateLimited),
        (401, {"error": "invalid_client"}, {}, IdpMisconfigured),
    ],
)
async def test_refresh_errors_are_classified(idp, idp_mock, status, body, headers, expected):
    if body is None:
        idp_mock.post(TOKEN_URL).respond(status, text="<html>Bad gateway</html>", headers=headers)
    else:
        idp_mock.post(TOKEN_URL).respond(status, json=body, headers=headers)

    with pytest.raises(expected) as caught:
        await idp.refresh("RT-old")

    if expected is IdpRateLimited:
        assert caught.value.retry_after == 7


@pytest.mark.parametrize("network_error", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow")])
async def test_network_failures_mean_unavailable_not_session_ended(idp, idp_mock, network_error):
    idp_mock.post(TOKEN_URL).mock(side_effect=network_error)

    with pytest.raises(IdpUnavailable):
        await idp.refresh("RT-old")


async def test_refresh_sends_client_credentials_with_basic_auth(idp, idp_mock):
    route = idp_mock.post(TOKEN_URL).respond(json=token_body())

    await idp.refresh("RT-old")

    header = route.calls.last.request.headers["authorization"]
    assert base64.b64decode(header.removeprefix("Basic ")).decode() == f"mcp-hr-server:{CLIENT_SECRET}"


async def test_exchange_code_verifies_id_token_and_returns_identity(idp, idp_mock, signing_key):
    idp_mock.get(JWKS_URL).respond(json=signing_key.jwks())
    idp_mock.post(TOKEN_URL).respond(json=token_body(id_token=signing_key.id_token("nonce-1")))

    tokens, identity = await idp.exchange_code("code-1", Pkce.new(), "nonce-1")

    assert identity.subject == "ana.garcia@example.com"
    assert tokens.refresh_token == "RT-secret"


async def test_exchange_code_rejects_wrong_nonce(idp, idp_mock, signing_key):
    idp_mock.get(JWKS_URL).respond(json=signing_key.jwks())
    idp_mock.post(TOKEN_URL).respond(json=token_body(id_token=signing_key.id_token("other-nonce")))

    with pytest.raises(IdpMisconfigured):
        await idp.exchange_code("code-1", Pkce.new(), "nonce-1")


async def test_exchange_code_rejects_token_signed_by_unknown_key(idp, idp_mock, signing_key):
    stranger = SigningKey("key-1")
    idp_mock.get(JWKS_URL).respond(json=signing_key.jwks())
    idp_mock.post(TOKEN_URL).respond(json=token_body(id_token=stranger.id_token("nonce-1")))

    with pytest.raises(IdpMisconfigured):
        await idp.exchange_code("code-1", Pkce.new(), "nonce-1")


async def test_exchange_code_refetches_keys_after_key_rotation(idp, idp_mock, signing_key):
    rotated = SigningKey("key-2")
    idp_mock.get(JWKS_URL).mock(side_effect=[
        httpx.Response(200, json=signing_key.jwks()),
        httpx.Response(200, json=rotated.jwks()),
    ])
    idp_mock.post(TOKEN_URL).mock(side_effect=[
        httpx.Response(200, json=token_body(id_token=signing_key.id_token("n1"))),
        httpx.Response(200, json=token_body(id_token=rotated.id_token("n2"))),
    ])

    await idp.exchange_code("code-1", Pkce.new(), "n1")
    _, identity = await idp.exchange_code("code-2", Pkce.new(), "n2")

    assert identity.subject == "ana.garcia@example.com"


async def test_exchange_code_without_refresh_token_is_a_config_error(idp, idp_mock, signing_key):
    idp_mock.get(JWKS_URL).respond(json=signing_key.jwks())
    idp_mock.post(TOKEN_URL).respond(json={"access_token": "AT", "expires_in": 1800, "id_token": signing_key.id_token("n")})

    with pytest.raises(IdpMisconfigured, match="offline_access"):
        await idp.exchange_code("code-1", Pkce.new(), "n")


async def test_secrets_never_appear_in_errors_reprs_or_logs(idp, idp_mock, caplog, settings):
    idp_mock.post(TOKEN_URL).respond(400, json={"error": "invalid_grant", "error_description": "bad"})

    with pytest.raises(SessionEnded) as caught:
        await idp.refresh("RT-very-secret")

    visible = " ".join([str(caught.value), repr(caught.value), caplog.text, repr(settings),
                        repr(TokenSet("AT-very-secret", "RT-very-secret", 0.0))])
    for secret in ("RT-very-secret", "AT-very-secret", CLIENT_SECRET):
        assert secret not in visible


async def test_refresh_keeps_old_refresh_token_when_idp_does_not_rotate(idp, idp_mock):
    idp_mock.post(TOKEN_URL).respond(json={"access_token": "AT", "expires_in": 1800})

    tokens = await idp.refresh("RT-old")

    assert tokens.refresh_token == "RT-old"


async def test_missing_expires_in_does_not_mean_already_expired(idp, idp_mock):
    idp_mock.post(TOKEN_URL).respond(json={"access_token": "AT", "refresh_token": "RT"})

    tokens = await idp.refresh("RT-old")

    assert tokens.expires_at > time.time() + 60


async def test_discovery_not_found_is_config_error_not_outage(settings):
    with respx.mock:
        respx.get(f"{INTERNAL}/.well-known/openid-configuration").respond(404)
        client = IdpClient(settings)
        with pytest.raises(IdpMisconfigured):
            await client.authorization_url("s", Pkce.new(), "n")
        await client.aclose()


async def test_jwks_fetched_once_when_key_is_known(idp, idp_mock, signing_key):
    jwks_route = idp_mock.get(JWKS_URL).respond(json=signing_key.jwks())
    idp_mock.post(TOKEN_URL).mock(side_effect=[
        httpx.Response(200, json=token_body(id_token=signing_key.id_token("n1"))),
        httpx.Response(200, json=token_body(id_token=signing_key.id_token("n2"))),
    ])

    await idp.exchange_code("c1", Pkce.new(), "n1")
    await idp.exchange_code("c2", Pkce.new(), "n2")

    assert jwks_route.call_count == 1
