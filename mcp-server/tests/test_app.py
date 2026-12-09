import logging
import re
from urllib.parse import parse_qs, urlencode, urlsplit

import fakeredis
import httpx
import pytest
from cryptography.fernet import Fernet
from redis.asyncio import Redis

from hr_mcp.app import StripQueryString, create_app
from hr_mcp.config import Settings
from hr_mcp.idp import Pkce

CLIENT_REDIRECT = "http://localhost:33418/callback"


class FakeIdp:
    async def authorization_url(self, state, pkce, nonce):
        return f"http://localhost:8080/oauth2/default/v1/authorize?state={state}"


@pytest.fixture
def app_settings(settings):
    return Settings(**{**settings.model_dump(), "oidc_client_secret": "x", "token_encryption_key": Fernet.generate_key().decode()})


@pytest.fixture
async def browser(app_settings):
    app = create_app(app_settings, fakeredis.FakeAsyncRedis(), FakeIdp())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost:8000") as client:
        yield client


async def register(browser, name="Claude Code") -> str:
    response = await browser.post("/register", json={"client_name": name, "redirect_uris": [CLIENT_REDIRECT],
                                                     "token_endpoint_auth_method": "none"})
    assert response.status_code == 201
    return response.json()["client_id"]


async def open_consent(browser, name="Claude Code") -> httpx.Response:
    client_id = await register(browser, name)
    query = urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": CLIENT_REDIRECT,
                       "code_challenge": Pkce.new().challenge, "code_challenge_method": "S256", "state": "client-state"})
    authorize = await browser.get(f"/authorize?{query}")
    return await browser.get(authorize.headers["location"])


def consent_form(page: httpx.Response) -> dict:
    return dict(re.findall(r'name="(request|csrf)" value="([^"]+)"', page.text))


async def test_consent_page_allows_redirects_only_to_idp_and_client(browser):
    page = await open_consent(browser)

    csp = page.headers["content-security-policy"]
    assert "form-action 'self' http://localhost:8080 http://localhost:33418;" in csp
    assert "frame-ancestors 'none'" in csp
    assert page.headers["x-frame-options"] == "DENY"


async def test_allow_sends_browser_to_idp_login(browser):
    page = await open_consent(browser)

    response = await browser.post("/oauth/consent", data={**consent_form(page), "decision": "allow"})

    assert response.status_code == 303
    assert response.headers["location"].startswith("http://localhost:8080/oauth2/default/v1/authorize")


async def test_double_click_on_allow_still_reaches_idp(browser):
    page = await open_consent(browser)
    form = {**consent_form(page), "decision": "allow"}

    first = await browser.post("/oauth/consent", data=form)
    second = await browser.post("/oauth/consent", data=form)

    assert first.status_code == second.status_code == 303
    assert second.headers["location"].startswith("http://localhost:8080/")


async def test_deny_returns_access_denied_to_client(browser):
    page = await open_consent(browser)

    response = await browser.post("/oauth/consent", data={**consent_form(page), "decision": "deny"})

    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert response.headers["location"].startswith(CLIENT_REDIRECT)
    assert query == {"error": ["access_denied"], "state": ["client-state"]}


async def test_consent_post_from_another_site_is_rejected(browser):
    page = await open_consent(browser)
    browser.cookies.clear()

    response = await browser.post("/oauth/consent", data={**consent_form(page), "decision": "allow"})

    assert response.status_code == 400


async def test_consent_post_with_wrong_csrf_value_is_rejected(browser):
    page = await open_consent(browser)

    response = await browser.post("/oauth/consent", data={**consent_form(page), "csrf": "guessed", "decision": "allow"})

    assert response.status_code == 400


async def test_client_name_is_escaped_on_consent_page(browser):
    page = await open_consent(browser, name="<script>alert(1)</script>")

    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;" in page.text


async def test_callback_with_forged_state_shows_error_page(browser):
    response = await browser.get("/oauth/callback?code=x&state=forged")

    assert response.status_code == 400
    assert response.headers["cache-control"] == "no-store"


async def test_mcp_without_key_card_points_client_to_login_metadata(browser):
    response = await browser.post("/mcp", json={})

    assert response.status_code == 401
    assert "resource_metadata=" in response.headers["www-authenticate"]


async def test_storage_outage_returns_503_not_500(app_settings):
    unreachable = Redis.from_url("redis://127.0.0.1:1", socket_connect_timeout=0.2)
    app = create_app(app_settings, unreachable, FakeIdp())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost:8000") as client:
        response = await client.post("/mcp", json={}, headers={"authorization": "Bearer some-key-card"})

    assert response.status_code == 503
    assert response.headers["retry-after"] == "10"


def test_access_log_never_contains_query_strings():
    record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                               ("1.2.3.4:5", "GET", "/oauth/callback?code=SECRET&state=S", "1.1", 302), None)

    StripQueryString().filter(record)

    assert "SECRET" not in record.getMessage()
    assert "/oauth/callback" in record.getMessage()
