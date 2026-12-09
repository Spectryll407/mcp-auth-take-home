import base64
import hashlib
import json
import re
import secrets
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import pytest

pytestmark = pytest.mark.e2e

MCP = "http://localhost:8000"
IDP = "http://localhost:8080"
REDIRECT = "http://localhost:33418/callback"
PASSWORD = "Passw0rd!"


def admin(path: str, **body) -> dict:
    return httpx.post(f"{IDP}/admin/{path}", json=body).json()


def idp_stats() -> dict:
    return httpx.get(f"{IDP}/admin/stats").json()["stats"]


@pytest.fixture(autouse=True)
def stack_running():
    try:
        httpx.get(f"{MCP}/health", timeout=2).raise_for_status()
    except httpx.HTTPError:
        pytest.skip("docker compose stack is not running")
    defaults = {"access_token_ttl_seconds": 1800, "session_lifetime_seconds": 86400, "outage": False,
                "latency_ms": 0, "rate_limit_per_minute": 30}
    admin("config", **defaults)
    yield
    admin("config", **defaults)


class Agent:
    def __init__(self, username: str, browser: httpx.Client | None = None):
        self.browser = browser or httpx.Client()
        self.access_token = self._sign_in(username)
        self.session_id = None
        self._next_id = 0
        self._rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "e2e", "version": "1"}})
        httpx.post(f"{MCP}/mcp", headers=self._headers(), json={"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _sign_in(self, username: str) -> str:
        client = httpx.post(f"{MCP}/register", json={"client_name": "e2e agent", "redirect_uris": [REDIRECT],
                                                     "token_endpoint_auth_method": "none"}).json()
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        query = urlencode({"response_type": "code", "client_id": client["client_id"], "redirect_uri": REDIRECT,
                           "code_challenge": challenge, "code_challenge_method": "S256", "state": "e2e"})
        consent_url = self.browser.get(f"{MCP}/authorize?{query}").headers["location"]
        form = dict(re.findall(r'name="(request|csrf)" value="([^"]+)"', self.browser.get(consent_url).text))
        idp_url = self.browser.post(f"{MCP}/oauth/consent", data={**form, "decision": "allow"}).headers["location"]
        login_params = {k: v[0] for k, v in parse_qs(urlsplit(idp_url).query).items()}
        idp_page = self.browser.get(idp_url)
        if idp_page.status_code == 200:
            idp_page = self.browser.post(idp_url.split("?")[0], data={**login_params, "username": username, "password": PASSWORD})
        final = self.browser.get(idp_page.headers["location"]).headers["location"]
        code = parse_qs(urlsplit(final).query)["code"][0]
        token = httpx.post(f"{MCP}/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                                 "code_verifier": verifier, "client_id": client["client_id"]})
        token.raise_for_status()
        assert "eyJ" not in token.text
        return token.json()["access_token"]

    def _headers(self) -> dict:
        headers = {"accept": "application/json, text/event-stream", "authorization": f"Bearer {self.access_token}"}
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        return headers

    def _rpc(self, method: str, params: dict) -> httpx.Response:
        self._next_id += 1
        response = httpx.post(f"{MCP}/mcp", headers=self._headers(), timeout=30,
                              json={"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params})
        self.session_id = response.headers.get("mcp-session-id", self.session_id)
        return response

    def call(self, tool: str, **arguments) -> tuple[bool, object]:
        response = self._rpc("tools/call", {"name": tool, "arguments": arguments})
        if response.status_code != 200:
            return False, response.status_code
        events = [line[5:] for line in response.text.splitlines() if line.startswith("data:")]
        result = json.loads(events[-1] if events else response.text)["result"]
        text = result["content"][0]["text"]
        return (False, text) if result.get("isError") else (True, json.loads(text))


def test_each_user_acts_as_themselves():
    ana = Agent("ana.garcia@example.com")
    sophie = Agent("sophie.muller@example.com")

    ok, profile = ana.call("get_my_profile")
    assert ok and profile["employee"]["id"] == "E001"
    ok, message = ana.call("list_employees", country="DE")
    assert not ok and "Not allowed" in message
    ok, result = sophie.call("list_employees", country="DE")
    assert ok and {e["id"] for e in result["employees"]} == {"E002", "E005"}


def test_second_agent_reuses_the_sign_in_and_session():
    first = Agent("lukas.becker@example.com")
    sessions_before = httpx.get(f"{IDP}/admin/stats").json()["active_sessions"].get("lukas.becker@example.com")

    second = Agent("this-user-is-never-asked", browser=first.browser)

    assert second.call("get_my_profile")[1]["employee"]["id"] == "E002"
    assert first.call("get_my_profile")[0]
    assert httpx.get(f"{IDP}/admin/stats").json()["active_sessions"]["lukas.becker@example.com"] == sessions_before


def test_key_rotation_is_invisible_to_the_user():
    agent = Agent("ana.garcia@example.com")
    before = idp_stats()

    admin("rotate-keys")
    ok, _ = agent.call("get_my_profile")

    after = idp_stats()
    assert ok
    assert after["refresh_token_grants"] - before["refresh_token_grants"] == 1
    assert after["refresh_token_reuse_detected"] == before["refresh_token_reuse_detected"]


def test_idp_outage_keeps_the_user_signed_in():
    admin("config", access_token_ttl_seconds=3)
    agent = Agent("ana.garcia@example.com")
    admin("config", outage=True)
    time.sleep(3.5)

    ok, message = agent.call("get_my_profile")
    assert not ok and "temporarily unavailable" in message

    admin("config", outage=False)
    assert agent.call("get_my_profile")[0]


def test_offboarded_user_loses_access_and_must_sign_in_again():
    admin("config", access_token_ttl_seconds=3)
    agent = Agent("ana.garcia@example.com")

    admin("revoke-sessions", username="ana.garcia@example.com")
    time.sleep(3.5)

    ok, message = agent.call("get_my_profile")
    assert not ok and "sign in again" in message
    assert agent.call("get_my_profile") == (False, 401)
