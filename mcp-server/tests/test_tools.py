import pytest
from mcp.server.mcpserver.exceptions import ToolError
from redis.exceptions import ConnectionError as RedisConnectionError

from hr_mcp import tools
from hr_mcp.hr_api import HrApiError, HrForbidden, HrInvalidRequest, HrNotFound, HrUnavailable
from hr_mcp.idp import IdpMisconfigured, IdpRateLimited, IdpUnavailable
from hr_mcp.oauth import HrAccessToken
from hr_mcp.sessions import NotSignedIn

CALLER = HrAccessToken(token="key-card-secret", client_id="client-a", scopes=["hr"], user_id="user-1")


@pytest.fixture(autouse=True)
def signed_in_caller(monkeypatch):
    monkeypatch.setattr(tools, "get_access_token", lambda: CALLER)


def failing(exc: Exception):
    async def action(user_id: str):
        raise exc
    return action


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (NotSignedIn("ended"), "sign in again"),
        (HrForbidden("Only HR can list employees."), "Not allowed: Only HR can list employees."),
        (HrNotFound("Employee 'E9' not found."), "Not found: Employee 'E9' not found."),
        (HrInvalidRequest("start_date: bad"), "rejected the input: start_date: bad"),
        (IdpRateLimited(12), "about 12 seconds"),
        (IdpUnavailable("down"), "temporarily unavailable"),
        (HrUnavailable("down"), "temporarily unavailable"),
        (RedisConnectionError("redis:6379"), "temporarily unavailable"),
        (IdpMisconfigured("invalid_client"), "internal problem"),
        (HrApiError("401 twice"), "internal problem"),
    ],
)
async def test_every_failure_becomes_a_clear_message_for_the_model(exc, expected):
    with pytest.raises(ToolError, match=expected):
        await tools._run("some_tool", failing(exc))


async def test_outage_message_tells_model_not_to_ask_for_sign_in():
    with pytest.raises(ToolError) as caught:
        await tools._run("some_tool", failing(IdpUnavailable("down")))
    assert "do not ask them to sign in again" in str(caught.value)


async def test_internal_details_do_not_reach_the_model():
    with pytest.raises(ToolError) as caught:
        await tools._run("some_tool", failing(IdpMisconfigured("invalid_client: secret=abc")))
    assert "secret" not in str(caught.value)


async def test_missing_caller_is_treated_as_signed_out(monkeypatch):
    monkeypatch.setattr(tools, "get_access_token", lambda: None)
    with pytest.raises(ToolError, match="sign in again"):
        await tools._run("some_tool", failing(RuntimeError()))


async def test_audit_log_records_who_did_what_without_the_key_card(caplog):
    async def ok(user_id: str):
        return {"user": user_id}

    caplog.set_level("INFO", logger="hr_mcp.audit")
    assert await tools._run("get_employee", ok, employee="E002") == {"user": "user-1"}
    with pytest.raises(ToolError):
        await tools._run("list_employees", failing(HrForbidden("no")))

    assert "tool=get_employee user=user-1 client=client-a outcome=ok" in caplog.text
    assert "employee=E002" in caplog.text
    assert "tool=list_employees user=user-1 client=client-a outcome=forbidden" in caplog.text
    assert "key-card-secret" not in caplog.text
