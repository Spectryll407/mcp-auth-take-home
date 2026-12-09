import httpx
import pytest
import respx

from hr_mcp.hr_api import HrApiClient, HrApiError, HrForbidden, HrInvalidRequest, HrNotFound, HrUnavailable

HR = "http://hr-api:8081"


class FakeTokens:
    def __init__(self):
        self.current = "AT-1"
        self.rejections: list[str] = []

    async def access_token(self, user_id: str) -> str:
        return self.current

    async def access_token_after_rejection(self, user_id: str, rejected: str) -> str:
        self.rejections.append(rejected)
        self.current = f"AT-{len(self.rejections) + 1}"
        return self.current


@pytest.fixture
def tokens():
    return FakeTokens()


@pytest.fixture
async def hr(settings, tokens):
    client = HrApiClient(settings, tokens)
    yield client
    await client.aclose()


@respx.mock
async def test_call_carries_the_users_access_token(hr):
    route = respx.get(f"{HR}/me").respond(json={"id": "E001"})

    assert await hr.get("user-1", "/me") == {"id": "E001"}
    assert route.calls.last.request.headers["authorization"] == "Bearer AT-1"


@respx.mock
async def test_401_refreshes_once_and_retries_with_new_token(hr, tokens):
    route = respx.get(f"{HR}/me").mock(side_effect=[httpx.Response(401), httpx.Response(200, json={"id": "E001"})])

    assert await hr.get("user-1", "/me") == {"id": "E001"}
    assert tokens.rejections == ["AT-1"]
    assert route.calls.last.request.headers["authorization"] == "Bearer AT-2"


@respx.mock
async def test_repeated_401_stops_after_one_retry(hr, tokens):
    route = respx.get(f"{HR}/me").respond(401)

    with pytest.raises(HrApiError):
        await hr.get("user-1", "/me")
    assert route.call_count == 2
    assert len(tokens.rejections) == 1


@respx.mock
async def test_403_is_not_retried_and_keeps_api_message(hr, tokens):
    route = respx.get(f"{HR}/employees").respond(403, json={"detail": "Only HR can list employees."})

    with pytest.raises(HrForbidden, match="Only HR can list employees"):
        await hr.get("user-1", "/employees")
    assert route.call_count == 1
    assert tokens.rejections == []


@respx.mock
async def test_404_and_validation_errors_are_mapped(hr):
    respx.get(f"{HR}/employees/E999").respond(404, json={"detail": "Employee 'E999' not found."})
    respx.post(f"{HR}/employees/E001/time-off").respond(422, json={"detail": [
        {"loc": ["body", "start_date"], "msg": "Input should be a valid date"}]})

    with pytest.raises(HrNotFound, match="E999"):
        await hr.get("user-1", "/employees/E999")
    with pytest.raises(HrInvalidRequest, match="start_date: Input should be a valid date"):
        await hr.post("user-1", "/employees/E001/time-off", {"start_date": "tomorrow"})


@respx.mock
@pytest.mark.parametrize("failure", [httpx.Response(503), httpx.ConnectError("refused"), httpx.ReadTimeout("slow")])
async def test_server_and_network_failures_mean_unavailable(hr, failure):
    respx.get(f"{HR}/me").mock(side_effect=[failure])

    with pytest.raises(HrUnavailable):
        await hr.get("user-1", "/me")


@respx.mock
async def test_errors_never_contain_the_access_token(hr, tokens, caplog):
    tokens.current = "AT-very-secret"
    respx.get(f"{HR}/me").mock(side_effect=httpx.ConnectError("refused"))

    with pytest.raises(HrUnavailable) as caught:
        await hr.get("user-1", "/me")
    assert "AT-very-secret" not in str(caught.value) + caplog.text
