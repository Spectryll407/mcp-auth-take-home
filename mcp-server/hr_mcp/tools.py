import logging
import time
from collections.abc import Awaitable, Callable
from datetime import date
from typing import Annotated, Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
from pydantic import Field
from redis.exceptions import RedisError

from hr_mcp.hr_api import HrApiClient, HrApiError, HrForbidden, HrInvalidRequest, HrNotFound, HrUnavailable
from hr_mcp.idp import IdpMisconfigured, IdpRateLimited, IdpUnavailable
from hr_mcp.oauth import HrAccessToken
from hr_mcp.sessions import NotSignedIn

audit = logging.getLogger("hr_mcp.audit")
log = logging.getLogger(__name__)

EmployeeId = Annotated[str, Field(description="Employee ID such as 'E001'. Leave empty to use the signed-in user.",
                                  pattern=r"^[A-Za-z0-9-]{1,32}$")]

SIGN_IN_AGAIN = ("The user's sign-in session has ended (it expired or was revoked). They must sign in again: "
                 "ask them to reconnect the HR server (in Claude Code: run /mcp, select 'hr', choose Authenticate). "
                 "Do not retry this tool until they have done so.")
TRY_LATER = ("The HR system or the company sign-in service is temporarily unavailable. The user stays signed in. "
             "Tell the user and try again in a minute; do not ask them to sign in again.")

READ_ONLY = ToolAnnotations(readOnlyHint=True, idempotentHint=True, openWorldHint=False)


def _caller() -> HrAccessToken:
    token = get_access_token()
    if not isinstance(token, HrAccessToken):
        raise ToolError(SIGN_IN_AGAIN)
    return token


async def _run(tool: str, action: Callable[[str], Awaitable[Any]], **audit_fields) -> Any:
    caller = _caller()
    started = time.monotonic()
    outcome = "ok"
    try:
        return await action(caller.user_id)
    except NotSignedIn:
        outcome = "signed_out"
        raise ToolError(SIGN_IN_AGAIN) from None
    except HrForbidden as exc:
        outcome = "forbidden"
        raise ToolError(f"Not allowed: {exc} The HR system decides access from the signed-in user's role; "
                        "do not retry with other arguments to work around it.") from None
    except HrNotFound as exc:
        outcome = "not_found"
        raise ToolError(f"Not found: {exc}") from None
    except HrInvalidRequest as exc:
        outcome = "invalid"
        raise ToolError(f"The HR system rejected the input: {exc}") from None
    except IdpRateLimited as exc:
        outcome = "rate_limited"
        raise ToolError(f"The sign-in service is busy. Try again in about {exc.retry_after} seconds; "
                        "the user stays signed in.") from None
    except (IdpUnavailable, HrUnavailable, RedisError):
        outcome = "unavailable"
        raise ToolError(TRY_LATER) from None
    except (IdpMisconfigured, HrApiError) as exc:
        outcome = "error"
        log.error("tool failed tool=%s user=%s reason=%s", tool, caller.user_id, type(exc).__name__)
        raise ToolError("The HR server hit an internal problem. Tell the user; retrying will not help.") from None
    finally:
        fields = " ".join(f"{k}={v}" for k, v in audit_fields.items() if v is not None)
        audit.info("tool=%s user=%s client=%s outcome=%s ms=%d %s", tool, caller.user_id, caller.client_id, outcome,
                   (time.monotonic() - started) * 1000, fields)


def register_tools(mcp: MCPServer, hr: HrApiClient) -> None:
    async def own_id(user_id: str) -> str:
        return (await hr.get(user_id, "/me"))["id"]

    @mcp.tool(annotations=READ_ONLY)
    async def get_my_profile() -> dict:
        """Get the signed-in user's own employee record (ID, name, country, role, start date) and today's date.

        Call this first when you need the user's employee ID or today's date, for example
        before working out dates like "next Monday" for a time-off request.
        """
        async def action(user_id: str) -> dict:
            return {"employee": await hr.get(user_id, "/me"), "today": date.today().isoformat()}
        return await _run("get_my_profile", action)

    @mcp.tool(annotations=READ_ONLY)
    async def list_employees(
        country: Annotated[str | None, Field(description="Optional ISO 3166 two-letter country code, e.g. 'DE'.",
                                             pattern=r"^[A-Za-z]{2}$")] = None,
    ) -> dict:
        """List all employees, optionally filtered by country. Only HR staff may use this.

        For a regular employee this returns 'Not allowed'; use get_my_profile instead.
        """
        params = {"country": country.upper()} if country else None
        return await _run("list_employees", lambda user_id: hr.get(user_id, "/employees", params), country=country)

    @mcp.tool(annotations=READ_ONLY)
    async def get_employee(
        employee_id: Annotated[str, Field(description="Employee ID such as 'E001'.", pattern=r"^[A-Za-z0-9-]{1,32}$")],
    ) -> dict:
        """Get one employee's record by ID.

        Regular employees may only read their own record; HR staff may read anyone's.
        """
        return await _run("get_employee", lambda user_id: hr.get(user_id, f"/employees/{employee_id}"),
                          employee=employee_id)

    @mcp.tool(annotations=READ_ONLY)
    async def list_time_off(employee_id: EmployeeId | None = None) -> dict:
        """List time-off requests (past and upcoming, with status) for an employee.

        Leave employee_id empty for the signed-in user's own time off. Regular employees may
        only see their own; HR staff may see anyone's.
        """
        async def action(user_id: str) -> dict:
            target = employee_id or await own_id(user_id)
            result = await hr.get(user_id, f"/employees/{target}/time-off")
            return {"employee_id": target, **result}
        return await _run("list_time_off", action, employee=employee_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False,
                                          openWorldHint=False))
    async def request_time_off(
        start_date: Annotated[date, Field(description="First day off, YYYY-MM-DD.")],
        end_date: Annotated[date, Field(description="Last day off (inclusive), YYYY-MM-DD. Same as start_date for one day.")],
        reason: Annotated[str, Field(description="Short reason, e.g. 'Vacation' or 'Doctor appointment'.",
                                     min_length=1, max_length=200)],
        employee_id: EmployeeId | None = None,
    ) -> dict:
        """Submit a new time-off request. It is created with status 'pending' and must be approved later.

        Leave employee_id empty to request time off for the signed-in user. Regular employees may
        only request for themselves; HR staff may request for anyone. Confirm the dates with the
        user before calling: each call creates a new request.
        """
        if end_date < start_date:
            raise ToolError("end_date must be on or after start_date.")

        async def action(user_id: str) -> dict:
            target = employee_id or await own_id(user_id)
            body = {"start_date": start_date.isoformat(), "end_date": end_date.isoformat(), "reason": reason}
            return {"employee_id": target, "request": await hr.post(user_id, f"/employees/{target}/time-off", body)}
        return await _run("request_time_off", action, employee=employee_id, start=start_date, end=end_date)
