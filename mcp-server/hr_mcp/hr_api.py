import logging
from typing import Any

import httpx

from hr_mcp.config import Settings
from hr_mcp.sessions import TokenManager

log = logging.getLogger(__name__)


class HrApiError(Exception):
    pass


class HrForbidden(HrApiError):
    pass


class HrNotFound(HrApiError):
    pass


class HrInvalidRequest(HrApiError):
    pass


class HrUnavailable(HrApiError):
    pass


class HrApiClient:
    def __init__(self, settings: Settings, tokens: TokenManager, http: httpx.AsyncClient | None = None):
        self._base = settings.hr_api_url.rstrip("/")
        self._timeout = settings.hr_api_timeout_seconds
        self._tokens = tokens
        self._http = http or httpx.AsyncClient()

    async def aclose(self) -> None:
        await self._http.aclose()

    async def get(self, user_id: str, path: str, params: dict | None = None) -> Any:
        return await self._call(user_id, "GET", path, params=params)

    async def post(self, user_id: str, path: str, body: dict) -> Any:
        return await self._call(user_id, "POST", path, json=body)

    async def _call(self, user_id: str, method: str, path: str, **kwargs) -> Any:
        token = await self._tokens.access_token(user_id)
        response = await self._send(method, path, token, **kwargs)
        if response.status_code == 401:
            log.info("HR API rejected access token user=%s; refreshing once", user_id)
            token = await self._tokens.access_token_after_rejection(user_id, token)
            response = await self._send(method, path, token, **kwargs)
        return self._result(response, method, path, user_id)

    async def _send(self, method: str, path: str, token: str, **kwargs) -> httpx.Response:
        try:
            return await self._http.request(
                method, f"{self._base}{path}", headers={"Authorization": f"Bearer {token}"}, timeout=self._timeout, **kwargs
            )
        except httpx.TransportError as exc:
            raise HrUnavailable(f"the HR system is unreachable ({type(exc).__name__})") from None

    def _result(self, response: httpx.Response, method: str, path: str, user_id: str) -> Any:
        status = response.status_code
        log.info("HR API call user=%s method=%s path=%s status=%s", user_id, method, path, status)
        if status < 300:
            return response.json()
        detail = _detail(response)
        if status == 401:
            raise HrApiError("the HR system rejected the credentials even after a refresh")
        if status == 403:
            raise HrForbidden(detail or "you are not allowed to do this")
        if status == 404:
            raise HrNotFound(detail or "not found")
        if status in (400, 422):
            raise HrInvalidRequest(detail or "the request was invalid")
        if status >= 500:
            raise HrUnavailable(f"the HR system returned HTTP {status}")
        raise HrApiError(f"unexpected HR system response HTTP {status}")


def _detail(response: httpx.Response) -> str:
    try:
        detail = response.json().get("detail", "")
    except ValueError:
        return ""
    if isinstance(detail, list):
        return "; ".join(f"{'.'.join(str(p) for p in d.get('loc', [])[1:])}: {d.get('msg', '')}" for d in detail)
    return str(detail)
