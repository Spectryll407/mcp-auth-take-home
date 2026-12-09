import logging
import secrets

from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from redis.asyncio import Redis
from redis.exceptions import RedisError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from hr_mcp.config import Settings, get_settings
from hr_mcp.hr_api import HrApiClient
from hr_mcp.idp import IdpClient
from hr_mcp.oauth import MCP_SCOPE, HrOAuthProvider, LoginError
from hr_mcp.pages import consent_page, error_page
from hr_mcp.sessions import SessionStore, TokenManager
from hr_mcp.tools import register_tools

log = logging.getLogger("hr_mcp")

CSRF_COOKIE = "hr_mcp_consent"
INSTRUCTIONS = (
    "Tools for the company HR system. Every call runs as the signed-in user, and the HR system decides "
    "what that user may see: regular employees see only their own records, HR staff see everyone. "
    "Use get_my_profile to learn who the user is and today's date."
)


class StripQueryString(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and len(record.args) >= 3 and isinstance(record.args[2], str):
            record.args = (*record.args[:2], record.args[2].split("?", 1)[0], *record.args[3:])
        return True


class StorageOutageGuard:
    def __init__(self, inner):
        self._inner = inner

    async def __call__(self, scope, receive, send):
        started = False

        async def tracking_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self._inner(scope, receive, tracking_send)
        except RedisError as exc:
            log.error("session storage unavailable (%s)", type(exc).__name__)
            if started or scope["type"] != "http":
                raise
            await JSONResponse(
                {"error": "temporarily_unavailable", "error_description": "Session storage is unavailable. Try again shortly."},
                status_code=503,
                headers={"Retry-After": "10"},
            )(scope, receive, send)


def create_app(settings: Settings, redis: Redis, idp: IdpClient, hr: HrApiClient | None = None) -> Starlette:
    token_manager = TokenManager(
        settings,
        SessionStore(redis, settings.token_encryption_key.get_secret_value(), settings.session_store_ttl_seconds),
        idp,
        redis,
    )
    provider = HrOAuthProvider(settings, redis, idp, token_manager)
    public_url = settings.public_url.rstrip("/")

    mcp = MCPServer(
        name="hr",
        instructions=INSTRUCTIONS,
        auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url=public_url,
            resource_server_url=f"{public_url}/mcp",
            validate_token_resource=False,
            required_scopes=[MCP_SCOPE],
            client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=[MCP_SCOPE], default_scopes=[MCP_SCOPE]),
            revocation_options=RevocationOptions(enabled=True),
        ),
    )
    register_tools(mcp, hr or HrApiClient(settings, token_manager))

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    @mcp.custom_route("/oauth/consent", methods=["GET"])
    async def show_consent(request: Request) -> Response:
        try:
            pending = await provider.pending_login(request.query_params.get("request", ""))
        except LoginError as exc:
            return error_page(str(exc), exc.status)
        csrf = secrets.token_urlsafe(32)
        response = consent_page(pending.id, csrf, pending.client_name, pending.redirect_uri, settings.oidc_issuer)
        response.set_cookie(CSRF_COOKIE, csrf, httponly=True, samesite="strict", path="/oauth/consent", max_age=600)
        return response

    @mcp.custom_route("/oauth/consent", methods=["POST"])
    async def submit_consent(request: Request) -> Response:
        form = await request.form()
        cookie = request.cookies.get(CSRF_COOKIE, "")
        if not cookie or not secrets.compare_digest(cookie, str(form.get("csrf", ""))):
            return error_page("This form has expired. Start the connection again from your MCP client.", 400)
        try:
            if form.get("decision") == "allow":
                target = await provider.approve(str(form.get("request", "")))
            else:
                target = await provider.deny(str(form.get("request", "")))
        except LoginError as exc:
            return error_page(str(exc), exc.status)
        return RedirectResponse(target, status_code=303)

    @mcp.custom_route("/oauth/callback", methods=["GET"])
    async def idp_callback(request: Request) -> Response:
        params = request.query_params
        try:
            target = await provider.complete_login(params.get("state", ""), params.get("code"), params.get("error"))
        except LoginError as exc:
            return error_page(str(exc), exc.status)
        return RedirectResponse(target, status_code=302)

    app = mcp.streamable_http_app(host="0.0.0.0")
    app.add_middleware(StorageOutageGuard)
    return app


def build_app() -> Starlette:
    settings = get_settings()
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").addFilter(StripQueryString())
    return create_app(settings, Redis.from_url(settings.redis_url), IdpClient(settings))
