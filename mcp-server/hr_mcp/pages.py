import html
from urllib.parse import urlsplit

from starlette.responses import HTMLResponse


def _security_headers(form_targets: tuple[str, ...] = ()) -> dict:
    form_action = " ".join(("'self'", *form_targets))
    return {
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": f"default-src 'none'; style-src 'unsafe-inline'; form-action {form_action}; frame-ancestors 'none'",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
    }


def origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


_STYLE = """body{font-family:system-ui,sans-serif;max-width:440px;margin:80px auto;padding:0 16px;color:#1b2030}
h1{font-size:1.4rem}.box{border:1px solid #c9cede;border-radius:10px;padding:16px;margin:16px 0}
button{font-size:1rem;padding:8px 18px;border-radius:6px;border:1px solid #1b2030;cursor:pointer;margin-right:8px}
.allow{background:#1b2030;color:#fff}code{background:#eef0f6;padding:1px 4px;border-radius:4px}"""


def _page(title: str, body: str, status: int = 200, form_targets: tuple[str, ...] = ()) -> HTMLResponse:
    return HTMLResponse(
        f"<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
        f"<style>{_STYLE}</style></head><body>{body}</body></html>",
        status_code=status,
        headers=_security_headers(form_targets),
    )


def consent_page(request_id: str, csrf: str, client_name: str, redirect_uri: str, idp_login_url: str) -> HTMLResponse:
    target = urlsplit(redirect_uri)
    return _page("Allow access to HR", f"""
<h1>Allow access to the HR system?</h1>
<div class="box">
<p><b>{html.escape(client_name)}</b> wants to use the HR system <b>as you</b>:
read your HR records and request time off.</p>
<p>After you sign in, you will be sent back to <code>{html.escape(f"{target.scheme}://{target.netloc}")}</code>.</p>
</div>
<p>Only allow this if you just started connecting this app yourself.</p>
<form method="post" action="/oauth/consent">
<input type="hidden" name="request" value="{html.escape(request_id)}">
<input type="hidden" name="csrf" value="{html.escape(csrf)}">
<button class="allow" name="decision" value="allow" type="submit">Allow</button>
<button name="decision" value="deny" type="submit">Deny</button>
</form>""", form_targets=(origin(idp_login_url), origin(redirect_uri)))


def error_page(message: str, status: int) -> HTMLResponse:
    return _page("Sign-in problem", f"<h1>Sign-in problem</h1><p>{html.escape(message)}</p>", status)
