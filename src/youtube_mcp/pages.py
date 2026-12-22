"""HTML shell and Google sign-in helpers shared by the hosted pages."""

import os

from google_auth_oauthlib.flow import Flow
from starlette.requests import Request
from starlette.responses import HTMLResponse

from youtube_mcp.auth import SCOPES

STYLE = """
:root{color-scheme:light dark;--bg:light-dark(#fff,#151515);--ink:light-dark(#151515,#f5f5f5);
--soft:light-dark(#666,#aaa)}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);
font:17px/1.6 "Hind Siliguri","Noto Sans Bengali",system-ui,sans-serif}
main{max-width:46rem;margin:auto;padding:clamp(24px,6vw,56px) 16px}
h1,h2,h3{line-height:1.25;margin:0 0 .4em;text-wrap:balance}h1{font-size:clamp(26px,5vw,38px)}
a{color:inherit}
code,textarea,.url{font-family:monospace;overflow-wrap:anywhere}
code{background:#8882;padding:.1em .3em;border-radius:4px}
textarea,input{width:100%;padding:.6rem;font-size:1rem}
button{min-height:48px;padding:10px 20px;border:0;border-radius:12px;background:var(--ink);
color:var(--bg);font-family:inherit;font-size:17px;font-weight:600;line-height:1.3;cursor:pointer;
display:inline-flex;align-items:center;justify-content:center}
button:focus-visible,a:focus-visible{outline:3px solid var(--ink);outline-offset:3px}
"""


def page(body: str, status: int = 200, style: str = "") -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html lang='bn'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>My Channel Manager</title><style>{STYLE}{style}</style></head>"
        f"<body><main>{body}</main></body></html>",
        status_code=status,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
        },
    )


def base_url(request: Request) -> str:
    """The site's address: the one being visited if PUBLIC_HOSTS lists it."""
    hosts = [h.strip() for h in os.environ.get("PUBLIC_HOSTS", "").split(",") if h.strip()]
    host = os.environ.get("VERCEL_PROJECT_PRODUCTION_URL")
    if hosts:
        host = request.url.netloc if request.url.netloc in hosts else hosts[0]
    return f"https://{host}" if host else str(request.base_url).rstrip("/")


def redirect_uri(request: Request) -> str:
    return f"{base_url(request)}/oauth/callback"


def google_flow(callback: str, scopes: list[str] | None = None) -> Flow:
    return Flow.from_client_config(
        {
            "web": {
                "client_id": os.environ["GOOGLE_CLIENT_ID"].strip(),
                "client_secret": os.environ["GOOGLE_CLIENT_SECRET"].strip(),
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        },
        scopes=scopes or SCOPES,
        redirect_uri=callback,
        autogenerate_code_verifier=False,
    )


def exchange_code(callback: str, code: str) -> dict:
    """Swap a Google authorization code for tokens.

    Uses the raw token response: Flow.fetch_token() raises if the person
    granted fewer scopes than requested, and callers want to explain that.
    """
    flow = google_flow(callback)
    session = flow.oauth2session
    session.scope = None
    return session.fetch_token(
        flow.client_config["token_uri"],
        code=code,
        client_secret=flow.client_config["client_secret"],
        include_client_id=True,
    )
