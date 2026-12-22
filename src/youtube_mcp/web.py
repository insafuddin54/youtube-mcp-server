"""Hosted (HTTP) version of the server, for platforms such as Vercel.

Routes:
- /             health page
- /setup        one-time Google sign-in that yields a refresh token
- /oauth/callback
- /mcp          MCP endpoint, "Authorization: Bearer <MCP_ACCESS_TOKEN>"
- /mcp/<token>  same endpoint, for clients that cannot send custom headers

Everything that touches the channel requires MCP_ACCESS_TOKEN, and the server
refuses to work until that variable is set.
"""

import hashlib
import hmac
import html
import os
import secrets
import time
from urllib.parse import parse_qs

from google_auth_oauthlib.flow import Flow
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

from youtube_mcp.auth import SCOPES
from youtube_mcp.server import auth, mcp

MIN_TOKEN_LENGTH = 24
STATE_COOKIE = "yt_oauth_state"
STATE_MAX_AGE = 600

# These need a local browser or files on the server's own disk. Reading
# arbitrary server paths would also expose the host's secrets.
LOCAL_ONLY_TOOLS = ("youtube_auth", "youtube_upload_video", "youtube_set_thumbnail")


def _access_token() -> str | None:
    token = os.environ.get("MCP_ACCESS_TOKEN", "").strip()
    return token if len(token) >= MIN_TOKEN_LENGTH else None


def _matches(candidate: str) -> bool:
    expected = _access_token()
    return expected is not None and hmac.compare_digest(candidate.encode(), expected.encode())


def _page(body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html lang='bn'><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>YouTube MCP Server</title><style>"
        "body{font:16px/1.6 system-ui,sans-serif;max-width:42rem;margin:3rem auto;padding:0 1rem}"
        "code,textarea{font-family:monospace;overflow-wrap:anywhere}"
        "code{background:#8882;padding:.1em .3em}"
        "textarea,input{width:100%;box-sizing:border-box;padding:.6rem;font-size:1rem}"
        "button{margin-top:1rem;padding:.6rem 1.2rem;font-size:1rem}</style>"
        f"<h1>YouTube MCP Server</h1>{body}</html>",
        status_code=status,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
        },
    )


def _redirect_uri(request: Request) -> str:
    host = os.environ.get("VERCEL_PROJECT_PRODUCTION_URL")
    if host:
        return f"https://{host}/oauth/callback"
    return f"{str(request.base_url).rstrip('/')}/oauth/callback"


def _flow(redirect_uri: str) -> Flow:
    return Flow.from_client_config(
        {
            "web": {
                "client_id": os.environ["GOOGLE_CLIENT_ID"].strip(),
                "client_secret": os.environ["GOOGLE_CLIENT_SECRET"].strip(),
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        },
        scopes=SCOPES,
        redirect_uri=redirect_uri,
        autogenerate_code_verifier=False,
    )


def _sign(value: str) -> str:
    key = (_access_token() or "").encode()
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def _new_state() -> str:
    value = f"{int(time.time())}.{secrets.token_urlsafe(16)}"
    return f"{value}.{_sign(value)}"


def _valid_state(state: str, cookie: str) -> bool:
    if not _access_token() or not state:
        return False
    if not hmac.compare_digest(state.encode(), cookie.encode()):
        return False
    value, _, signature = state.rpartition(".")
    if not hmac.compare_digest(signature.encode(), _sign(value).encode()):
        return False
    return time.time() - int(value.split(".")[0]) <= STATE_MAX_AGE


async def home(request: Request):
    return _page(
        "<p>My Channel Manager lets a YouTube channel owner view analytics and manage their own "
        "channel through an AI assistant.</p>"
        "<p>সার্ভার চলছে। সেটআপের জন্য <a href='/setup'>/setup</a> পেজে যান।</p>"
        "<p><a href='/privacy'>Privacy policy</a></p>"
    )


async def privacy(request: Request):
    return _page(
        "<h2>Privacy policy</h2>"
        "<p>My Channel Manager is a private tool, used by its owner to manage their own YouTube "
        "channel. It uses YouTube API Services.</p>"
        "<h3>What it accesses</h3><p>After the owner signs in with Google, it can read channel, "
        "video, comment, analytics and revenue data, and change videos, playlists and comments "
        "when the owner asks for it.</p>"
        "<h3>How data is used and shared</h3><p>YouTube data is fetched on request and returned to "
        "the AI assistant the owner connected, whose own privacy policy then applies. This app "
        "does not keep a copy of it in a database, sell it, or use it for advertising.</p>"
        "<h3>What is stored</h3><p>The owner's Google sign-in token is stored as a secret setting "
        "with the hosting provider, Vercel, which also keeps short-lived request logs. A cookie "
        "lasting up to 10 minutes protects the sign-in step.</p>"
        "<h3>Removing access</h3><p>Access can be revoked at any time from "
        "<a href='https://myaccount.google.com/permissions'>Google account permissions</a>. "
        "See also the <a href='https://policies.google.com/privacy'>Google Privacy Policy</a> and "
        "the <a href='https://www.youtube.com/t/terms'>YouTube Terms of Service</a>.</p>"
        "<h3>Contact</h3><p>"
        "<a href='https://github.com/insafuddin54/youtube-mcp-server/issues'>GitHub issues</a></p>"
    )


async def setup(request: Request):
    redirect_uri = _redirect_uri(request)
    if not _access_token():
        return _page(
            "<h2>ধাপ ১: গোপন টোকেন</h2>"
            "<p>Vercel &rarr; Settings &rarr; Environment Variables-এ "
            "<code>MCP_ACCESS_TOKEN</code> নামে নিচের মানটি সেভ করুন, তারপর Redeploy করুন। "
            "এটি পাসওয়ার্ডের মতো, কাউকে দেবেন না।</p>"
            f"<textarea readonly rows='2'>{secrets.token_urlsafe(32)}</textarea>"
        )
    missing = [
        n for n in ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET") if not os.environ.get(n, "").strip()
    ]
    if missing:
        return _page(
            "<h2>ধাপ ২: Google OAuth</h2>"
            "<p>Google Cloud-এ <b>Web application</b> ধরনের OAuth client বানান। "
            "Authorized redirect URI হিসেবে দিন:</p>"
            f"<p><code>{html.escape(redirect_uri)}</code></p>"
            f"<p>তারপর Vercel-এ এগুলো যোগ করে Redeploy করুন: <code>{', '.join(missing)}</code></p>"
        )
    if request.method == "GET":
        return _page(
            "<h2>ধাপ ৩: Google লগইন</h2><form method='post'>"
            "<label>আপনার <code>MCP_ACCESS_TOKEN</code>"
            "<input type='password' name='token' required autocomplete='off'></label>"
            "<button>Google দিয়ে লগইন</button></form>"
            f"<p>Redirect URI: <code>{html.escape(redirect_uri)}</code></p>"
        )

    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    if not _matches(form.get("token", [""])[0].strip()):
        return _page("<p>টোকেন মেলেনি। <a href='/setup'>আবার চেষ্টা করুন</a></p>", 401)

    state = _new_state()
    url, _ = _flow(redirect_uri).authorization_url(
        access_type="offline", prompt="consent", state=state
    )
    response = RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store"})
    response.set_cookie(
        STATE_COOKIE,
        state,
        max_age=STATE_MAX_AGE,
        httponly=True,
        secure=redirect_uri.startswith("https://"),
        samesite="lax",
    )
    return response


async def oauth_callback(request: Request):
    retry = "<a href='/setup'>আবার শুরু করুন</a>"
    if not _valid_state(
        request.query_params.get("state", ""), request.cookies.get(STATE_COOKIE, "")
    ):
        return _page(f"<p>লগইনের সেশন সঠিক নয় বা মেয়াদ শেষ। {retry}</p>", 400)
    code = request.query_params.get("code")
    if not code:
        reason = html.escape(request.query_params.get("error", "unknown"))
        return _page(f"<p>Google লগইন হয়নি: {reason}. {retry}</p>", 400)

    def exchange() -> dict:
        # Uses the raw token response: fetch_token() raises if the person
        # granted fewer scopes than requested, and we want to explain that.
        flow = _flow(_redirect_uri(request))
        session = flow.oauth2session
        session.scope = None
        return session.fetch_token(
            flow.client_config["token_uri"],
            code=code,
            client_secret=flow.client_config["client_secret"],
            include_client_id=True,
        )

    try:
        token = await run_in_threadpool(exchange)
    except Exception as e:
        return _page(f"<p>Google টোকেন দেয়নি ({html.escape(type(e).__name__)}). {retry}</p>", 502)

    scope = token.get("scope") or []
    granted = set(scope.split() if isinstance(scope, str) else scope)
    if not set(SCOPES) <= granted:
        return _page(f"<p>সব অনুমতিতে টিক দেওয়া হয়নি। {retry} এবং সব বক্সে টিক দিন।</p>", 400)
    refresh_token = token.get("refresh_token")
    if not refresh_token:
        return _page(f"<p>Google refresh token দেয়নি। {retry}</p>", 502)

    response = _page(
        "<h2>ধাপ ৪: শেষ ধাপ</h2><p>Vercel-এ <code>GOOGLE_REFRESH_TOKEN</code> নামে নিচের মানটি "
        "সেভ করে Redeploy করুন। এটি কাউকে দেখাবেন না।</p>"
        f"<textarea readonly rows='4'>{html.escape(refresh_token)}</textarea>"
    )
    response.delete_cookie(STATE_COOKIE)
    return response


class MCPEndpoint:
    """Authenticated, stateless MCP endpoint.

    A session manager is created per request, so nothing depends on ASGI
    lifespan events or on two requests reaching the same instance.
    """

    async def __call__(self, scope, receive, send):
        request = Request(scope, receive)
        if not _access_token():
            response = JSONResponse({"error": "MCP_ACCESS_TOKEN is not configured"}, 503)
            return await response(scope, receive, send)

        scheme, _, header_token = request.headers.get("authorization", "").partition(" ")
        candidate = request.path_params.get("token") or (
            header_token.strip() if scheme.lower() == "bearer" else ""
        )
        if not _matches(candidate):
            response = JSONResponse({"error": "Unauthorized"}, 401)
            return await response(scope, receive, send)
        if request.method != "POST":
            # Stateless: there is no server-to-client stream or session to end.
            response = JSONResponse({"error": "Method not allowed"}, 405, {"Allow": "POST"})
            return await response(scope, receive, send)

        manager = StreamableHTTPSessionManager(
            app=mcp._mcp_server, json_response=True, stateless=True
        )
        async with manager.run():
            await manager.handle_request(scope, receive, send)


def create_app() -> Starlette:
    auth.remote = True
    registered = {tool.name for tool in mcp._tool_manager.list_tools()}
    for name in LOCAL_ONLY_TOOLS:
        if name in registered:
            mcp.remove_tool(name)

    endpoint = MCPEndpoint()
    return Starlette(
        routes=[
            Route("/", home),
            Route("/privacy", privacy),
            Route("/setup", setup, methods=["GET", "POST"]),
            Route("/oauth/callback", oauth_callback),
            Route("/mcp", endpoint),
            Route("/mcp/{token}", endpoint),
        ]
    )
