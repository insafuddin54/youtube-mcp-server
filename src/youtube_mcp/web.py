"""Hosted (HTTP) version of the server, for platforms such as Vercel.

Routes:
- /setup        one-time Google sign-in that yields a refresh token
- /oauth/callback
- /, /authorize connect page: each Claude and its channels (connect.py)
- /mcp          MCP endpoint, "Authorization: Bearer <MCP_ACCESS_TOKEN>"
- /mcp/<token>  same endpoint, for clients that cannot send custom headers

The owner's own channel (GOOGLE_REFRESH_TOKEN) is reached only with
MCP_ACCESS_TOKEN. Tokens issued by the connect page reach only the channels
whose owner signed in on that page.
"""

import hashlib
import hmac
import html
import logging
import os
import secrets
import time
from urllib.parse import parse_qs

from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

from youtube_mcp import connect, store
from youtube_mcp.auth import SCOPES
from youtube_mcp.pages import exchange_code, google_flow, page, redirect_uri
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


LEGAL_STYLE = "main{max-width:52rem}h1{font-size:30px}h3{margin-top:1.3em}p,li{margin:.4em 0}"
CONTACT = "<a href='https://github.com/insafuddin54/youtube-mcp-server/issues'>GitHub issues</a>"


async def privacy(request: Request):
    return page(
        """<h1>My Channel Manager: Privacy Policy</h1><p>Last updated: 22 December 2026</p>
<h3>YouTube API Services</h3><p>My Channel Manager uses YouTube API Services to let channel owners
manage their own YouTube channels through an AI assistant. By using it you also agree to the
<a href='https://www.youtube.com/t/terms'>YouTube Terms of Service</a>. Google handles your data
under the <a href='https://policies.google.com/privacy'>Google Privacy Policy</a>
(https://policies.google.com/privacy).</p>
<h3>What we access</h3><p>After you sign in with Google and approve it: your channel, videos,
playlists, comments, analytics and revenue reports. We can change videos, playlists and comments
when you, or a person you gave access through an invite link, ask for it.</p>
<h3>How data is used and shared</h3><p>YouTube data is fetched when requested and returned to the AI
assistant that was connected, whose own privacy policy then applies. We do not keep a copy of it,
sell it, or use it for advertising. If you added your channel through an invite link, the person who
sent the link can use your channel through their AI assistant. Our use of information received from
Google APIs follows the
<a href='https://developers.google.com/terms/api-services-user-data-policy'>Google API Services User
Data Policy</a>, including its Limited Use requirements.</p>
<h3>What is stored</h3><p>For each connected channel: its name, its ID and a Google sign-in token,
encrypted, in private storage at our hosting provider, Vercel, with the name given to the AI
assistant. The list is filed under the Google account ID used to sign in. Vercel keeps short-lived
request logs.</p>
<h3>Cookies</h3><p>We place cookies in your browser only to keep you signed in (up to 400 days, or
until you sign out) and to complete a sign-in. The sign-in cookie holds your email address,
encrypted. There are no advertising or tracking cookies.</p>
<h3>Deleting your data and removing access</h3><ul>
<li>Removing a channel on this site deletes its name, ID and token from our storage at once.</li>
<li>You can revoke access at any time in your
<a href='https://myaccount.google.com/connections'>Google security settings</a>
(https://myaccount.google.com/connections). The stored token then stops working, and is deleted the
next time it is used.</li>
<li>You can also ask us to delete everything stored about you. We do so within 7 days.</li></ul>
<h3>Contact</h3><p>"""
        + CONTACT
        + " &middot; <a href='/terms'>Terms of Service</a> &middot; <a href='/'>Home</a></p>",
        style=LEGAL_STYLE,
    )


async def terms(request: Request):
    return page(
        """<h1>My Channel Manager: Terms of Service</h1><p>Last updated: 22 December 2026</p>
<h3>1. The service</h3><p>My Channel Manager connects YouTube channels to an AI assistant, so that
channel owners can view analytics and manage videos, playlists and comments.</p>
<h3>2. YouTube Terms of Service</h3><p>The service uses YouTube API Services. By using My Channel
Manager, you agree to be bound by the
<a href='https://www.youtube.com/t/terms'>YouTube Terms of Service</a>
(https://www.youtube.com/t/terms).</p>
<h3>3. Your channels</h3><p>Connect only channels that you own or are authorized to manage. If you
use an invite link, the person who sent it will be able to view and change your channel through
their AI assistant. Use the link only if you trust them.</p>
<h3>4. Acceptable use</h3><p>Do not use the service for spam, misleading content, artificial
engagement, or anything that breaks the law or YouTube's policies. You are responsible for what you
ask the AI assistant to do. Review a change before you approve it, because AI assistants can make
mistakes and deleted videos cannot be restored.</p>
<h3>5. Privacy and removing access</h3><p>See the <a href='/privacy'>Privacy Policy</a>. You can
remove a channel on this site or revoke access in your
<a href='https://myaccount.google.com/connections'>Google security settings</a> at any time.</p>
<h3>6. Availability</h3><p>The service is provided as is, without warranty. It may be limited,
changed or stopped, for example when the daily YouTube API quota is used up. We may end access that
breaks these terms.</p>
<h3>7. Relationship with YouTube</h3><p>My Channel Manager is an independent service. It is not
endorsed or operated by YouTube or Google.</p>
<h3>Contact</h3><p>"""
        + CONTACT
        + " &middot; <a href='/privacy'>Privacy Policy</a> &middot; <a href='/'>Home</a></p>",
        style=LEGAL_STYLE,
    )


async def setup(request: Request):
    callback = redirect_uri(request)
    if not _access_token():
        return page(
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
        return page(
            "<h2>ধাপ ২: Google OAuth</h2>"
            "<p>Google Cloud-এ <b>Web application</b> ধরনের OAuth client বানান। "
            "Authorized redirect URI হিসেবে দিন:</p>"
            f"<p><code>{html.escape(callback)}</code></p>"
            f"<p>তারপর Vercel-এ এগুলো যোগ করে Redeploy করুন: <code>{', '.join(missing)}</code></p>"
        )
    if request.method == "GET":
        return page(
            "<h2>ধাপ ৩: Google লগইন</h2><form method='post'>"
            "<label>আপনার <code>MCP_ACCESS_TOKEN</code>"
            "<input type='password' name='token' required autocomplete='off'></label>"
            "<button>Google দিয়ে লগইন</button></form>"
            f"<p>Redirect URI: <code>{html.escape(callback)}</code></p>"
        )

    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    if not _matches(form.get("token", [""])[0].strip()):
        return page("<p>টোকেন মেলেনি। <a href='/setup'>আবার চেষ্টা করুন</a></p>", 401)

    state = _new_state()
    url, _ = google_flow(callback).authorization_url(
        access_type="offline", prompt="consent", state=state
    )
    response = RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store"})
    response.set_cookie(
        STATE_COOKIE,
        state,
        max_age=STATE_MAX_AGE,
        httponly=True,
        secure=callback.startswith("https://"),
        samesite="lax",
    )
    return response


async def oauth_callback(request: Request):
    # Google returns both sign-ins to the one address registered with it.
    if request.query_params.get("state", "").startswith(connect.STATE_PREFIX):
        return await connect.google_callback(request)
    retry = "<a href='/setup'>আবার শুরু করুন</a>"
    if not _valid_state(
        request.query_params.get("state", ""), request.cookies.get(STATE_COOKIE, "")
    ):
        return page(f"<p>লগইনের সেশন সঠিক নয় বা মেয়াদ শেষ। {retry}</p>", 400)
    code = request.query_params.get("code")
    if not code:
        reason = html.escape(request.query_params.get("error", "unknown"))
        return page(f"<p>Google লগইন হয়নি: {reason}. {retry}</p>", 400)

    try:
        token = await run_in_threadpool(exchange_code, redirect_uri(request), code)
    except Exception as e:
        return page(f"<p>Google টোকেন দেয়নি ({html.escape(type(e).__name__)}). {retry}</p>", 502)

    scope = token.get("scope") or []
    granted = set(scope.split() if isinstance(scope, str) else scope)
    if not set(SCOPES) <= granted:
        return page(f"<p>সব অনুমতিতে টিক দেওয়া হয়নি। {retry} এবং সব বক্সে টিক দিন।</p>", 400)
    refresh_token = token.get("refresh_token")
    if not refresh_token:
        return page(f"<p>Google refresh token দেয়নি। {retry}</p>", 502)

    response = page(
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
        scheme, _, header_token = request.headers.get("authorization", "").partition(" ")
        candidate = request.path_params.get("token") or (
            header_token.strip() if scheme.lower() == "bearer" else ""
        )
        granted = None
        if not _matches(candidate):
            granted = await connect.access(candidate)
            if granted is None:
                response = JSONResponse(
                    {"error": "Unauthorized"},
                    401,
                    {"WWW-Authenticate": connect.challenge(request)},
                )
                return await response(scope, receive, send)
        if request.method != "POST":
            # Stateless: there is no server-to-client stream or session to end.
            response = JSONResponse({"error": "Method not allowed"}, 405, {"Allow": "POST"})
            return await response(scope, receive, send)

        manager = StreamableHTTPSessionManager(
            app=mcp._mcp_server, json_response=True, stateless=True
        )
        # Set before run(): the manager's tasks copy the context when they start.
        connect.current_access.set(granted)
        async with manager.run():
            await manager.handle_request(scope, receive, send)


async def store_problem(request: Request, error: Exception):
    logging.getLogger(__name__).error("store: %s", error)
    if request.method == "POST" and request.url.path.startswith(("/mcp", "/token")):
        return JSONResponse({"error": "temporarily_unavailable"}, 503)
    return page("<h1>এখন তালিকা খোলা যাচ্ছে না</h1><p>একটু পরে আবার চেষ্টা করুন।</p>", 503)


def create_app() -> Starlette:
    auth.remote = True
    registered = {tool.name for tool in mcp._tool_manager.list_tools()}
    for name in LOCAL_ONLY_TOOLS:
        if name in registered:
            mcp.remove_tool(name)

    connect.install_channel_choice()
    endpoint = MCPEndpoint()
    return Starlette(
        routes=[
            Route("/", connect.home_page),
            Route("/privacy", privacy),
            Route("/terms", terms),
            Route("/setup", setup, methods=["GET", "POST"]),
            Route("/oauth/callback", oauth_callback),
            *connect.routes,
            Route("/mcp", endpoint),
            Route("/mcp/{token}", endpoint),
        ],
        exception_handlers={store.StoreError: store_problem},
    )
