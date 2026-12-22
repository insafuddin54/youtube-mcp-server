"""Connect flow: join Claude to YouTube channels, with no accounts and no database.

This is a small OAuth authorization server for the MCP endpoint. Claude opens
/authorize, the person adds channels by signing in with Google, and Claude gets
a token. Every value it hands out (client IDs, codes, tokens, the page's
cookie) is sealed with CONNECT_SECRET and carries its own state, so nothing is
stored here. An authorization code can therefore not be marked as used; PKCE
and a short lifetime stand in for that.
"""

import base64
import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import time
from contextvars import ContextVar
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.fernet import Fernet, InvalidToken
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from mcp.types import Tool
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from youtube_mcp.auth import SCOPES, request_refresh_token
from youtube_mcp.pages import base_url, exchange_code, google_flow, page, redirect_uri
from youtube_mcp.server import mcp

log = logging.getLogger(__name__)

MIN_SECRET_LENGTH = 32
COOKIE = "__Host-yt-connect"  # Claude's pending request
CHANNELS_COOKIE = "__Host-yt-channels"  # channels added in this browser
CHANNELS_AGE = 180 * 24 * 3600
STATE_PREFIX = "c."
PAGE_AGE = 900
CODE_AGE = 300
ACCESS_AGE = 3600
MAX_CHANNELS = 6
MAX_COOKIE = 3900

# Only these places may receive a connection, so a stranger's page cannot use
# this site to collect access to someone's channel. Local addresses are for
# Claude Code, which listens on the person's own computer.
CLAUDE_CALLBACKS = (
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
)

# Channels the current MCP request may use; None for the owner's own token.
current_channels: ContextVar[list[dict] | None] = ContextVar("current_channels", default=None)


# --- Sealed values ---


def _fernet() -> Fernet | None:
    secret = os.environ.get("CONNECT_SECRET", "").strip()
    if len(secret) < MIN_SECRET_LENGTH:
        return None
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest()))


def _seal(kind: str, data: dict) -> str:
    fernet = _fernet()
    if fernet is None:
        raise RuntimeError("CONNECT_SECRET is not configured")
    raw = json.dumps({"k": kind, **data}, ensure_ascii=False, separators=(",", ":"))
    return fernet.encrypt(raw.encode()).decode()


def _open(kind: str, sealed: str, max_age: int | None = None) -> dict | None:
    fernet = _fernet()
    if fernet is None or not sealed:
        return None
    try:
        data = json.loads(fernet.decrypt(sealed.encode(), ttl=max_age))
    except (InvalidToken, ValueError):
        return None
    return data if data.pop("k", None) == kind else None


def channels_from_access_token(token: str) -> list[dict] | None:
    data = _open("access", token, ACCESS_AGE)
    return data["ch"] if data else None


# --- OAuth metadata and client registration ---


def challenge(request: Request) -> str:
    url = f"{base_url(request)}/.well-known/oauth-protected-resource/mcp"
    return f'Bearer resource_metadata="{url}"'


async def resource_metadata(request: Request):
    base = base_url(request)
    return JSONResponse({"resource": f"{base}/mcp", "authorization_servers": [base]})


async def server_metadata(request: Request):
    base = base_url(request)
    return JSONResponse(
        {
            "issuer": base,
            "authorization_endpoint": f"{base}/authorize",
            "token_endpoint": f"{base}/token",
            "registration_endpoint": f"{base}/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
        }
    )


def _allowed_redirect(uri: object) -> bool:
    if not isinstance(uri, str):
        return False
    if uri in CLAUDE_CALLBACKS:
        return True
    try:
        parts = urlsplit(uri)
        local = parts.hostname in ("localhost", "127.0.0.1")
    except ValueError:
        return False
    return parts.scheme == "http" and local and "@" not in parts.netloc and not parts.fragment


def _same_redirect(registered: str, given: str) -> bool:
    """Exact match, except that a local client may pick its port each time."""
    if registered == given:
        return True
    a, b = urlsplit(registered), urlsplit(given)
    return a.scheme == "http" and (a.hostname, a.path, a.query) == (b.hostname, b.path, b.query)


async def register(request: Request):
    if _fernet() is None:
        return JSONResponse({"error": "temporarily_unavailable"}, 503)
    try:
        body = await request.json()
        uris = body["redirect_uris"]
        valid = isinstance(uris, list) and 0 < len(uris) <= 5 and all(map(_allowed_redirect, uris))
    except (ValueError, KeyError, TypeError):
        valid = False
    if not valid:
        return JSONResponse({"error": "invalid_redirect_uri"}, 400)
    return JSONResponse(
        {
            "client_id": _seal("client", {"r": uris}),
            "client_id_issued_at": int(time.time()),
            "redirect_uris": uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        },
        201,
        {"Cache-Control": "no-store"},
    )


# --- The page ---

CONNECT_STYLE = """
h1{text-align:center}.mid{text-align:center;color:var(--soft)}
.tool{display:grid;grid-template-columns:minmax(0,1fr) clamp(32px,14vw,150px) minmax(0,1fr);
margin:32px 0}
.tool h2{font-size:17px;font-weight:600;text-align:center;color:var(--soft);margin:0;height:36px}
.tool svg{display:block;width:100%;margin-top:36px;color:var(--ink)}
.side form,.n{margin-bottom:12px}
.n,.side button{width:100%;height:60px;border-radius:14px;padding:4px 12px;font-weight:600;
line-height:1.3;display:flex;align-items:center;justify-content:center;text-align:center}
.n{border:1.5px solid var(--ink)}
.n span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.n .x{width:44px;height:44px;min-height:0;border:0;padding:0;font-size:22px;color:var(--soft)}
.n form{margin:0 -8px 0 auto}.n:has(.x) span{margin-left:auto}
.side button{background:none;color:var(--ink);border:1.5px dashed var(--soft)}
form{margin:0}.go{text-align:center}.go button{min-width:min(100%,260px)}
.note{padding:12px 16px;border-radius:12px;background:#8882;text-align:center}
.copy{display:flex;flex-wrap:wrap;gap:10px;margin:24px 0}
.copy .url{flex:1 1 260px;padding:12px 14px;border-radius:12px;background:#8882;font-size:15px}
"""


def _tool(claude: str, channels: list[dict], extra: str = "") -> str:
    """Claude on the left, channels on the right, a line from it to each one.

    The line is dashed until the channel has been handed to Claude.
    """
    height = 72 * max(1, len(channels))
    lines = cards = ""
    for i, channel in enumerate(channels):
        y = 30 + 72 * i
        dash = "" if channel.get("d") else " stroke-dasharray='5 6'"
        lines += (
            f"<path d='M0 30C50 30 50 {y} 100 {y}' vector-effect='non-scaling-stroke'{dash}/>"
        )
        title = html.escape(channel["t"])
        cards += (
            f"<div class='n'><span>{title}</span><form method='post' action='/connect/remove'>"
            f"<button class='x' name='id' value='{html.escape(channel['i'])}' "
            f"aria-label='{title} সরান'>×</button></form></div>"
        )
    return (
        f"<div class='tool'><div class='side'><h2>Claude</h2>"
        f"<div class='n'><span>{claude}</span></div></div>"
        f"<svg viewBox='0 0 100 {height}' height='{height}' preserveAspectRatio='none' "
        f"fill='none' stroke='currentColor' stroke-width='2' aria-hidden='true'>{lines}</svg>"
        f"<div class='side'><h2>YouTube</h2>{cards}{extra}</div></div>"
    )


def _problem(message: str, status: int = 400) -> Response:
    return page(f"<h1>যুক্ত করা যায়নি</h1><p>{message}</p>", status)


EXPIRED = "সময় শেষ হয়ে গেছে। Claude-এ ফিরে আবার <b>Connect</b> চাপুন।"


def _session(request: Request) -> dict:
    return _open("page", request.cookies.get(COOKIE, ""), PAGE_AGE) or {}


def _channels(request: Request) -> list[dict]:
    data = _open("channels", request.cookies.get(CHANNELS_COOKIE, ""), CHANNELS_AGE)
    return data["ch"] if data else []


def _set(response: Response, name: str, value: str, age: int) -> None:
    response.set_cookie(
        name, value, max_age=age, path="/", httponly=True, secure=True, samesite="lax"
    )


def _save(response: Response, session: dict) -> None:
    _set(response, COOKIE, _seal("page", session), PAGE_AGE)


def _save_channels(response: Response, channels: list[dict]) -> None:
    _set(response, CHANNELS_COOKIE, _seal("channels", {"ch": channels}), CHANNELS_AGE)


async def authorize(request: Request):
    """Check Claude's request, remember it in the cookie, and show the page."""
    if _fernet() is None:
        return _problem("CONNECT_SECRET সেট করা নেই।", 503)
    query = request.query_params
    client = _open("client", query.get("client_id", ""))
    target = query.get("redirect_uri", "")
    # Never redirect to an address that has not been checked.
    if not client or not _allowed_redirect(target):
        return _problem("অনুরোধটি সঠিক নয়। Claude থেকে আবার চেষ্টা করুন।")
    if not any(_same_redirect(uri, target) for uri in client["r"]):
        return _problem("অনুরোধটি সঠিক নয়। Claude থেকে আবার চেষ্টা করুন।")
    pkce = query.get("code_challenge", "")
    state = query.get("state", "")
    if (
        query.get("response_type") != "code"
        or query.get("code_challenge_method") != "S256"
        or len(pkce) != 43
        or len(state) > 1000
    ):
        return _back(target, {"error": "invalid_request", "state": state[:1000]})
    response = RedirectResponse("/connect", 303, {"Cache-Control": "no-store"})
    _save(response, {"r": target, "s": state, "p": pkce})
    return response


def _back(target: str, params: dict) -> Response:
    params = {k: v for k, v in params.items() if v}
    joiner = "&" if urlsplit(target).query else "?"
    return RedirectResponse(
        f"{target}{joiner}{urlencode(params)}",
        303,
        {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


NOTES = {
    "cancel": "Google লগইন শেষ হয়নি। আবার চেষ্টা করুন।",
    "scope": "সব অনুমতি দেওয়া হয়নি। আবার চেষ্টা করে Google-এর সব বক্সে টিক দিন।",
    "none": "ওই Google account-এ কোনো YouTube চ্যানেল নেই। অন্য account বাছুন।",
    "full": "একবারে আর চ্যানেল যোগ করা যাবে না।",
}


async def connect_page(request: Request):
    """The whole tool: also the home page, when Claude has not asked for anything."""
    if _fernet() is None:
        return _problem("CONNECT_SECRET সেট করা নেই।", 503)
    pending = "r" in (session := _session(request))
    channels = _channels(request)
    label = "+ আরও চ্যানেল" if channels else "+ চ্যানেল"
    add = f"<form method='post' action='/connect/add'><button>{label}</button></form>"
    note = NOTES.get(request.query_params.get("note", ""), "")
    joined = bool(channels) and all(c.get("d") for c in channels)

    body = "<h1>Claude-এর সাথে YouTube যুক্ত করুন</h1>"
    if note:
        body += f"<p class='note' role='alert'>{note}</p>"
    claude = "Claude Code" if pending and session["r"].startswith("http:") else "Claude"
    body += _tool(
        f"{claude} ✓" if joined and not pending else claude,
        channels,
        add if len(channels) < MAX_CHANNELS else "",
    )
    if pending and channels:
        body += (
            "<form class='go' method='post' action='/connect/done'>"
            f"<button>{claude}-এ যুক্ত করুন</button></form>"
            f"<p class='mid'>{claude} চ্যানেলের তথ্য দেখতে পারবে, আর আপনি বললে ভিডিও, প্লেলিস্ট ও "
            "কমেন্ট বদলাতে বা মুছতেও পারবে।</p>"
        )
    elif pending:
        body += "<p class='mid'><b>+ চ্যানেল</b> চাপুন। Google লগইন খুললে সব বক্সে টিক দিন।</p>"
    else:
        url = html.escape(f"{base_url(request)}/mcp")
        if joined:
            body += "<p class='mid'>যুক্ত করা আছে। আরেকটি Claude যোগ করতে একই ঠিকানা দিন।</p>"
        body += (
            "<p>এই ঠিকানাটা <a href='https://claude.ai/customize/connectors'>Claude-এর Connectors"
            "</a> পেজে <b>Add custom connector</b>-এ বসিয়ে <b>Connect</b> চাপুন।</p>"
            f"<div class='copy'><span class='url' id='u'>{url}</span>"
            "<button id='b' type='button'>কপি করুন</button></div>"
            "<p class='mid'><span lang='en'>My Channel Manager lets YouTube channel owners view "
            "analytics and manage their own channels through Claude.</span> "
            "<a href='/privacy'>Privacy policy</a></p>"
            "<script>b.onclick=()=>navigator.clipboard.writeText(u.textContent)"
            ".then(()=>b.textContent='কপি হয়েছে')</script>"
        )
    return page(body, style=CONNECT_STYLE)


async def add_channel(request: Request):
    session = _session(request)
    session["g"] = secrets.token_urlsafe(16)
    url, _ = google_flow(redirect_uri(request)).authorization_url(
        access_type="offline",
        prompt="select_account consent",
        state=STATE_PREFIX + session["g"],
    )
    response = RedirectResponse(url, 303, {"Cache-Control": "no-store"})
    _save(response, session)
    return response


async def remove_channel(request: Request):
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    channel_id = form.get("id", [""])[0]
    response = RedirectResponse("/connect", 303, {"Cache-Control": "no-store"})
    _save_channels(response, [c for c in _channels(request) if c["i"] != channel_id])
    return response


def _find_channel(token: dict) -> dict | None:
    youtube = build("youtube", "v3", credentials=Credentials(token["access_token"]))
    items = youtube.channels().list(part="snippet", mine=True).execute().get("items", [])
    if not items:
        return None
    return {"i": items[0]["id"], "t": items[0]["snippet"]["title"][:40]}


async def google_callback(request: Request):
    session = _session(request)
    expected = STATE_PREFIX + session.pop("g", secrets.token_urlsafe(16))
    if not hmac.compare_digest(request.query_params["state"].encode(), expected.encode()):
        return _problem(EXPIRED)

    def back(note: str = "", channels: list[dict] | None = None) -> Response:
        log.warning("connect: google returned, %s", note or "channel added")
        response = RedirectResponse(
            f"/connect?note={note}" if note else "/connect", 303, {"Cache-Control": "no-store"}
        )
        _save(response, session)
        if channels is not None:
            _save_channels(response, channels)
        return response

    code = request.query_params.get("code")
    if not code:
        return back("cancel")
    try:
        token = await run_in_threadpool(exchange_code, redirect_uri(request), code)
    except Exception:
        return back("cancel")
    scope = token.get("scope") or []
    granted = set(scope.split() if isinstance(scope, str) else scope)
    if not set(SCOPES) <= granted or not token.get("refresh_token"):
        return back("scope")
    try:
        channel = await run_in_threadpool(_find_channel, token)
    except Exception:
        return back("cancel")
    if channel is None:
        return back("none")

    channels = [c for c in _channels(request) if c["i"] != channel["i"]]
    channels.append({**channel, "r": token["refresh_token"]})
    if len(channels) > MAX_CHANNELS or len(_seal("channels", {"ch": channels})) > MAX_COOKIE:
        return back("full")
    return back(channels=channels)


async def finish(request: Request):
    session, channels = _session(request), _channels(request)
    if "r" not in session:
        return _problem(EXPIRED)
    if not channels:
        return RedirectResponse("/connect", 303)
    granted = [{k: c[k] for k in ("i", "t", "r")} for c in channels]
    code = _seal("code", {"r": session["r"], "p": session["p"], "ch": granted})
    response = _back(session["r"], {"code": code, "state": session["s"]})
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    _save_channels(response, [{**c, "d": 1} for c in granted])
    log.warning("connect: returning to Claude with %d channel(s)", len(granted))
    return response


# --- Tokens ---


async def token(request: Request):
    form = {k: v[0] for k, v in parse_qs((await request.body()).decode("utf-8", "replace")).items()}
    channels = None
    if form.get("grant_type") == "authorization_code":
        data = _open("code", form.get("code", ""), CODE_AGE)
        digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
        pkce = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        if (
            data
            and hmac.compare_digest(pkce, data["p"])
            and form.get("redirect_uri", data["r"]) == data["r"]
        ):
            channels = data["ch"]
    elif form.get("grant_type") == "refresh_token":
        data = _open("refresh", form.get("refresh_token", ""))
        channels = data["ch"] if data else None
    else:
        return JSONResponse({"error": "unsupported_grant_type"}, 400)
    log.warning(
        "connect: token %s %s", form["grant_type"], "refused" if channels is None else "issued"
    )
    if channels is None:
        return JSONResponse({"error": "invalid_grant"}, 400)
    return JSONResponse(
        {
            "access_token": _seal("access", {"ch": channels}),
            "token_type": "Bearer",
            "expires_in": ACCESS_AGE,
            "refresh_token": _seal("refresh", {"ch": channels}),
        },
        headers={"Cache-Control": "no-store"},
    )


# --- Choosing a channel in tool calls ---


def _names(channels: list[dict]) -> dict[str, dict]:
    titles = [c["t"] for c in channels]
    return {c["t"] if titles.count(c["t"]) == 1 else f"{c['t']} ({c['i']})": c for c in channels}


def _with_channel(tool: Tool, names: list[str]) -> Tool:
    schema = dict(tool.inputSchema)
    schema["properties"] = {
        "channel": {
            "type": "string",
            "enum": names,
            "description": "Which connected YouTube channel to act on. Ask if it is unclear.",
        },
        **schema.get("properties", {}),
    }
    schema["required"] = ["channel", *schema.get("required", [])]
    return tool.model_copy(update={"inputSchema": schema})


async def _list_tools() -> list[Tool]:
    tools = await mcp.list_tools()
    names = list(_names(current_channels.get() or []))
    return [_with_channel(tool, names) for tool in tools] if len(names) > 1 else tools


async def _call_tool(name: str, arguments: dict):
    channels = current_channels.get()
    if channels is None:
        return await mcp.call_tool(name, arguments)
    names = _names(channels)
    arguments = dict(arguments)
    wanted = arguments.pop("channel", None)
    if wanted is None and len(names) == 1:
        wanted = next(iter(names))
    if wanted not in names:
        raise ValueError(f"Set channel to one of: {', '.join(names)}")
    reset = request_refresh_token.set(names[wanted]["r"])
    try:
        return await mcp.call_tool(name, arguments)
    finally:
        request_refresh_token.reset(reset)


def install_channel_choice() -> None:
    """Route the MCP server's tool list and calls through the channel choice."""
    mcp._mcp_server.list_tools()(_list_tools)
    mcp._mcp_server.call_tool(validate_input=False)(_call_tool)


routes = [
    Route("/.well-known/oauth-protected-resource", resource_metadata),
    Route("/.well-known/oauth-protected-resource/mcp", resource_metadata),
    Route("/.well-known/oauth-authorization-server", server_metadata),
    Route("/register", register, methods=["POST"]),
    Route("/authorize", authorize),
    Route("/connect", connect_page),
    Route("/connect/add", add_channel, methods=["POST"]),
    Route("/connect/remove", remove_channel, methods=["POST"]),
    Route("/connect/done", finish, methods=["POST"]),
    Route("/token", token, methods=["POST"]),
]
