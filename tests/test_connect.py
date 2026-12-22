"""Tests for the page that joins Claude to YouTube channels."""

import asyncio
import base64
import hashlib
import re
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
from starlette.testclient import TestClient

from youtube_mcp import connect, store
from youtube_mcp.auth import SCOPES, request_refresh_token
from youtube_mcp.server import auth, mcp
from youtube_mcp.web import create_app

CALLBACK = "https://claude.ai/api/mcp/auth_callback"
VERIFIER = "v" * 50
PKCE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()


@pytest.fixture
def client(monkeypatch):
    for name in ("CONNECT_SECRET", "MCP_ACCESS_TOKEN", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"):
        monkeypatch.setenv(name, name.lower() * 4)
    monkeypatch.delenv("GOOGLE_REFRESH_TOKEN", raising=False)
    monkeypatch.delenv("VERCEL_PROJECT_PRODUCTION_URL", raising=False)
    tools = dict(mcp._tool_manager._tools)
    files = {}

    async def read(path, fresh=True):
        return files.get(path, (None, None))

    async def write(path, data, version):
        if files.get(path, (None, None))[1] != version:
            return False
        files[path] = (data, f'"{hashlib.md5(data).hexdigest()}"')
        return True

    monkeypatch.setattr(store, "read", read)
    monkeypatch.setattr(store, "write", write)
    connect._cache.clear()
    yield TestClient(create_app(), base_url="https://app.test", follow_redirects=False)
    mcp._tool_manager._tools.clear()
    mcp._tool_manager._tools.update(tools)
    auth.remote = False
    auth._credentials = None
    auth._connected.clear()


def register(client, uri=CALLBACK):
    return client.post("/register", json={"redirect_uris": [uri]})


def authorize(client, uri=CALLBACK, **extra):
    params = {
        "client_id": register(client).json()["client_id"],
        "redirect_uri": uri,
        "response_type": "code",
        "code_challenge": PKCE,
        "code_challenge_method": "S256",
        "state": "claude-state",
        **extra,
    }
    return client.get("/authorize", params=params)


def key_of(client, name):
    """The connection ID that the home page uses for this Claude."""
    row = next(x for x in client.get("/").text.split("<section")[1:] if f"'{name}'" in x)
    return re.search(r"name='c' value='([^']+)'", row).group(1)


def google(client, started, title, scopes=SCOPES):
    """Finish a Google sign-in that a page has just started."""
    state = parse_qs(urlsplit(started.headers["location"]).query)["state"][0]
    token = {"access_token": "a", "refresh_token": f"refresh-{title}", "scope": scopes}
    with (
        patch.object(connect, "exchange_code", return_value=token),
        patch.object(connect, "_find_channel", return_value={"i": f"id-{title}", "t": title}),
    ):
        return client.get("/oauth/callback", params={"code": "c", "state": state})


def add_channel(client, title, name="Main", scopes=SCOPES):
    connect._cache.clear()
    started = client.post("/connect/add", data={"c": key_of(client, name)})
    return google(client, started, title, scopes)


def sign_in(client, who="owner"):
    state = parse_qs(urlsplit(client.post("/login").headers["location"]).query)["state"][0]
    with (
        patch.object(connect, "exchange_code", return_value={}),
        patch.object(connect, "_identity", return_value=(who, f"{who}@mail.test")),
    ):
        return client.get("/oauth/callback", params={"code": "c", "state": state})


def join(client, **form):
    """Claude asks, the person answers with a name (n) or an earlier Claude (c)."""
    assert authorize(client).headers["location"] == "/connect"
    if "/login" in client.get("/connect").text:
        assert sign_in(client).headers["location"] == "/connect"
    location = client.post("/connect/done", data=form or {"n": "Main"}).headers["location"]
    query = parse_qs(urlsplit(location).query)
    assert query["state"] == ["claude-state"]
    return query["code"][0]


def connected(client, *titles, name="Main"):
    tokens = exchange(client, join(client, n=name)).json()
    for title in titles:
        assert add_channel(client, title, name).headers["location"] == "/"
    return tokens


def invite(client, name="Main"):
    row = next(x for x in client.get("/").text.split("<section")[1:] if f"'{name}'" in x)
    return re.search(r"https://app.test(/invite/[^']+)", row).group(1)


def other_browser(client):
    return TestClient(client.app, base_url="https://app.test", follow_redirects=False)


def exchange(client, code, verifier=VERIFIER):
    form = {"grant_type": "authorization_code", "code": code, "code_verifier": verifier}
    return client.post("/token", data={**form, "redirect_uri": CALLBACK})


def rpc(client, token, method, params=None):
    return client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        headers={
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {token}",
        },
    )


def test_discovery(client):
    response = client.post("/mcp", json={})
    assert response.status_code == 401
    url = response.headers["www-authenticate"].split('"')[1]
    server = client.get(url).json()["authorization_servers"][0]
    meta = client.get(f"{server}/.well-known/oauth-authorization-server").json()
    assert meta["authorization_endpoint"] == "https://app.test/authorize"


@pytest.mark.parametrize(
    "uri",
    [
        "https://evil.test/cb",
        "https://claude.ai.evil.test/api/mcp/auth_callback",
        "http://localhost@evil.test/cb",
        "http://localhost.evil.test/cb",
        "javascript:alert(1)",
    ],
)
def test_only_claude_may_receive_a_connection(client, uri):
    assert register(client, uri).status_code == 400
    response = authorize(client, uri)
    assert response.status_code == 400
    assert "location" not in response.headers


def test_local_client_may_change_port(client):
    client_id = register(client, "http://localhost:1/callback").json()["client_id"]
    ok = authorize(client, "http://localhost:2/callback", client_id=client_id)
    assert ok.headers["location"] == "/connect"
    assert authorize(client, "http://localhost:2/x", client_id=client_id).status_code == 400


def test_pkce_is_required(client):
    location = authorize(client, code_challenge_method="plain").headers["location"]
    assert "error=invalid_request" in location


def call(client, token, **arguments):
    """Refresh tokens a tool call used, and its result."""
    seen = []

    def service(self=None):
        seen.append(request_refresh_token.get())
        raise RuntimeError("stop")

    params = {"name": "youtube_get_channel", "arguments": {"mine": True, **arguments}}
    with patch.object(auth, "build_youtube_service", service):
        result = rpc(client, token, "tools/call", params).json()["result"]
    return seen, result["content"][0]["text"]


def listed(client, token):
    params = {"name": "youtube_connected_channels", "arguments": {}}
    result = rpc(client, token, "tools/call", params).json()["result"]
    return result["content"][0]["text"].split("\n")


def test_two_channels_end_to_end(client):
    token = connected(client, "Alpha", "Beta")["access_token"]
    tools = rpc(client, token, "tools/list").json()["result"]["tools"]
    schema = next(t for t in tools if t["name"] == "youtube_get_channel")["inputSchema"]
    assert "channel" in schema["properties"] and "channel" not in schema.get("required", [])
    assert listed(client, token) == ["Alpha", "Beta"]
    assert call(client, token, channel="beta")[0] == ["refresh-Beta"]
    seen, text = call(client, token)
    assert seen == [] and "Alpha, Beta" in text
    assert request_refresh_token.get() is None


def test_channels_change_without_reconnecting(client):
    token = connected(client)["access_token"]
    seen, text = call(client, token)
    assert seen == [] and "No YouTube channel" in text
    add_channel(client, "Alpha")
    assert call(client, token)[0] == ["refresh-Alpha"]
    client.post("/connect/remove", data={"c": key_of(client, "Main"), "id": "id-Alpha"})
    assert call(client, token)[0] == []


def test_each_claude_reaches_only_its_own_channels(client):
    first = connected(client, "Alpha", name="One")["access_token"]
    second = connected(client, "Beta", name="Two")["access_token"]
    assert call(client, first)[0] == ["refresh-Alpha"]
    assert call(client, second)[0] == ["refresh-Beta"]
    assert call(client, first, channel="Beta")[0] == []
    text = client.get("/").text
    assert all(f">{x}</span>" in text for x in ("One", "Two", "Alpha", "Beta"))


def test_client_adds_a_channel_through_an_invite(client):
    token = connected(client, "Mine")["access_token"]
    link, guest = invite(client), other_browser(client)
    text = guest.get(link).text
    assert "Main" in text and "Mine" not in text
    assert google(guest, guest.post(link), "Guest").headers["location"] == f"{link}?done=1"
    text = guest.get(f"{link}?done=1").text
    assert "Guest" in text and "Mine" not in text
    assert "Mine" not in guest.get("/").text and "Guest" not in guest.get("/").text
    connect._cache.clear()
    assert listed(client, token) == ["Mine", "Guest"]


def test_invite_says_done_only_after_its_own_sign_in(client):
    connected(client, "Mine")
    link, done = invite(client), "যুক্ত হয়েছে ✓"
    # The owner has just added a channel in this same browser.
    assert done not in client.get(link).text and done not in client.get(f"{link}?done=1").text
    after = google(client, client.post(link), "Guest").headers["location"]
    assert done in client.get(after).text
    assert done not in client.get(link).text
    client.post("/connect/remove", data={"c": key_of(client, "Main"), "id": "id-Guest"})
    assert done not in client.get(after).text


def test_invite_ends_with_its_claude_or_its_time(client):
    connected(client)
    link, guest = invite(client), other_browser(client)
    with patch.object(connect, "INVITE_AGE", -1):
        assert guest.get(link).status_code == guest.post(link).status_code == 400
    started = guest.post(link)
    client.post("/connect/remove", data={"c": key_of(client, "Main")})
    assert guest.get(link).status_code == 400
    assert google(guest, started, "Late").headers["location"].endswith("note=gone")


def test_stranger_cannot_touch_someone_elses_claude(client):
    token = connected(client, "Alpha")["access_token"]
    key, stranger = key_of(client, "Main"), other_browser(client)
    assert stranger.post("/connect/add", data={"c": key}).headers["location"] == "/?note=gone"
    stranger.post("/connect/remove", data={"c": key})
    sign_in(stranger, "stranger")
    connected(stranger, name="Theirs")
    assert stranger.post("/connect/add", data={"c": key}).headers["location"] == "/?note=gone"
    stranger.post("/connect/remove", data={"c": key})
    authorize(stranger)
    assert stranger.post("/connect/done", data={"c": key}).headers["location"] == "/connect"
    assert listed(client, token) == ["Alpha"]


def test_removing_a_claude_ends_its_access(client):
    tokens = connected(client, "Alpha")
    client.post("/connect/remove", data={"c": key_of(client, "Main")})
    assert rpc(client, tokens["access_token"], "tools/list").status_code == 401
    form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}
    assert client.post("/token", data=form).status_code == 400


def test_reconnecting_an_earlier_claude_keeps_its_channels(client):
    connected(client, "Alpha")
    code = join(client, c=key_of(client, "Main"))
    token = exchange(client, code).json()["access_token"]
    assert listed(client, token) == ["Alpha"]
    assert client.get("/").text.count("<section") == 1


def test_account_opens_the_same_list_anywhere_until_sign_out(client):
    connected(client, "Alpha")
    other = other_browser(client)
    assert "Alpha" not in other.get("/").text and "/login" in other.get("/").text
    assert sign_in(other).headers["location"] == "/"
    assert "Alpha" in other.get("/").text and "owner@mail.test" in other.get("/").text
    sign_in(other, "someone-else")
    assert "Alpha" not in other.get("/").text
    client.post("/logout")
    assert "Alpha" not in client.get("/").text


def test_connecting_needs_an_account(client):
    authorize(client)
    assert client.post("/connect/done", data={"n": "x"}).headers["location"] == "/connect"
    assert "/login" in client.get("/connect").text


def test_failed_sign_in_opens_nothing(client):
    state = parse_qs(urlsplit(client.post("/login").headers["location"]).query)["state"][0]
    with patch.object(connect, "exchange_code", return_value={"id_token": "forged"}):
        back = client.get("/oauth/callback", params={"code": "c", "state": state})
    assert back.headers["location"] == "/?note=login"
    assert "/login" in client.get("/").text


def test_sign_in_asks_google_only_for_the_email(client):
    query = parse_qs(urlsplit(client.post("/login").headers["location"]).query)
    assert query["scope"] == [" ".join(connect.LOGIN_SCOPES)]


def test_list_from_before_accounts_moves_and_its_claude_keeps_working(client):
    claudes = {"k": {"n": "Early", "ch": [{"i": "id-Old", "t": "Old", "r": "refresh-Old"}]}}
    asyncio.run(connect.change("random", lambda c: c.update(claudes)))
    token = connect._seal("access", {"h": "random", "c": "k"})
    connected(client, "Alpha")
    other = other_browser(client)
    other.cookies.set(connect.HOME_COOKIE, connect._seal("me", {"h": "random"}))
    assert "Old" not in other.get("/").text
    sign_in(other)
    assert all(x in client.get("/").text for x in ("Early", "Old", "Alpha"))
    assert call(client, token)[0] == ["refresh-Old"]
    add_channel(client, "New", "Early")
    assert listed(client, token) == ["Old", "New"]


def test_earlier_tokens_and_channels_still_work(client):
    channels = [{"i": "id-Old", "t": "Old", "r": "refresh-Old"}]
    token = connect._seal("access", {"ch": channels})
    assert call(client, token)[0] == ["refresh-Old"]
    form = {
        "grant_type": "refresh_token",
        "refresh_token": connect._seal("refresh", {"ch": channels}),
    }
    assert call(client, client.post("/token", data=form).json()["access_token"])[0] == [
        "refresh-Old"
    ]
    client.cookies.set(connect.OLD_COOKIE, connect._seal("channels", {"ch": channels}))
    assert listed(client, connected(client)["access_token"]) == ["Old"]


def test_simultaneous_changes_are_both_kept(client):
    token = connected(client)["access_token"]
    link, guest, real = invite(client), other_browser(client), store.write
    started, raced = guest.post(link), []

    async def write(path, data, version):
        if not raced:
            raced.append(1)
            home = connect._open("me", client.cookies[connect.HOME_COOKIE])["h"]
            other = {"i": "id-First", "t": "First", "r": "r"}
            await connect.change(home, lambda c: next(iter(c.values()))["ch"].append(other))
        return await real(path, data, version)

    with patch.object(store, "write", write):
        google(guest, started, "Second")
    connect._cache.clear()
    assert listed(client, token) == ["First", "Second"]


def test_store_failure_is_not_a_sign_out(client):
    tokens = connected(client, "Alpha")
    connect._cache.clear()

    async def read(path, fresh=True):
        raise store.StoreError("down")

    with patch.object(store, "read", read):
        assert rpc(client, tokens["access_token"], "tools/list").status_code == 503
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}
        assert client.post("/token", data=form).status_code == 503
        assert client.get("/").status_code == 503


def test_connected_client_never_uses_the_owners_channel(client, monkeypatch):
    monkeypatch.setenv("GOOGLE_REFRESH_TOKEN", "owner")
    tokens = connected(client, "Alpha")
    used = []

    def refresh(creds, request):
        used.append(creds.refresh_token)
        raise RuntimeError("stop")

    with patch("youtube_mcp.auth.Credentials.refresh", refresh):
        call = {"name": "youtube_get_channel", "arguments": {"mine": True}}
        rpc(client, tokens["access_token"], "tools/call", call)
    assert used == ["refresh-Alpha"]


def test_tokens_cannot_be_swapped_or_forged(client):
    code = join(client)
    assert exchange(client, code, "wrong").status_code == 400
    tokens = exchange(client, code).json()
    assert rpc(client, tokens["refresh_token"], "tools/list").status_code == 401
    assert rpc(client, tokens["access_token"][:-3] + "abc", "tools/list").status_code == 401
    form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}
    again = client.post("/token", data=form).json()
    assert rpc(client, again["access_token"], "tools/list").status_code == 200
    form["refresh_token"] = tokens["access_token"]
    assert client.post("/token", data=form).status_code == 400


def test_expired_access_token_is_refused(client):
    tokens = connected(client, "Alpha")
    with patch.object(connect, "ACCESS_AGE", -1):
        assert rpc(client, tokens["access_token"], "tools/list").status_code == 401


def test_partial_consent_adds_nothing(client):
    token = connected(client)["access_token"]
    assert add_channel(client, "A", scopes=SCOPES[:1]).headers["location"] == "/?note=scope"
    assert listed(client, token) == ["No channel is connected yet."]


def test_google_answer_must_match_this_browser(client):
    connected(client)
    client.post("/connect/add", data={"c": key_of(client, "Main")})
    with patch.object(connect, "exchange_code") as swap:
        assert client.get("/oauth/callback?code=c&state=c.other").status_code == 400
    swap.assert_not_called()


def test_names_are_escaped_and_full_claude_is_refused(client, monkeypatch):
    monkeypatch.setattr(connect, "MAX_CHANNELS", 2)
    exchange(client, join(client, n="<i>'x"))
    connected(client, "<b>0</b>", "1")
    text = client.get("/").text
    assert "<b>0</b>" not in text and "<i>" not in text and "+ আরও" not in text
    assert add_channel(client, "extra").headers["location"] == "/?note=full"


def test_nothing_works_without_a_secret(client, monkeypatch):
    tokens = connected(client, "Alpha")
    monkeypatch.setenv("CONNECT_SECRET", "short")
    assert register(client).status_code == 503
    assert rpc(client, tokens["access_token"], "tools/list").status_code == 401


def test_site_may_have_several_addresses(client, monkeypatch):
    monkeypatch.setenv("PUBLIC_HOSTS", "new.test, old.test")
    path = "/.well-known/oauth-authorization-server"
    for host, issuer in (("new.test", "new"), ("old.test", "old"), ("evil.test", "new")):
        meta = client.get(path, headers={"Host": host}).json()
        assert meta["issuer"] == f"https://{issuer}.test"


@pytest.mark.parametrize("reason, left", [("invalid_grant", []), ("timed out", ["Alpha"])])
def test_channel_revoked_at_google_is_deleted(client, reason, left):
    token = connected(client, "Alpha")["access_token"]
    params = {"name": "youtube_get_channel", "arguments": {"mine": True}}
    with patch("youtube_mcp.auth.Credentials.refresh", side_effect=RuntimeError(reason)):
        assert rpc(client, token, "tools/call", params).json()["result"]["isError"]
    assert listed(client, token) == (left or ["No channel is connected yet."])


def test_policy_pages_are_linked_from_the_home_page(client):
    text = client.get("/").text
    assert "href='/privacy'" in text and "href='/terms'" in text
    for path in ("/privacy", "/terms"):
        assert "https://www.youtube.com/t/terms" in client.get(path).text
    assert "https://policies.google.com/privacy" in client.get("/privacy").text
