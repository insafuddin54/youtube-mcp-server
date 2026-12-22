"""Tests for the page that joins Claude to YouTube channels."""

import base64
import hashlib
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
from starlette.testclient import TestClient

from youtube_mcp import connect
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


def add_channel(client, title, scopes=SCOPES):
    location = client.post("/connect/add").headers["location"]
    state = parse_qs(urlsplit(location).query)["state"][0]
    token = {"access_token": "a", "refresh_token": f"refresh-{title}", "scope": scopes}
    with (
        patch.object(connect, "exchange_code", return_value=token),
        patch.object(connect, "_find_channel", return_value={"i": f"id-{title}", "t": title}),
    ):
        return client.get("/oauth/callback", params={"code": "c", "state": state})


def connected(client, *titles):
    assert authorize(client).status_code == 303
    for title in titles:
        assert add_channel(client, title).headers["location"] == "/connect"
    query = parse_qs(urlsplit(client.post("/connect/done").headers["location"]).query)
    assert query["state"] == ["claude-state"]
    return query["code"][0]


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


def test_two_channels_end_to_end(client):
    tokens = exchange(client, connected(client, "Alpha", "Beta")).json()
    tools = rpc(client, tokens["access_token"], "tools/list").json()["result"]["tools"]
    schema = next(t for t in tools if t["name"] == "youtube_get_channel")["inputSchema"]
    assert schema["properties"]["channel"]["enum"] == ["Alpha", "Beta"]
    assert "channel" in schema["required"]

    seen = []

    def service(self=None):
        seen.append(request_refresh_token.get())
        raise RuntimeError("stop")

    call = {"name": "youtube_get_channel", "arguments": {"mine": True, "channel": "Beta"}}
    with patch.object(auth, "build_youtube_service", service):
        rpc(client, tokens["access_token"], "tools/call", call)
        call["arguments"].pop("channel")
        missing = rpc(client, tokens["access_token"], "tools/call", call).json()["result"]
    assert seen == ["refresh-Beta"]
    assert missing["isError"] and "Alpha, Beta" in missing["content"][0]["text"]
    assert request_refresh_token.get() is None


def test_one_channel_needs_no_choice(client):
    tokens = exchange(client, connected(client, "Alpha")).json()
    tools = rpc(client, tokens["access_token"], "tools/list").json()["result"]["tools"]
    assert not any("channel" in t["inputSchema"]["properties"] for t in tools)


def test_connected_client_never_uses_the_owners_channel(client, monkeypatch):
    monkeypatch.setenv("GOOGLE_REFRESH_TOKEN", "owner")
    tokens = exchange(client, connected(client, "Alpha")).json()
    used = []

    def refresh(creds, request):
        used.append(creds.refresh_token)
        raise RuntimeError("stop")

    with patch("youtube_mcp.auth.Credentials.refresh", refresh):
        call = {"name": "youtube_get_channel", "arguments": {"mine": True}}
        rpc(client, tokens["access_token"], "tools/call", call)
    assert used == ["refresh-Alpha"]


def test_tokens_cannot_be_swapped_or_forged(client):
    code = connected(client, "Alpha")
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
    tokens = exchange(client, connected(client, "Alpha")).json()
    with patch.object(connect, "ACCESS_AGE", -1):
        assert rpc(client, tokens["access_token"], "tools/list").status_code == 401


def test_partial_consent_adds_nothing(client):
    authorize(client)
    assert add_channel(client, "A", SCOPES[:1]).headers["location"] == "/connect?note=scope"
    assert client.post("/connect/done").headers["location"] == "/connect"


def test_google_answer_must_match_this_browser(client):
    authorize(client)
    client.post("/connect/add")
    with patch.object(connect, "exchange_code") as swap:
        assert client.get("/oauth/callback?code=c&state=c.other").status_code == 400
    swap.assert_not_called()


def test_channel_titles_are_escaped_and_full_page_is_refused(client):
    authorize(client)
    for i in range(connect.MAX_CHANNELS):
        assert add_channel(client, f"<b>{i}</b>").headers["location"] == "/connect"
    assert "<b>0</b>" not in client.get("/connect").text
    assert add_channel(client, "extra").headers["location"] == "/connect?note=full"


def test_nothing_works_without_a_secret(client, monkeypatch):
    tokens = exchange(client, connected(client, "Alpha")).json()
    monkeypatch.setenv("CONNECT_SECRET", "short")
    assert register(client).status_code == 503
    assert rpc(client, tokens["access_token"], "tools/list").status_code == 401


def test_channels_survive_refresh_reconnect_and_finish(client):
    connected(client, "Alpha")
    assert "Alpha" in client.get("/").text and "Claude ✓" in client.get("/").text
    authorize(client)
    text = client.get("/connect").text
    assert "Alpha" in text and "/connect/done" in text and "Claude ✓" not in text
    assert "code=" in client.post("/connect/done").headers["location"]


def test_channel_can_be_added_before_claude_asks_and_removed(client):
    assert add_channel(client, "Alpha").headers["location"] == "/connect"
    text = client.get("/").text
    assert "Alpha" in text and "Claude ✓" not in text and "/connect/done" not in text
    assert client.post("/connect/done").status_code == 400
    client.post("/connect/remove", data={"id": "id-Alpha"})
    assert "Alpha" not in client.get("/").text


def test_site_may_have_several_addresses(client, monkeypatch):
    monkeypatch.setenv("PUBLIC_HOSTS", "new.test, old.test")
    path = "/.well-known/oauth-authorization-server"
    for host, issuer in (("new.test", "new"), ("old.test", "old"), ("evil.test", "new")):
        meta = client.get(path, headers={"Host": host}).json()
        assert meta["issuer"] == f"https://{issuer}.test"
