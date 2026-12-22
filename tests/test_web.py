"""Tests for the hosted HTTP app."""

from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
from starlette.testclient import TestClient

from youtube_mcp.auth import SCOPES, AuthError
from youtube_mcp.server import auth, mcp
from youtube_mcp.web import LOCAL_ONLY_TOOLS, create_app

TOKEN = "t" * 32
HEADERS = {"Accept": "application/json, text/event-stream"}
LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("MCP_ACCESS_TOKEN", TOKEN)
    monkeypatch.setenv("CONNECT_SECRET", "s" * 40)
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "cid")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "csecret")
    monkeypatch.delenv("GOOGLE_REFRESH_TOKEN", raising=False)
    monkeypatch.delenv("VERCEL_PROJECT_PRODUCTION_URL", raising=False)
    tools = dict(mcp._tool_manager._tools)
    yield TestClient(create_app(), base_url="https://app.test", follow_redirects=False)
    mcp._tool_manager._tools.clear()
    mcp._tool_manager._tools.update(tools)
    auth.remote = False
    auth._credentials = None


def test_mcp_requires_token(client):
    assert client.post("/mcp", json=LIST, headers=HEADERS).status_code == 401
    assert client.post("/mcp/wrong", json=LIST, headers=HEADERS).status_code == 401


@pytest.mark.parametrize("value", ["", "short"])
def test_mcp_fails_closed_without_configured_token(client, monkeypatch, value):
    monkeypatch.setenv("MCP_ACCESS_TOKEN", value)
    assert client.post(f"/mcp/{value or 'x'}", json=LIST, headers=HEADERS).status_code == 401


def test_mcp_lists_tools_by_header_and_path(client):
    bearer = {**HEADERS, "Authorization": f"Bearer {TOKEN}"}
    for response in (
        client.post("/mcp", json=LIST, headers=bearer),
        client.post(f"/mcp/{TOKEN}", json=LIST, headers=HEADERS),
    ):
        assert response.status_code == 200
        names = {t["name"] for t in response.json()["result"]["tools"]}
        assert "youtube_get_channel" in names
        assert not names & set(LOCAL_ONLY_TOOLS)


def test_remote_auth_never_opens_browser(client):
    with patch("youtube_mcp.auth.InstalledAppFlow") as flow:
        with pytest.raises(AuthError, match="GOOGLE_REFRESH_TOKEN"):
            auth.authenticate()
    flow.from_client_secrets_file.assert_not_called()


def _start(client):
    response = client.post("/setup", data={"token": TOKEN})
    assert response.status_code == 303
    return parse_qs(urlsplit(response.headers["location"]).query)


def test_setup_rejects_wrong_token(client):
    assert client.post("/setup", data={"token": "nope"}).status_code == 401


def test_sign_in_shows_refresh_token(client):
    query = _start(client)
    assert query["redirect_uri"] == ["https://app.test/oauth/callback"]
    assert query["access_type"] == ["offline"]
    token = {"refresh_token": "1//refresh", "scope": SCOPES}
    with patch("requests_oauthlib.OAuth2Session.fetch_token", return_value=token):
        response = client.get(f"/oauth/callback?code=c&state={query['state'][0]}")
    assert response.status_code == 200
    assert "1//refresh" in response.text


def test_sign_in_with_partial_consent_is_refused(client):
    state = _start(client)["state"][0]
    token = {"refresh_token": "1//refresh", "scope": SCOPES[:1]}
    with patch("requests_oauthlib.OAuth2Session.fetch_token", return_value=token):
        response = client.get(f"/oauth/callback?code=c&state={state}")
    assert response.status_code == 400
    assert "1//refresh" not in response.text


def test_callback_rejects_state_from_another_browser(client):
    state = _start(client)["state"][0]
    client.cookies.clear()
    assert client.get(f"/oauth/callback?code=c&state={state}").status_code == 400


def test_public_pages(client):
    assert "/privacy" in client.get("/").text
    assert "Privacy Policy" in client.get("/privacy").text
