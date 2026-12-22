"""OAuth 2.0 authentication for YouTube APIs.

Users must provide their own client_secret.json from their Google Cloud project.
On first use, a browser-based OAuth consent flow runs and stores the token locally.
"""

import hashlib
import os
from contextvars import ContextVar
from pathlib import Path

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

# All scopes we need across all phases
SCOPES = [
    "https://www.googleapis.com/auth/youtube.readonly",
    "https://www.googleapis.com/auth/youtube",
    "https://www.googleapis.com/auth/youtube.upload",
    # Required by the comment endpoints (commentThreads.list/insert,
    # comments.insert). Without it, youtube_list_comments / youtube_post_comment
    # / youtube_reply_to_comment fail with HTTP 403 insufficientPermissions.
    "https://www.googleapis.com/auth/youtube.force-ssl",
    "https://www.googleapis.com/auth/yt-analytics.readonly",
    "https://www.googleapis.com/auth/yt-analytics-monetary.readonly",
]

DEFAULT_CONFIG_DIR = Path.home() / ".youtube-mcp"
TOKEN_FILE = "token.json"


# Set for the duration of a hosted request made through the connect flow: the
# Google refresh token of the channel that this one request may act on.
request_refresh_token: ContextVar[str | None] = ContextVar("request_refresh_token", default=None)


class AuthError(Exception):
    pass


class YouTubeAuth:
    """Manages OAuth 2.0 credentials and builds API service clients."""

    def __init__(
        self,
        client_secret_path: str | Path | None = None,
        config_dir: str | Path | None = None,
        api_key: str | None = None,
    ):
        self.config_dir = Path(config_dir) if config_dir else DEFAULT_CONFIG_DIR
        self.token_path = self.config_dir / TOKEN_FILE
        self._credentials: Credentials | None = None
        # Set by the hosted (HTTP) app: credentials come only from environment
        # variables, and the browser flow is never started on the server.
        self.remote = False
        # Access tokens of connected channels, keyed by refresh-token hash.
        self._connected: dict[str, Credentials] = {}

        # Resolve client_secret.json path
        if client_secret_path:
            self.client_secret_path = Path(client_secret_path)
        else:
            env_path = os.environ.get("YOUTUBE_MCP_CLIENT_SECRET")
            if env_path:
                self.client_secret_path = Path(env_path)
            else:
                self.client_secret_path = self.config_dir / "client_secret.json"

        # API key fallback for public-only operations
        self.api_key = api_key or os.environ.get("YOUTUBE_API_KEY")

    def _load_token(self) -> Credentials | None:
        """Load saved credentials from token file."""
        if not self.token_path.exists():
            return None
        try:
            # Deliberately omit `scopes=SCOPES` here: passing a non-None
            # scopes argument makes from_authorized_user_info() ignore the
            # file's own "scopes" field entirely (it only falls back to the
            # file when scopes is None), which would make creds.scopes always
            # report today's SCOPES regardless of what was actually granted.
            creds = Credentials.from_authorized_user_file(str(self.token_path))
            return creds
        except Exception:
            return None

    def _save_token(self, creds: Credentials):
        """Save credentials to token file."""
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.token_path.write_text(creds.to_json())

    @staticmethod
    def _has_required_scopes(creds: Credentials | None) -> bool:
        """Return True if the cached credential covers every scope in SCOPES.

        google-auth's `creds.valid` only reflects token expiry, not scope
        coverage. When SCOPES is expanded, a previously saved token still
        reports valid but will 403 on any newly-required API. We must detect
        the mismatch and drop back to the OAuth flow.
        """
        if creds is None:
            return False
        granted = set(creds.scopes or [])
        return set(SCOPES).issubset(granted)

    def _invalidate_token_file(self):
        """Remove stale token so a fresh OAuth flow can overwrite it."""
        try:
            self.token_path.unlink(missing_ok=True)
        except OSError:
            pass

    def _authenticate_from_env(self) -> Credentials:
        """Build credentials from GOOGLE_* environment variables."""
        self._credentials = self._refresh_from_env(os.environ.get("GOOGLE_REFRESH_TOKEN", ""))
        return self._credentials

    def _connected_credentials(self, refresh_token: str) -> Credentials:
        """Credentials for a channel joined through the connect flow."""
        key = hashlib.sha256(refresh_token.encode()).hexdigest()
        creds = self._connected.get(key)
        if creds is None or not creds.valid:
            creds = self._refresh_from_env(refresh_token)
            if len(self._connected) >= 200:
                self._connected.clear()
            self._connected[key] = creds
        return creds

    @staticmethod
    def _refresh_from_env(refresh_token: str) -> Credentials:
        names = ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET")
        values = {n: os.environ.get(n, "").strip() for n in names}
        values["GOOGLE_REFRESH_TOKEN"] = refresh_token.strip()
        missing = [n for n, v in values.items() if not v]
        if missing:
            raise AuthError(f"Missing environment variables: {', '.join(missing)}. Open /setup.")
        creds = Credentials(
            token=None,
            refresh_token=values["GOOGLE_REFRESH_TOKEN"],
            client_id=values["GOOGLE_CLIENT_ID"],
            client_secret=values["GOOGLE_CLIENT_SECRET"],
            token_uri="https://oauth2.googleapis.com/token",
        )
        try:
            creds.refresh(Request())
        except Exception as e:
            raise AuthError(
                f"Google rejected the saved sign-in: {e}. Connect the channel again."
            ) from e
        return creds

    def authenticate(self) -> Credentials:
        """Get valid credentials, running OAuth flow if needed.

        Returns valid credentials. Raises AuthError if client_secret.json
        is missing or the flow fails.
        """
        if self.remote:
            return self._authenticate_from_env()

        creds = self._load_token()

        if creds and creds.valid and self._has_required_scopes(creds):
            self._credentials = creds
            return creds

        if creds and creds.expired and creds.refresh_token and self._has_required_scopes(creds):
            try:
                creds.refresh(Request())
                self._save_token(creds)
                self._credentials = creds
                return creds
            except Exception:
                # Refresh failed, need to re-auth
                pass

        # Either no token, expired without refresh, or scopes insufficient.
        # Drop the stale token so we do not keep reusing it.
        if creds is not None and not self._has_required_scopes(creds):
            self._invalidate_token_file()

        # Need to run the OAuth flow
        if not self.client_secret_path.exists():
            raise AuthError(
                f"client_secret.json not found at {self.client_secret_path}. "
                f"Download it from your Google Cloud Console "
                f"(APIs & Services > Credentials > OAuth 2.0 Client IDs) "
                f"and place it at this path, or set YOUTUBE_MCP_CLIENT_SECRET env var."
            )

        try:
            flow = InstalledAppFlow.from_client_secrets_file(
                str(self.client_secret_path), SCOPES
            )
            creds = flow.run_local_server(port=0)
            self._save_token(creds)
            self._credentials = creds
            return creds
        except Exception as e:
            raise AuthError(f"OAuth flow failed: {e}") from e

    @property
    def credentials(self) -> Credentials:
        """Get current credentials, authenticating if needed."""
        connected = request_refresh_token.get()
        if connected:
            return self._connected_credentials(connected)
        if self._credentials and self._credentials.valid:
            return self._credentials
        return self.authenticate()

    def build_youtube_service(self):
        """Build a YouTube Data API v3 service client."""
        return build("youtube", "v3", credentials=self.credentials)

    def build_youtube_analytics_service(self):
        """Build a YouTube Analytics API service client."""
        return build("youtubeAnalytics", "v2", credentials=self.credentials)

    def build_youtube_reporting_service(self):
        """Build a YouTube Reporting API service client."""
        return build("youtubereporting", "v1", credentials=self.credentials)

    def build_public_youtube_service(self):
        """Build a YouTube Data API client using API key only (public data)."""
        if not self.api_key:
            raise AuthError(
                "No API key available. Set YOUTUBE_API_KEY env var for public-only access."
            )
        return build("youtube", "v3", developerKey=self.api_key)

    def status(self) -> dict:
        """Return current auth status."""
        if self.remote:
            try:
                self.credentials
                return {"authenticated": True, "mode": "hosted"}
            except AuthError as e:
                return {"authenticated": False, "mode": "hosted", "detail": str(e)}
        creds = self._load_token()
        if creds and creds.valid:
            return {
                "authenticated": True,
                "scopes": creds.scopes or [],
                "token_path": str(self.token_path),
                "expired": False,
            }
        if creds and creds.expired:
            return {
                "authenticated": False,
                "expired": True,
                "has_refresh_token": bool(creds.refresh_token),
                "token_path": str(self.token_path),
            }
        return {
            "authenticated": False,
            "token_exists": self.token_path.exists(),
            "client_secret_exists": self.client_secret_path.exists(),
            "client_secret_path": str(self.client_secret_path),
        }
