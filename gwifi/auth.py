"""Authentication and credential storage helpers for Google Wifi / Nest Wifi."""

from __future__ import annotations

import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

import gpsoauth
import requests

GOOGLE_HOME_APP = "com.google.android.apps.chromecast.app"
GOOGLE_HOME_CLIENT_SIG = "24bb24c05e47e0aefa68a58a766179d9b613a600"
DEFAULT_OAUTH_SERVICE = "oauth2:https://www.googleapis.com/auth/accesspoints"
FALLBACK_OAUTH_SERVICE = "oauth2:https://www.google.com/accounts/OAuthLogin"
TOKEN_REFRESH_MARGIN = 300
DEFAULT_CONFIG_PATH = Path.home() / ".config" / "gwifi" / "config.json"


class GoogleWifiError(Exception):
    """Base exception for Google Wifi client errors."""

    def __init__(self, message: str = "", status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class GoogleWifiAuthError(GoogleWifiError):
    """Authentication or master token error."""


class GoogleWifiForbiddenError(GoogleWifiError):
    """HTTP 403 returned by the Google Home Foyer API."""


class GoogleWifiRateLimitError(GoogleWifiError):
    """HTTP 429 returned by the Google Home Foyer API."""


class GoogleWifiApiError(GoogleWifiError):
    """Unexpected HTTP 4xx/5xx or malformed API response."""


def generate_android_id() -> str:
    """Generate a random 16-hex-character Android ID."""
    return secrets.token_hex(8)


def load_config(path: Path | str | None = None) -> dict[str, Any]:
    """Load local gwifi configuration JSON, returning {} if absent."""
    cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
    if not cfg_path.exists():
        return {}
    with cfg_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise GoogleWifiAuthError(f"Invalid config format in {cfg_path}")
    return data


def save_config(config: dict[str, Any], path: Path | str | None = None) -> Path:
    """Persist gwifi configuration JSON outside the repository."""
    cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    with cfg_path.open("w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
    if os.name != "nt":
        os.chmod(cfg_path, 0o600)
    return cfg_path


def exchange_oauth_token(email: str, oauth_token: str, android_id: str) -> str:
    """Exchange a one-time EmbeddedSetup oauth_token cookie for a master token."""
    cleaned = oauth_token.strip().strip("\"'")
    if cleaned.startswith("oauth_token="):
        cleaned = cleaned[len("oauth_token=") :]
    if not cleaned:
        raise GoogleWifiAuthError("oauth_token cannot be empty.")

    try:
        response = gpsoauth.exchange_token(email, cleaned, android_id)
    except requests.exceptions.RequestException as exc:
        raise ConnectionError(f"Could not reach Google authentication: {exc}") from exc
    except Exception as exc:
        raise GoogleWifiAuthError(f"Could not exchange oauth_token: {exc}") from exc

    if not isinstance(response, dict):
        raise GoogleWifiAuthError("Malformed response from Google authentication.")

    master_token = response.get("Token")
    if not master_token:
        err = response.get("Error") or response.get("error") or "unknown error"
        raise GoogleWifiAuthError(f"Google did not return a master token: {err}")
    return str(master_token)


def mint_access_token(
    email: str,
    master_token: str,
    android_id: str,
    service: str = DEFAULT_OAUTH_SERVICE,
) -> tuple[str, float]:
    """Mint a short-lived Bearer access token via Google Play Services OAuth."""
    try:
        response = gpsoauth.perform_oauth(
            email,
            master_token,
            android_id,
            service=service,
            app=GOOGLE_HOME_APP,
            client_sig=GOOGLE_HOME_CLIENT_SIG,
        )
    except Exception as exc:
        raise ConnectionError(f"Google authentication token request failed: {exc}") from exc

    if not isinstance(response, dict):
        raise ConnectionError("Malformed response from Google authentication.")

    err = response.get("Error") or response.get("error")
    if isinstance(err, str) and err.casefold() == "badauthentication":
        raise GoogleWifiAuthError("Google rejected the stored master token.")

    token = response.get("Auth")
    if not token:
        raise GoogleWifiAuthError(
            f"Google did not return an access token: {err or 'unknown error'}"
        )

    try:
        lifetime = int(response.get("ExpiresInDurationSec", 3600))
    except (TypeError, ValueError):
        lifetime = 3600

    return str(token), time.time() + max(lifetime, 0)
