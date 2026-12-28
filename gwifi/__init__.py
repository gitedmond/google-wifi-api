"""gwifi: CLI and client library for Google Wifi / Nest Wifi."""

from . import local, settings
from .auth import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_OAUTH_SERVICE,
    FALLBACK_OAUTH_SERVICE,
    GOOGLE_HOME_APP,
    GOOGLE_HOME_CLIENT_SIG,
    GoogleWifiApiError,
    GoogleWifiAuthError,
    GoogleWifiError,
    GoogleWifiForbiddenError,
    GoogleWifiRateLimitError,
)
from .client import GoogleWifiClient

__version__ = "0.5.1"

__all__ = [
    "__version__",
    "DEFAULT_CONFIG_PATH",
    "DEFAULT_OAUTH_SERVICE",
    "FALLBACK_OAUTH_SERVICE",
    "GOOGLE_HOME_APP",
    "GOOGLE_HOME_CLIENT_SIG",
    "GoogleWifiClient",
    "GoogleWifiError",
    "GoogleWifiAuthError",
    "GoogleWifiForbiddenError",
    "GoogleWifiRateLimitError",
    "GoogleWifiApiError",
    "local",
    "settings",
]
