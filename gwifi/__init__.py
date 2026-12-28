"""gwifi: CLI and client library for Google Wifi / Nest Wifi."""

from . import settings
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

__version__ = "0.2.0"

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
    "settings",
]
