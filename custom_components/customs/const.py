from typing import Final

DOMAIN: Final = "customs"
CONF_THRESHOLD: Final = "threshold"
CONF_GITHUB_TOKEN: Final = "github_token"
DEFAULT_THRESHOLD: Final = 15  # one HIGH finding, or three MEDIUM ones
UPDATE_PLATFORMS: Final = frozenset({"hacs", "marketplace"})  # HACS became "marketplace" in Core 2026.11
SIGNAL_UPDATES: Final = f"{DOMAIN}_updates"
SIGNAL_INSTALLS: Final = f"{DOMAIN}_installs"
SIGNAL_REVIEWS: Final = f"{DOMAIN}_reviews"
RETRY_AFTER: Final = 6 * 3600  # seconds
