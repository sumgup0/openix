"""Constants for the Openix local Winix C545 integration."""

from __future__ import annotations

DOMAIN = "openix"
CARD_ASSET_BASE = "/openix_static"
CARD_URL = f"{CARD_ASSET_BASE}/openix-card.js"
PAIR_PAGE_PATH = "/openix/pair"
PAIR_STATUS_PATH = "/openix/pair/status"
PAIR_SCRIPT_PATH = "/openix/pair.py"
PAIR_PS1_PATH = "/openix/pair.ps1"

# Config keys
CONF_CERT_MODE = "cert_mode"
CONF_BROKER_HOST = "broker_host"
CONF_MQTT_PORT = "mqtt_port"
CONF_AUTH_PORT = "auth_port"
CONF_RELAY_URL = "relay_url"
CONF_RELAY_ACCESS_KEY = "relay_access_key"
CONF_ACME_DIRECTORY = "acme_directory"
CONF_ACME_EAB_KID = "acme_eab_kid"
CONF_ACME_EAB_HMAC = "acme_eab_hmac"
CONF_MANUAL_CERT_PEM = "manual_cert_pem"
CONF_MANUAL_KEY_PEM = "manual_key_pem"

# Certificate provisioning modes
CERT_MODE_RELAY = "relay"
CERT_MODE_AWS_ACME = "aws_acme"
CERT_MODE_MANUAL = "manual"

# Defaults
DEFAULT_RELAY_URL = "https://openix.15ch.uk"
DEFAULT_MQTT_HOST = "0.0.0.0"
DEFAULT_MQTT_PORT = 8894
DEFAULT_AUTH_PORT = 443
# The longest /auth address a C545 was seen to accept in DP0200 (2026-12-21, wifi_ver 7596).
# With 71 characters it stopped answering; the lengths in between were not tried.
MAX_AUTH_URL_LEN = 63
DEFAULT_PAIRING_TIMEOUT_S = 600
DEFAULT_HANDSHAKE_TIMEOUT_S = 45.0
DEFAULT_CLIENT_IDLE_TIMEOUT_S = 180.0
MAX_CLIENT_IDLE_TIMEOUT_S = 300.0
DEFAULT_COMMAND_TIMEOUT_S = 4.5
DEFAULT_CERT_RENEW_BEFORE_DAYS = 15
CERT_CHECK_INTERVAL_S = 12 * 3600
CERT_RETRY_INTERVAL_S = 15 * 60
POWER_OUTAGE_BOOT_WINDOW_S = 20.0
# A dropped purifier needs ~15 s for its RSA handshake alone; entities keep their last
# state this long so reconnects (Wi-Fi blips, cert renewal, HA restart) never flap.
RECONNECT_GRACE_S = 90.0
# After a pairing window closes (or Home Assistant starts), a re-paired purifier has this long to
# connect with its new certificate before use of the old one makes the new one invalid. Measured
# on a C545: about 15 s from certificate to connection; the rest allows for failed attempts.
NEW_CERTIFICATE_GRACE_S = 300.0
SOCKET_CLOSE_TIMEOUT_S = 3.0
BROKER_RESTART_RETRY_S = 60
STATE_SAVE_DELAY_S = 10
STATE_STORAGE_KEY = f"{DOMAIN}.device_states"
STATE_STORAGE_VERSION = 1

# Repair issues: raised only for problems that persist, never for ones that fix themselves
ISSUE_CERT_EXPIRING_DAYS = 7  # automatic modes, and only while renewal keeps failing
ISSUE_MANUAL_CERT_EXPIRING_DAYS = 14  # manual mode cannot renew itself
ISSUE_RENEWAL_FAILURES = 2  # consecutive failed renewals that count as "keeps failing"
ISSUE_BROKER_DOWN_AFTER_S = 120.0  # the local broker stays down this long before an issue

# Winix C545 protocol constants
C545_DEFAULT_RATED_HOURS = 6480
C545_TLS_CIPHERS = "AES128-SHA256:AES256-SHA256"

ATTR_POWER = "A02"
ATTR_MODE = "A03"
ATTR_FAN = "A04"
ATTR_INDICATOR = "A05"
ATTR_PLASMA = "A07"
ATTR_CHILD_LOCK = "A08"
ATTR_DISPLAY_BRIGHTNESS = "A16"
ATTR_FILTER_HOURS = "A21"
ATTR_RATED_HOURS = "P01"
ATTR_PM1_LEVEL = "S01"
ATTR_PM1 = "S02"
ATTR_PM25_LEVEL = "S03"
ATTR_PM25 = "S04"
ATTR_PM10_LEVEL = "S05"
ATTR_PM10 = "S06"
ATTR_AQI_LEVEL = "S07"
ATTR_AQI_RAW = "S08"
ATTR_AMBIENT_LIGHT = "S14"
ATTR_FAN_RPM = "S15"
ATTR_CO2 = "S17"
ATTR_AIR_PURIFICATION_INDEX = "S18"
ATTR_WIFI_VER = "V01"
ATTR_MCU_VER = "V02"

MODE_AUTO = "auto"
MODE_MANUAL = "manual"
# Fixed speeds are the fan percentage (Low/Medium/High/Turbo = 25/50/75/100 %). Auto is the
# only preset: HomeKit maps "auto" to its Auto/Manual target state, and would turn any other
# preset into a separate switch in Apple Home. Sleep is its own switch entity instead.
PRESET_AUTO = "auto"
PRESET_MODES = [PRESET_AUTO]

FAN_LOW = "low"
FAN_MEDIUM = "medium"
FAN_HIGH = "high"
FAN_TURBO = "turbo"
FAN_SLEEP = "sleep"
FAN_OFF = "off"

FAN_SPEED_TO_CODE: dict[str, str] = {
    FAN_LOW: "01",
    FAN_MEDIUM: "02",
    FAN_HIGH: "03",
    FAN_TURBO: "05",
    FAN_SLEEP: "06",
}
CODE_TO_FAN_SPEED: dict[str, str] = {v: k for k, v in FAN_SPEED_TO_CODE.items()}
CODE_TO_FAN_SPEED["00"] = FAN_OFF

# Ordered speeds for Home Assistant percentage mapping (1..4 -> 25/50/75/100%)
ORDERED_NAMED_FAN_SPEEDS = [FAN_LOW, FAN_MEDIUM, FAN_HIGH, FAN_TURBO]

AQI_CODE_TO_LEVEL: dict[str, str] = {
    "01": "good",
    "02": "fair",
    "03": "poor",
    "04": "very_poor",
}

BRIGHTNESS_OPTIONS = ["off", "low", "medium", "high"]
BRIGHTNESS_TO_CODE: dict[str, str] = {
    "off": "0",
    "low": "30",
    "medium": "70",
    "high": "100",
}
CODE_TO_BRIGHTNESS: dict[str, str] = {v: k for k, v in BRIGHTNESS_TO_CODE.items()}

# Dispatcher signals
SIGNAL_DEVICE_NEW = f"{DOMAIN}_device_new"
SIGNAL_DEVICE_FEATURES = f"{DOMAIN}_device_features"
SIGNAL_DEVICE_REMOVED = f"{DOMAIN}_device_removed"
SIGNAL_DEVICE_UPDATE = f"{DOMAIN}_device_update"
SIGNAL_PAIRING_UPDATE = f"{DOMAIN}_pairing_update"
