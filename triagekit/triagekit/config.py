"""All tunable settings in one place."""

# A source IP is flagged as a LEAD when its failed-login count reaches this number.
FAILED_LOGIN_THRESHOLD = 5

# Pattern hint: "few attempts per user, many users" needs at least this many
# distinct users and at most this many attempts per user on average.
SPRAY_MIN_USERS = 3
SPRAY_MAX_ATTEMPTS_PER_USER = 2

# Addresses that must never be recommended for blocking (documentation range
# example: a jump host of the lab). Exact IPs or CIDR networks are accepted.
ALLOWLIST = ("198.51.100.7",)

# File names that look like domains are not domains. The list is documented in
# README.md as well.
IGNORED_EXTENSIONS = (
    ".exe", ".dll", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".log", ".csv", ".json", ".md", ".py", ".ps1", ".bat", ".cmd",
    ".sh", ".zip", ".js", ".msi", ".sys", ".png", ".jpg", ".gif",
)

# Threat-intelligence enrichment (AbuseIPDB v2 "check" endpoint).
API_URL = "https://api.abuseipdb.com/api/v2/check"
API_KEY_ENV_VAR = "ABUSEIPDB_API_KEY"
API_SOURCE_NAME = "AbuseIPDB"
OFFLINE_SOURCE_NAME = "lab-intel"
REQUEST_TIMEOUT_SECONDS = 10      # every request has a timeout
REQUEST_DELAY_SECONDS = 1.0       # pause between two network lookups
MAX_RETRIES = 2                   # retries after the first try on HTTP 429
DEFAULT_RETRY_WAIT_SECONDS = 5    # used when Retry-After is missing or invalid
MAX_RETRY_WAIT_SECONDS = 60       # never wait longer than this

# Report layout. The order never changes.
REPORT_COLUMNS = (
    "ioc", "type", "origin", "status", "score", "reports",
    "source", "checked_at", "note",
)
MISSING = "N/A"                   # visible value for missing data

# Statuses that appear in the report.
STATUS_OK = "ok"
STATUS_NOT_ENRICHED = "not_enriched"
STATUS_PRIVATE = "skipped_private"
STATUS_NOT_FOUND = "not_found"
STATUS_BAD_DATA = "bad_data"
STATUS_UNAUTHORIZED = "unauthorized"
STATUS_RATE_LIMITED = "rate_limited"
STATUS_NETWORK_ERROR = "network_error"
STATUS_HTTP_ERROR = "http_error"
STATUS_NOT_CHECKED = "not_checked"

# Fixed input file names inside the input folder.
INPUT_FILES = {
    "ssh_log": "ssh_auth.log",
    "csv_signins": "signins.csv",
    "alerts_json": "alerts.json",
    "alerts_jsonl": "alerts.jsonl",
    "notes": "notes.txt",
}
