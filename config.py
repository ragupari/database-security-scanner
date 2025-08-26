# Use pydantic settings in future

import os
from typing import Final
from dotenv import load_dotenv

print("loading envs")
load_dotenv()  # Loads .env file from project root

# Optional: Fail fast if key variables are missing and log
ENVS = [
    "CREDENTIALS_JSON_PATH",
    "EOL_WARN_DAYS",
    "CONNECT_TIMEOUT_SEC",
    "QUERY_TIMEOUT_SEC",
    "LOG_LEVEL"
]

for var in ENVS:
    if os.getenv(var) is None:
        raise RuntimeError(f"Missing environment variable: {var}")

# Typed envs (safe and IDE-friendly)
CREDENTIALS_JSON_PATH: Final[str] = os.getenv("CREDENTIALS_JSON_PATH")

EOL_WARN_DAYS = int(os.getenv("EOL_WARN_DAYS", "180"))

# default API timeouts
DEFAULT_CONNECT_TIMEOUT_SEC = int(os.getenv("CONNECT_TIMEOUT_SEC", "15"))
DEFAULT_QUERY_TIMEOUT_SEC = int(os.getenv("QUERY_TIMEOUT_SEC", "15"))

LOG_LEVEL: Final[str] = os.getenv("LOG_LEVEL")

# === support matrix (EDIT with real vendor dates) ===
SUPPORT_MATRIX = {
    "mysql": {
        "9.0": "2028-04-30",
        "8.0": "2024-04-30",
        "5.7": "2023-10-31"  # EOL
    },
    "mariadb": {
        "10.11": "2028-02-01",
        "10.6":  "2026-07-06"
    }
}






