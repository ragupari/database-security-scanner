# Use pydantic settings in future

import os
from typing import Final
from dotenv import load_dotenv

print("loading envs")
load_dotenv()  # Loads .env file from project root

# Optional: Fail fast if key variables are missing and log
ENVS = [
    "CREDENTIALS_JSON_PATH",
    "ENGINES_JSON_PATH",
    "EOL_WARN_DAYS",
    "CONNECT_TIMEOUT_SEC",
    "QUERY_TIMEOUT_SEC",
    "LOG_LEVEL",
    "GEMINI_API_KEY",
    "TEST_SSH_HOST",
    "TEST_SSH_USER",
    "TEST_SSH_PASSWORD",
    "FRONTEND_ORIGIN"
]

for var in ENVS:
    if os.getenv(var) is None:
        if not var.startswith("TEST"):
            raise RuntimeError(f"Missing environment variable: {var}")
        else:
            print(f"test env {var} not found")

# Typed envs (safe and IDE-friendly)
CREDENTIALS_JSON_PATH: Final[str] = os.getenv("CREDENTIALS_JSON_PATH")
ENGINES_JSON_PATH: Final[str] = os.getenv("ENGINES_JSON_PATH")

EOL_WARN_DAYS = int(os.getenv("EOL_WARN_DAYS", "180"))

# default API timeouts
DEFAULT_CONNECT_TIMEOUT_SEC = int(os.getenv("CONNECT_TIMEOUT_SEC", "15"))
DEFAULT_QUERY_TIMEOUT_SEC = int(os.getenv("QUERY_TIMEOUT_SEC", "15"))

LOG_LEVEL: Final[str] = os.getenv("LOG_LEVEL")
GEMINI_API_KEY: Final[str] = os.getenv("GEMINI_API_KEY")

TEST_SSH_HOST: Final[str] = os.getenv("TEST_SSH_HOST")
TEST_SSH_USER: Final[str] = os.getenv("TEST_SSH_USER")
TEST_SSH_PASSWORD: Final[str] = os.getenv("TEST_SSH_PASSWORD")

FRONTEND_ORIGIN: Final[str] = os.getenv("FRONTEND_ORIGIN")

# === support matrix (EDIT with real vendor dates) ===
SUPPORT_MATRIX = {
    "mysql": {"9.0": "2028-04-30", "8.0": "2024-04-30", "5.7": "2023-10-31"},  # EOL
    "postgres": {
        "17.2": "2028-11-08",  # Latest major release, supported until Nov 2029
        "16.0": "2028-09-13", 
        "15,0": "2025-02-13",
        "14,0": "2024-09-12",
        "13,0": "2023-11-10",  # Already past security support for some minor versions
        "12,0": "2023-11-10",  # End of life
        "11,0": "2022-11-10",  # End of life
        "10,0": "2021-11-10",  # End of life
        "9.6": "2021-11-11",  # End of life
    },
    "mariadb": {"10.11": "2028-02-01", "10.6": "2026-07-06"},
}
