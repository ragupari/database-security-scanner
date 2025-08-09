# Use pydantic settings in future

import os
from typing import Final
from dotenv import load_dotenv

print("loading envs")
load_dotenv()  # Loads .env file from project root

# Optional: Fail fast if key variables are missing and log
ENVS = [
    "CREDENTIALS_JSON_PATH"
]

for var in ENVS:
    if os.getenv(var) is None:
        raise RuntimeError(f"Missing environment variable: {var}")

# Typed envs (safe and IDE-friendly)
CREDENTIALS_JSON_PATH: Final[str] = os.getenv("CREDENTIALS_JSON_PATH")












