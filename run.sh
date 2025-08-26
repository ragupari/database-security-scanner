#!/usr/bin/env bash
set -euo pipefail
export LOG_LEVEL=INFO
uvicorn app.main:app --host 0.0.0.0 --port 8080
