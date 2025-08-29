import json
from fastapi import APIRouter, HTTPException
import asyncpg

import config
from schemas.requests import DBLoginEnumeateRequest
from schemas.responses import EnumerateSuccessResponse

from schemas.responses import EnumerateSuccessResponse

from docs.responses import db_login_responses

router = APIRouter(prefix="/offensive", tags=["Offensive"])

@router.post(
    "/db-login-enumerate",
    response_model=EnumerateSuccessResponse,
    responses=db_login_responses,
)
async def db_login_enumerate(credentials: DBLoginEnumeateRequest):
    with open(config.CREDENTIALS_JSON_PATH) as f:
        creds = json.load(f)

    usernames = creds["usernames"]
    passwords = creds["passwords"]

    successes = []

    for user in usernames:
        for pwd in passwords:
            db_url = f"postgresql://{user}:{pwd}@{credentials.host}:{credentials.port}/{credentials.database}"
            conn = None
            try:
                conn = await asyncpg.connect(db_url)
                successes.append({"username": user, "password": pwd})
            except Exception:
                # Failed login, just continue
                pass
            finally:
                if conn:
                    await conn.close()

    if not successes:
        raise HTTPException(status_code=401, detail="No valid credentials found.")

    return {"status": "success", "valid_credentials": successes}