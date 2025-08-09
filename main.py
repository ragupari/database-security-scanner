import json
import asyncpg
from fastapi import FastAPI, HTTPException

import config
from utils.sanitize import sanitize_identifier
from schema import DBLoginEnumeateRequest, DBLoginRequest, DBSelectTableRequest

# Create FastAPI instance
app = FastAPI(
    title="Database Security Scanner",
    description="",
    version="1.0.0",
)

# Sample GET endpoint
@app.get("/")
def read_root():
    return {"message": "Hello, FastAPI!"}


@app.post("/db-login-enumerate")
async def db_login_enumerate(credentials: DBLoginEnumeateRequest):
    with open(config.CREDENTIALS_JSON_PATH) as f:
        creds = json.load(f)

    usernames = creds['usernames']
    passwords = creds['passwords']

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


@app.post("/test-db-login")
async def test_db_login(credentials: DBLoginRequest):
    """
    Try connecting to the database using the provided credentials.
    Returns success or failure.
    """
    try:
        conn = await asyncpg.connect(credentials.db_url)
        return {"status": "success", "message": "Connected successfully"}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Connection failed: {str(e)}")
    finally:
        await conn.close()


@app.post("/db-select-table")
async def db_select_table(body: DBSelectTableRequest):
    """
    Try connecting to the database using the provided credentials.
    Returns success or failure.
    """
    conn = None
    try:
        # Connect
        conn = await asyncpg.connect(body.db_url)
        
        # Fetch from vulnerable table
        table = sanitize_identifier(body.table)
        query = f'SELECT * FROM {table} LIMIT $1'
        rows = await conn.fetch(query, body.limit)

        # Convert asyncpg Record objects to dicts
        data = [dict(row) for row in rows]

        return {"status": "success", "data": data}
    
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Connection failed: {str(e)}")
    
    finally:
        if conn:
            await conn.close()
