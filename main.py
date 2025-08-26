import json
import asyncpg
from fastapi import FastAPI, HTTPException
from routes.compliance import router as compliance_router

from classes.BaseClasses.DatabaseChecker import DatabaseChecker
from classes.ConcreteDBMSs.PostgresSQLDatabaseManagementSystem import (
    PostgresSQLDatabaseManagementSystem,
)
from classes.Strategies.PasswordAttributeFindStrategy import (
    BrutePasswordAttributeFindStrategy,
)
from classes.Strategies.PasswordCheckStrategy import BrutePasswordCheckStrategy
import config

# request models
from schemas.requests import (
    DBLoginEnumeateRequest,
    DBScanRequest,
    DBLoginRequest,
    DBSelectTableRequest,
)

# Response models
from schemas.responses import DBMetaData, EnumerateSuccessResponse, PasswordScanSuccessResponse

from docs.responses import db_login_responses, db_password_scan_responses

from schemas.types import NotSecurePasswordField
from utils.sanitize import sanitize_identifier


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

# mount routes
app.include_router(compliance_router)

@app.post(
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


@app.post("/db-scan-password-field", response_model=PasswordScanSuccessResponse, responses=db_password_scan_responses)
async def db_scan_password_field(request: DBScanRequest):
    try:
        postgreSQLDBMS = PostgresSQLDatabaseManagementSystem()
        await postgreSQLDBMS.connect_with_password(
            user=request.user,
            password=request.password,
            host=request.host,
            port=request.port,
            database=request.database,
        )
        await postgreSQLDBMS.get_tables()
        await postgreSQLDBMS.get_tables_attributes()

        dbms_checker = DatabaseChecker(
            dbms=postgreSQLDBMS,
            findPasswordField=BrutePasswordAttributeFindStrategy,
            passwordCheck=BrutePasswordCheckStrategy,
        )
        await dbms_checker.get_password_field()
        isHashed : list[NotSecurePasswordField] = await dbms_checker.is_password_hashed()

        return {"status": "success", "not_secure_password_columns": isHashed if isHashed else []}
    
    except Exception as e:
        print(e)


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
        query = f"SELECT * FROM {table} LIMIT $1"
        rows = await conn.fetch(query, body.limit)

        # Convert asyncpg Record objects to dicts
        data = [dict(row) for row in rows]

        return {"status": "success", "data": data}

    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Connection failed: {str(e)}")

    finally:
        if conn:
            await conn.close()
