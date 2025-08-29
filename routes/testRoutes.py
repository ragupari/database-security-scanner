from fastapi import APIRouter, HTTPException
import asyncpg

# request models
from schemas.requests import (
    DBLoginRequest,
    DBSelectTableRequest
)
from utils.sanitize import sanitize_identifier

router = APIRouter(prefix="/test", tags=["Test"])

@router.post("/test-db-login")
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


@router.post("/test-db-select-table")
async def test_db_select_table(body: DBSelectTableRequest):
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