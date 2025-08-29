from fastapi import APIRouter, HTTPException
from schemas.requests import ScanRequest, ScanResponse
from services.db_connector import connect_mysql, connect_postgres
from scanners.compliance_runner import run_checks, summarize, create_scan_metadata
from config import DEFAULT_CONNECT_TIMEOUT_SEC
import os
import json


router = APIRouter(prefix="/v1", tags=["Compliance scans"])

json_path = os.getenv("ENGINES_JSON_PATH")
if json_path:
    with open(json_path, 'r') as file:
        engines = json.load(file)
    print(engines)

@router.post("/scans", response_model=ScanResponse)
def run_scan(req: ScanRequest):
    if req.engine not in engines.get("engines", []):
        raise HTTPException(status_code=400, detail="This scanner supports only the following engines: {}".format(", ".join(engines.get("engines", []))))

    try:
        if req.engine == "mysql" or req.engine == "mariadb":
            conn = connect_mysql(
                host=req.connection.host,
                port=req.connection.port,
                user=req.connection.user,
                password=req.connection.password,
                database=req.connection.database,
                connect_timeout=req.timeout_sec or DEFAULT_CONNECT_TIMEOUT_SEC
            )
        elif req.engine == "postgresql":
            conn = connect_postgres(
                host=req.connection.host,
                port=req.connection.port,
                user=req.connection.user,
                password=req.connection.password,
                database=req.connection.database,
                connect_timeout=req.timeout_sec or DEFAULT_CONNECT_TIMEOUT_SEC
            )
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported engine: {req.engine}")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Connection failed: {str(e)}")
    try:
        results = run_checks(conn, req.checks)
    finally:
        conn.close()

    scan_id, started_at = create_scan_metadata(
        f"{req.connection.host}:{req.connection.port}/{req.connection.database or ''}"
    )
    summary = summarize(results)
    # compute duration is optional here; a quick placeholder
    duration_ms = 1

    return {
        "scan_id": scan_id,
        "engine": req.engine,
        "target": f"{req.connection.host}:{req.connection.port}/{req.connection.database or ''}",
        "started_at": started_at,
        "duration_ms": duration_ms,
        "summary": summary,
        "results": [r.dict() for r in results]
    }
