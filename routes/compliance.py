from fastapi import APIRouter, HTTPException
from schemas.requests import ScanRequest, ScanResponse
from services.db_connector import connect_mysql
from scanners.compliance_runner import run_checks, summarize, create_scan_metadata
from config import DEFAULT_CONNECT_TIMEOUT_SEC

router = APIRouter(prefix="/v1", tags=["Compliance scans"])

@router.post("/scans", response_model=ScanResponse)
def run_scan(req: ScanRequest):
    if req.engine not in ("mysql", "mariadb"):
        raise HTTPException(status_code=400, detail="This MVP supports mysql/mariadb only (extend later).")

    # connect
    try:
        conn = connect_mysql(
            host=req.connection.host,
            port=req.connection.port,
            user=req.connection.user,
            password=req.connection.password,
            database=req.connection.database,
            connect_timeout=req.timeout_sec or DEFAULT_CONNECT_TIMEOUT_SEC
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Connection failed: {e}")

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
