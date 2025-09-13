from fastapi import APIRouter, HTTPException
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.Factory.DatabaseManagementSystemFactory import DatabaseManagementSystemFactory
from schemas.requests import ScanRequest, ScanResponse
from scanners.compliance_runner import run_checks, summarize, create_scan_metadata
import config
import json


router = APIRouter(prefix="/v1", tags=["Compliance scans"])

with open(config.ENGINES_JSON_PATH, 'r') as file:
    engines = json.load(file)

@router.post("/scans", response_model=ScanResponse)
async def run_scan(req: ScanRequest):
    if req.engine not in engines.get("engines", []):
        raise HTTPException(status_code=400, detail="This scanner supports only the following engines: {}".format(", ".join(engines.get("engines", []))))

    try:
        dbms : DatabaseManagementSystem = await DatabaseManagementSystemFactory().getDatabaseManagementSystem(engine=req.engine, connection=req.connection, checks=req.checks)

    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Connection failed: {str(e)}")
    try:
        results = await run_checks(dbms, req.checks, req.args)
    finally:
        await dbms.close_connection()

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
