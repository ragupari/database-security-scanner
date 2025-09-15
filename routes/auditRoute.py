from fastapi import APIRouter, HTTPException
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.Factory.DatabaseManagementSystemFactory import DatabaseManagementSystemFactory
from schemas.requests import ScanRequest, UserAuditResponse
import config
import json

router = APIRouter(prefix="/v1", tags=["User Audit"])

with open(config.ENGINES_JSON_PATH, 'r') as file:
    engines = json.load(file)

@router.post("/user-audit", response_model=UserAuditResponse)
async def run_user_audit_scan(req: ScanRequest):
    if req.engine not in engines.get("engines", []):
        raise HTTPException(
            status_code=400, 
            detail=f"This scanner supports only the following engines: {', '.join(engines.get('engines', []))}"
        )

    try:
        dbms: DatabaseManagementSystem = await DatabaseManagementSystemFactory().getDatabaseManagementSystem(
            engine=req.engine,
            connection=req.connection,
            checks=req.checks
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Connection failed: {str(e)}")

    try:
        # Replace the run_user_audit call with run_scan
        audit_results = await dbms.run_scan("USER_AUDIT_001", context={
            "engine": req.engine,
            "database": req.connection.database
        })
        
        return {
            "status": "success",
            "engine": req.engine,
            "target": f"{req.connection.host}:{req.connection.port}/{req.connection.database or ''}",
            "results": audit_results
        }
    finally:
        await dbms.close_connection()