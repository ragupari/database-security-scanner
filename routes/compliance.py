from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.Factory.DatabaseManagementSystemFactory import DatabaseManagementSystemFactory
from schemas.requests import ScanRequest, ConnectionIn, CheckResult
#from schemas.responses import CheckResult  # or appropriate import
from scanners.compliance_runner import run_checks_stream, summarize, create_scan_metadata
import config
import json

router = APIRouter(prefix="/v1", tags=["Compliance scans"])

with open(config.ENGINES_JSON_PATH, 'r') as file:
    engines = json.load(file)

@router.websocket("/scan-stream")
async def scan_stream(websocket: WebSocket):
    await websocket.accept()
    try:
        # Receive scan request JSON payload from client
        req_data = await websocket.receive_json()
        
        engine = req_data.get("engine")
        connection = req_data.get("connection")
        connection = ConnectionIn(**connection)
        checks = req_data.get("checks")
        args = req_data.get("args", None)
        
        if engine not in engines.get("engines", []):
            await websocket.send_json({"error": f"Unsupported engine: {engine}"})
            await websocket.close()
            return
        
        # Create dbms instance and connect
        dbms: DatabaseManagementSystem = await DatabaseManagementSystemFactory().getDatabaseManagementSystem(
            engine=engine, connection=connection, checks=checks
        )
        print("args:", args)
        # Stream results one by one immediately
        async for result in run_checks_stream(dbms, checks, args):
            await websocket.send_json(result.dict())
        
        await dbms.close_connection()
        
        # Send final done message and close connection
        await websocket.send_json({"status": "done"})
        await websocket.close()
        
    except WebSocketDisconnect:
        print("Client disconnected the WebSocket")
    except Exception as e:
        await websocket.send_json({"status": "error", "message": str(e)})
        await websocket.close()
