from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.Factory.DatabaseManagementSystemFactory import DatabaseManagementSystemFactory
from schemas.requests import ConnectionIn
from scanners.compliance_runner import run_checks_stream
import config
import json
import traceback
from asyncio import TimeoutError, wait_for

router = APIRouter(prefix="/v1", tags=["Compliance scans"])

# Load engines configuration safely
try:
    with open(config.ENGINES_JSON_PATH, "r") as file:
        engines = json.load(file)
    print(f"⚙️ Loaded engines config: {engines}")
except Exception as e:
    print("❌ Failed to load engines config:", e)
    engines = {"engines": []}


@router.websocket("/scan-stream")
async def scan_stream(websocket: WebSocket):
    """
    WebSocket endpoint for real-time compliance scan streaming.

    Expected JSON payload structure from client:
    {
        "engine": "postgresql",
        "connection": {
            "host": "...",
            "port": 5432,
            "user": "...",
            "password": "...",
            "database": "..."
        },
        "checks": ["V1_SUPPORTED_VERSION", "D1_PII_DATA"],
        "args": {...}
    }
    """
    print("🟢 WebSocket connection attempt received")

    # Step 1: Accept connection
    await websocket.accept()
    print("✅ WebSocket connection accepted")

    try:
        # Step 2: Wait for payload (with timeout)
        try:
            req_data = await wait_for(websocket.receive_json(), timeout=10)
        except TimeoutError:
            print("⏰ Timeout waiting for client payload.")
            await websocket.send_json({"status": "error", "message": "Timeout: no payload received"})
            await websocket.close(code=4000)
            return

        print("📦 Received payload:", json.dumps(req_data, indent=2))

        # Step 3: Extract and validate payload
        engine = req_data.get("engine")
        connection = req_data.get("connection")
        checks = req_data.get("checks")
        args = req_data.get("args", None)

        if not engine:
            await websocket.send_json({"status": "error", "message": "Missing 'engine' in payload"})
            await websocket.close(code=4001)
            return

        if engine not in engines.get("engines", []):
            await websocket.send_json({"status": "error", "message": f"Unsupported engine: {engine}"})
            print(f"❌ Unsupported engine requested: {engine}")
            await websocket.close(code=4002)
            return

        # Step 4: Initialize database connection
        connection_obj = ConnectionIn(**connection)
        print(f"🔌 Connecting to DB using engine={engine}, host={connection_obj.host}")

        dbms: DatabaseManagementSystem = await DatabaseManagementSystemFactory().getDatabaseManagementSystem(
            engine=engine,
            connection=connection_obj,
            checks=checks
        )

        # Step 5: Run compliance checks and stream results
        print(f"🚀 Starting compliance scan for checks: {checks}")

        async for result in run_checks_stream(dbms, checks, args):
            result_dict = result.dict()
            print("📤 Sending result:", result_dict)
            await websocket.send_json(result_dict)

        # Step 6: Clean up
        print("🧹 Closing DB connection…")
        await dbms.close_connection()

        # Step 7: Send completion message
        await websocket.send_json({"status": "done"})
        print("✅ Scan completed successfully, closing WS")
        await websocket.close(code=1000)

    except WebSocketDisconnect as e:
        print(f"🔴 Client disconnected from WebSocket (code={e.code})")

    except Exception as e:
        print("💥 Exception in scan_stream:", str(e))
        traceback.print_exc()
        try:
            await websocket.send_json({"status": "error", "message": str(e)})
        except Exception as inner:
            print("⚠️ Failed to send error message:", inner)
        try:
            await websocket.close(code=1011)
        except Exception as close_err:
            print("⚠️ Error while closing WebSocket:", close_err)
