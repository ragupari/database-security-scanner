from fastapi import FastAPI
from fastapi.responses import JSONResponse
import json
from classes.ConcreteDBMSs.MySQLDatabaseManagementSystem import MySQLDatabaseManagementSystem
from classes.ConfigCheckers.PostgresConfigChecker import PostgresConfigChecker
from routes.compliance import router as compliance_router
from routes.testRoutes import router as test_router
from routes.offensive_routes import router as offensive_router
from routes.wsRoutes import router as ws_router
from fastapi.middleware.cors import CORSMiddleware
from classes.BaseClasses.DatabasePasswordFieldChecker import DatabasePasswordFieldChecker
from classes.ConcreteDBMSs.PostgresSQLDatabaseManagementSystem import (
    PostgresSQLDatabaseManagementSystem,
)
from classes.Strategies.PasswordAttributeFindStrategy import (
    BrutePasswordAttributeFindStrategy,
)
from classes.Strategies.PasswordCheckStrategy import BrutePasswordCheckStrategy

# request models
from schemas.requests import (
    DBConfigScanRequest,
    DBScanRequest
)

# Response models
from schemas.responses import ConfigScanSuccessResponse, PasswordScanSuccessResponse
from docs.responses import db_password_scan_responses, db_config_scan_responses
from schemas.types import NotSecurePasswordField

# Create FastAPI instance
app = FastAPI(
    title="Database Security Scanner",
    description="",
    version="1.0.0",
)

origins = [
    "http://localhost:3000",  # React app origin
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,   # Allow React frontend origin here
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Sample GET endpoint
@app.get("/")
def read_root():
    return {"message": "Hello, FastAPI!"}

# mount routes
app.include_router(compliance_router)
app.include_router(offensive_router)
app.include_router(test_router)
# app.include_router(ws_router)
from fastapi import WebSocket, WebSocketDisconnect
@app.websocket("/test")
async def websocket_test(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            data = await websocket.receive_text()
            # Just echo back the received message
            await websocket.send_text(f"Message received: {data}")
    except WebSocketDisconnect:
        print("Client disconnected from websocket test")
# To load all tests and details to client

@app.get('/get-tests')
def get_json_data():
    # Read the JSON file
    with open('./resources/tests.json', 'r') as file:
        data = json.load(file)
    
    # Return JSON response to client
    return JSONResponse(content=data)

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

        dbms_checker = DatabasePasswordFieldChecker(
            dbms=postgreSQLDBMS,
            findPasswordField=BrutePasswordAttributeFindStrategy,
            passwordCheck=BrutePasswordCheckStrategy,
        )
        await dbms_checker.get_password_field()
        isHashed : list[NotSecurePasswordField] = await dbms_checker.is_password_hashed()

        return {"status": "success", "not_secure_password_columns": isHashed if isHashed else []}
    
    except Exception as e:
        print(e)

@app.post("/db-scan-config-files", response_model=ConfigScanSuccessResponse, responses=db_config_scan_responses)
async def db_scan_config_files(request: DBConfigScanRequest):
    try:
        postgreSQLDBMS = PostgresSQLDatabaseManagementSystem()

        dbms_checker = PostgresConfigChecker(
            dbms=postgreSQLDBMS,
        )
        result = dbms_checker.check_config(provided_paths=request.config_paths)
        return {"status": "success", "result": result if result else {"empty" : False}}
    
    except Exception as e:
        print(e)
        return {"status": "failed", "result": {"empty" : False}}
    
@app.get("/db-connection-status")
async def db_connection_status(
    user: str,
    password: str,
    host: str,
    port: int,
    database: str,
    engine: str
):
    try:
        if engine.lower() == "postgresql":
            postgreSQLDBMS = PostgresSQLDatabaseManagementSystem()
            # Attempt connection
            await postgreSQLDBMS.connect_with_password(
                user=user,
                password=password,
                host=host,
                port=port,
                database=database,
            )
            # Optionally run a lightweight check query here to confirm connection
            await postgreSQLDBMS.get_tables()  # simple operation to check connection
            
            return {"status": "connected"}
        
        elif engine.lower() == "mysql":
            dbms = MySQLDatabaseManagementSystem()
            # Attempt connection
            await dbms.connect_with_password(
                user=user,
                password=password,
                host=host,
                port=port,
                database=database,
            )
            # Optionally run a lightweight check query here to confirm connection
            await dbms.get_tables()  # simple operation to check connection
            return {"status": "connected"}
    except Exception as e:
        # Log or handle the exception as needed
        print(e)
        return {"status": "disconnected", "error": str(e)}

