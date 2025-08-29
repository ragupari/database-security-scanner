from fastapi import FastAPI
from classes.ConfigCheckers.postgres_config_checker import PostgresConfigChecker
from routes.compliance import router as compliance_router
from routes.testRoutes import router as test_router
from routes.offensive_routes import router as offensive_router

from classes.BaseClasses.database_checker import DatabaseChecker
from classes.ConcreteDBMSs.postgresSQL_databaseManagement_system import (
    PostgresSQLDatabaseManagementSystem,
)
from classes.Strategies.password_attribute_find_strategy import (
    BrutePasswordAttributeFindStrategy,
)
from classes.Strategies.password_check_strategy import BrutePasswordCheckStrategy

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


# Sample GET endpoint
@app.get("/")
def read_root():
    return {"message": "Hello, FastAPI!"}

# mount routes
app.include_router(compliance_router)
app.include_router(offensive_router)
app.include_router(test_router)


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
