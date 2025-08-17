from pydantic import BaseModel


class DBLoginRequest(BaseModel):
    db_url: str  # Example: postgresql://username:password@host:port/dbname

class DBSelectTableRequest(BaseModel):
    db_url: str # Example: postgresql://username:password@host:port/dbname
    table: str  # Example: users
    limit: int = 5 # specifies how many records to return

class DBLoginEnumeateRequest(BaseModel):
    host: str = "localhost" # e.g., "localhost" or IP address "192.168.1.5"
    port: int = 5433  # postgres port
    database: str = "postgres"  # default database name
class DBScanRequest(BaseModel):
    dbms_name: str = "postgres" # e.g., "localhost" or IP address "192.168.1.5"
    user: str = "vulnuser"
    password: str = "12345"
    host: str = "localhost" # e.g., "localhost" or IP address "192.168.1.5"
    port: int = 5433  # postgres port
    database: str = "vuln_db"  # database name