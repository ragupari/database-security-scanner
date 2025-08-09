from pydantic import BaseModel


class DBLoginRequest(BaseModel):
    db_url: str  # Example: postgresql://username:password@host:port/dbname

class DBSelectTableRequest(BaseModel):
    db_url: str # Example: postgresql://username:password@host:port/dbname
    table: str  # Example: users
    limit: int = 5 # specifies how many records to return

class DBLoginEnumeateRequest(BaseModel):
    host: str = "localhost" # e.g., "localhost" or IP address "192.168.1.5"
    port: int = 5432  # default postgres port
    database: str = "postgres"  # default database name