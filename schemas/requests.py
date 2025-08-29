from pydantic import BaseModel
from typing import Dict, Any, List, Optional


class DBLoginRequest(BaseModel):
    db_url: str  # Example: postgresql://username:password@host:port/dbname


class DBSelectTableRequest(BaseModel):
    db_url: str  # Example: postgresql://username:password@host:port/dbname
    table: str  # Example: users
    limit: int = 5  # specifies how many records to return


class DBLoginEnumeateRequest(BaseModel):
    host: str = "localhost"  # e.g., "localhost" or IP address "192.168.1.5"
    port: int = 5433  # postgres port
    database: str = "postgres"  # default database name


class DBScanRequest(BaseModel):
    dbms_name: str = "postgres"  # e.g. "postgres" "mysql"
    user: str = "vulnuser"
    password: str = "12345"
    host: str = "localhost"  # e.g., "localhost" or IP address "192.168.1.5"
    port: int = 5433  # postgres port
    database: str = "vuln_db"  # database name


class DBConfigScanRequest(BaseModel):
    dbms_name: str = "postgres"  # e.g.  "postgres" "mysql"
    config_paths: Optional[List[str]]  # e.g. <path_to_config>/pg_hba.conf


class CheckResult(BaseModel):
    check_id: str
    status: str  # PASS | WARN | FAIL | ERROR
    message: str
    evidence: Dict[str, Any] = {}
    article_refs: List[str] = []
    severity: str = "medium"  # low | medium | high | critical | unknown


class ScanResponse(BaseModel):
    scan_id: str
    engine: str
    target: str
    started_at: str
    duration_ms: int
    summary: Dict[str, int]
    results: List[CheckResult]


class ConnectionIn(BaseModel):
    host: str
    port: int
    user: str
    password: str
    database: Optional[str] = None


class ScanRequest(BaseModel):
    engine: str  # "mysql" | "mariadb" (for this MVP)
    connection: ConnectionIn
    checks: Optional[List[str]] = None
    timeout_sec: Optional[int] = None
    args: Optional[Dict[str, Any]] = None
