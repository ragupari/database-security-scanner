from typing import Dict, Any, Optional
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from schemas.requests import CheckResult

class BaseScan:
    check_id: str = "BASE"

    async def run(self, dbms: DatabaseManagementSystem, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> CheckResult:
        raise NotImplementedError
