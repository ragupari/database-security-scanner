from typing import Dict, Any
from schemas.requests import CheckResult

class BaseTest:
    check_id: str = "BASE"

    def run(self, conn, context: Dict[str, Any]) -> CheckResult:
        raise NotImplementedError
