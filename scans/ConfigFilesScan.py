from typing import Any, Dict, Optional

from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.Factory.ConfigCheckerFactory import ConfigCheckerFactory
from classes.BaseClasses.BaseScan import BaseScan
from schemas.requests import CheckResult


class ConfigFilesScan(BaseScan):
    check_id = "CONFIG_FILES_SCAN"
    
    async def run(self, dbms: DatabaseManagementSystem, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> CheckResult:
        try:
            dbmsConfigChecker = ConfigCheckerFactory().get_config_checker(dbms=dbms)
            if(not args or not args.get("config_paths")):
                return CheckResult(
                    check_id=self.check_id,
                    status="FAIL",
                    message=f"config_paths not given",
                    severity="unknown"
                )
            result = dbmsConfigChecker.check_config(provided_paths=args.get("config_paths"))

            return CheckResult(
                check_id=self.check_id,
                status="PASS",
                message=f"Scanned Config files",
                evidence={"Configs": result},
                article_refs=["Art32"], # update act
                severity="high", # update severity
            )

        except Exception as e:
            print(e)
            return CheckResult(
                check_id=self.check_id,
                status="FAIL",
                message=f"Exception occured during scanning config files",
                severity="unknown", # update severity
            )
        