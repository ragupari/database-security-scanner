from typing import Any, Dict, Optional

from classes.Agents.ConfigScanAgent import ConfigScanAgent
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.Factory.ConfigCheckerFactory import ConfigCheckerFactory
from classes.BaseClasses.BaseScan import BaseScan
from schemas.requests import CheckResult


class ConfigFilesScan(BaseScan):
    check_id = "CONFIG_FILES_SCAN"
    
    async def run(self, dbms: DatabaseManagementSystem, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> CheckResult:
        try:
            mode = args.get("mode", "traditional")
            if mode == 'agent':
                return await ConfigScanAgent().run_agent_scan(dbms=dbms, context=context, args=args)
            else:
                dbmsConfigChecker = ConfigCheckerFactory().get_config_checker(dbms=dbms)
                remote = args.get("remote")
                if(not args or not remote):
                    return CheckResult(
                        check_id=self.check_id,
                        status="ERROR",
                        message=f"remote server credentials not given",
                        severity="unknown"
                    )

                host = remote.get("host")
                username = remote.get("username")
                password = remote.get("password")

                if host and username and password:
                    result = dbmsConfigChecker.check_config(host, username, password, provided_paths=args.get("config_paths"))
                    if len(result) == 0:
                        return CheckResult(
                            check_id=self.check_id,
                            status="PASS",
                            message=f"Scanned Config files",
                            severity="N\A"
                        )
                    else:
                        return CheckResult(
                            check_id=self.check_id,
                            status="FAIL",
                            message=f"Scanned Config files",
                            evidence={"Configs": result},
                            article_refs=["Art. 32(1) Security of processing"], # update act
                            severity="high", # update severity
                        )
                else:
                    return CheckResult(
                        check_id=self.check_id,
                        status="ERROR",
                        message=f"host, username or password not given",
                        severity="unknown"
                    )

        except FileNotFoundError as e:
            print(f"Exception occured during scanning config files: {e}")
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Exception occured during scanning config files: {e}",
            )

        except Exception as e:
            print(e)
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Exception occured during scanning config files {e}",
                severity="unknown", # update severity
            )
        