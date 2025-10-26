from typing import Any, Dict, Optional

from CustomExceptions import InvalidConfigError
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
                is_sudo_required = remote.get("is_sudo_required", None)
                if is_sudo_required != None:
                    is_sudo_required = str(is_sudo_required).strip().lower() == "true"

                if host and username and password and is_sudo_required != None:
                    result = dbmsConfigChecker.check_config(host, username, password, provided_paths=args.get("config_paths"), is_sudo_required=is_sudo_required)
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
                        message=f"host, username, password or is_sudo_required not given",
                        severity="N/A"
                    )
                
        except InvalidConfigError as e:
            print(f"Exception occured during scanning config files: {e}")
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Exception occured during scanning config files: {e} does not look like config file. content length {e.config_length}",
                severity="N/A"
            )

        except FileNotFoundError as e:
            print(f"Exception occured during scanning config files: {e}")
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Exception occured during scanning config files: {e}",
                severity="N/A"
            )

        except Exception as e:
            print(e)
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Exception occured during scanning config files {e}",
                severity="N/A",
            )
        