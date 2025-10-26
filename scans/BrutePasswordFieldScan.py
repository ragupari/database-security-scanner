from typing import Any, Dict, Optional
from classes.Agents.PasswordFieldScanAgent import PasswordFieldScanAgent
from classes.Factory.DatabasePasswordFieldCheckerFactory import DatabasePasswordFieldCheckerFactory
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.BaseClasses.BaseScan import BaseScan
from schemas.requests import CheckResult
from schemas.types import NotSecurePasswordField, NotSecureSaltField

class BrutePasswordFieldScan(BaseScan):
    check_id = "BRUTE_PASSWORD_FIELD_SCAN"
    
    async def run(self, dbms: DatabaseManagementSystem, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> CheckResult:
        try:
            mode = args.get("mode", "traditional")
            if mode == 'agent':
                return await PasswordFieldScanAgent().run_agent_scan(dbms=dbms, context=context, args=args)
            else:
                passwordFieldFinder = args.get("passwordFieldFinder", "brute")
                passwordChecker = args.get("passwordChecker", "brute")

                dbms_checker = DatabasePasswordFieldCheckerFactory.getPasswordFieledChecker(dbms=dbms, passwordFieldFinder=passwordFieldFinder , passwordChecker=passwordChecker)
                
                password_fileds = await dbms_checker.get_password_field()
                if not password_fileds:
                    return CheckResult(
                        check_id=self.check_id,
                        status="WARN",
                        message=f"Could not find password fields",
                        evidence={},
                        article_refs=["Art. 35 GDPR Data protection impact assessment"], # update act
                        severity="N/A", # update severity
                    )
                
                notsecure_passwordFields : list[NotSecurePasswordField] = await dbms_checker.is_password_hashed()
                saltFields : list[NotSecureSaltField] = await dbms_checker.is_password_salted()
                
                if notsecure_passwordFields:
                    return CheckResult(
                        check_id=self.check_id,
                        status="FAIL",
                        message=f"Found some issues in storing passwords",
                        evidence={
                                "Not encrypted Password Fields": notsecure_passwordFields,
                                "Not salted Password Fields" : saltFields
                            },
                        article_refs=["Art. 35 GDPR Data protection impact assessment"], # update act
                        severity="high", # update severity
                    )
                else:
                    return CheckResult(
                        check_id=self.check_id,
                        status="PASS",
                        message=f"Scanning password fields complete",
                        evidence={"Password Fields": "No unencrypted password field found"},
                        article_refs=["Art. 35 GDPR Data protection impact assessment"], # update act
                        severity="high", # update severity
                    )

        except ValueError as e:
            print(f"Configuration error: {e}")
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Error Occured while checking password columns: {e}",
            )
        
        except NotImplementedError as e:
            print(f"Feature not implemented: {e}")
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Error Occured while checking password columns: {e}",
            )
        
        except Exception as e:
            print(f"Unexpected error: {type(e).__name__}: {e}")
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Error Occured while checking password columns: {e}",
            )
        