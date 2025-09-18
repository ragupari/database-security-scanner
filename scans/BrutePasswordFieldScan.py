from typing import Any, Dict, Optional
from classes.BaseClasses.DatabasePasswordFieldChecker import DatabasePasswordFieldChecker
from classes.Strategies.PasswordCheckStrategy import BrutePasswordCheckStrategy, PasswordCheckStrategy
from classes.Strategies.PasswordAttributeFindStrategy import BrutePasswordAttributeFindStrategy, PasswordAttributeFindStrategy
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.BaseClasses.BaseScan import BaseScan
from schemas.requests import CheckResult
from schemas.types import NotSecurePasswordField

class BrutePasswordFieldScan(BaseScan):
    check_id = "BRUTE_PASSWORD_FIELD_SCAN"
    
    async def run(self, dbms: DatabaseManagementSystem, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> CheckResult:
        try:
            dbms_checker = DatabasePasswordFieldChecker(
                dbms=dbms,
                findPasswordField=BrutePasswordAttributeFindStrategy,
                passwordCheck=BrutePasswordCheckStrategy,
            )
            await dbms_checker.get_password_field()
            passwordFields : list[NotSecurePasswordField] = await dbms_checker.is_password_hashed()
            if(len(passwordFields) > 0):
                return CheckResult(
                    check_id=self.check_id,
                    status="FAIL",
                    message=f"Found some not hashed password fields",
                    evidence={"Password_Fields": passwordFields},
                    article_refs=["Art. 35 GDPR Data protection impact assessment"], # update act
                    severity="high", # update severity
                )
            else:
                return CheckResult(
                    check_id=self.check_id,
                    status="PASS",
                    message=f"Scanning password fields complete",
                    evidence={"Password_Fields": passwordFields},
                    article_refs=["Art. 35 GDPR Data protection impact assessment"], # update act
                    severity="high", # update severity
                )
        except Exception as e:
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Error Occured while checking password columns",
                evidence={"Password_Fields": ""},
                article_refs=["Art. 35 GDPR Data protection impact assessment"],  # update act
                severity="high", # update severity
            )
        