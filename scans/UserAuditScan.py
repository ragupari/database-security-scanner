from typing import Dict, Any, Optional
from classes.BaseClasses.BaseScan import BaseScan

from classes.Factory.UserAuditCheckerFactory import UserAuditCheckerFactory
from schemas.requests import CheckResult
class UserAuditScan(BaseScan):
    check_id = "USER_AUDIT_001"
    async def run(self, dbms, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> CheckResult:
        usersPermissions = await dbms.get_user_permissions()
        """
        Run users privileges check
        """
        try:
            usersPermissions = await dbms.get_user_permissions()
        
            admin_users = None
            if args:
                admin_users = args.get("admin_users")
            if admin_users == None:
                admin_users = []

            checker = UserAuditCheckerFactory().get_user_audit_checker(dbms=dbms)
            results = checker.analyze_role_table_grants(usersPermissions, admin_users)

            by_severity = results.get("summary").get("by_severity")
            
            if by_severity:
                critical = by_severity.get("critical", 0)
                high = by_severity.get("high", 0)
                medium = by_severity.get("medium", 0)
            else:
                return CheckResult(
                    check_id=self.check_id,
                    status="PASS",
                    message="User privilege audit completed",
                    evidence= results,
                    article_refs=["Art. 25 Data protection by design and by default"],
                    severity="N/A"
                )

            if(critical > 0):
                return CheckResult(
                    check_id=self.check_id,
                    status="FAIL",
                    message="User privilege audit completed",
                    evidence= results,
                    article_refs=["Art. 25 Data protection by design and by default"],
                    severity="critical"
                )
            
            if(high > 0):
                return CheckResult(
                    check_id=self.check_id,
                    status="FAIL",
                    message="User privilege audit completed",
                    evidence= results,
                    article_refs=["Art. 25 Data protection by design and by default"],
                    severity="high"
                )

            if(medium > 0):
                return CheckResult(
                    check_id=self.check_id,
                    status="WARN",
                    message="User privilege audit completed",
                    evidence= results,
                    article_refs=["Art. 25 Data protection by design and by default"],
                    severity="medium"
                )

        except Exception as e:
            print(e)
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Failed to perform users privileges audit check",
            )