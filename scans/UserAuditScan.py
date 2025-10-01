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
            results = checker.analyze_role_table_grants(grants=usersPermissions["usersAccess"], admin_users=admin_users)
            results["users"] = usersPermissions["users"]

            if(results.get("summary").get("issues_found") > 0):
                return CheckResult(
                    check_id=self.check_id,
                    status="FAIL",
                    message="User privilege audit completed",
                    evidence= results,
                    article_refs=["Art. 25 Data protection by design and by default"],
                    severity="high"
                )
            else:
                return CheckResult(
                    check_id=self.check_id,
                    status="PASS",
                    message="User privilege audit completed",
                    evidence= results,
                    article_refs=["Art. 25 Data protection by design and by default"],
                    severity="high"
                )

        except Exception as e:
            print(e)
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Failed to perform users privileges audit check",
            )