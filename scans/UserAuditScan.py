from typing import Dict, Any, Optional
from classes.BaseClasses.BaseScan import BaseScan
from schemas.requests import CheckResult
from collections import defaultdict

ALL_PRIVILEGES = {"INSERT", "SELECT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}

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

            
            results = self.analyze_role_table_grants(grants=usersPermissions["usersAccess"], admin_users=admin_users)
            results["users"] = usersPermissions["users"]

            if(results.get("summary").get("issues_found") > 0):
                return CheckResult(
                    check_id=self.check_id,
                    status="FAIL",
                    message="User privilege audit completed",
                    evidence= results,
                    article_refs=["Art32"],
                    severity="high"
                )
            else:
                return CheckResult(
                    check_id=self.check_id,
                    status="PASS",
                    message="User privilege audit completed",
                    evidence= results,
                    article_refs=["Art32"],
                    severity="high"
                )

        except Exception as e:
            print(e)
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Failed to perform users privileges audit check",
            )


    def analyze_role_table_grants(self, grants: dict, admin_users: list):
        full_control_users = defaultdict(lambda: {"tables": set(), "privileges": set()})
        potential_issues = []

        for g in grants:
            grantee = g["grantee"]
            table = g["table_name"]
            privilege = g["privilege_type"]
            is_grantable = g["is_grantable"]

            # Collect privileges per grantee
            full_control_users[grantee]["tables"].add(table)
            full_control_users[grantee]["privileges"].add(privilege)

            # Check for potential issues (skip admins)
            if grantee not in admin_users:
                if privilege in {"DELETE", "TRUNCATE"}:
                    potential_issues.append({
                        "grantee": grantee,
                        "table": table,
                        "privilege": privilege,
                        "reason": f"Non-admin has destructive privilege {privilege}"
                    })
                if is_grantable == "YES":
                    potential_issues.append({
                        "grantee": grantee,
                        "table": table,
                        "privilege": privilege,
                        "reason": f"Privilege {privilege} is grantable (escalation risk)"
                    })

        # Detect full control users
        full_control_report = []
        for grantee, data in full_control_users.items():
            if admin_users.count(grantee) > 0:
                continue
            for table in data["tables"]:
                # Check if user has ALL_PRIVILEGES on this table
                table_privs = {g["privilege_type"] for g in grants if g["grantee"] == grantee and g["table_name"] == table}
                if ALL_PRIVILEGES.issubset(table_privs):
                    full_control_report.append({
                        "grantee": grantee,
                        "tables": [table],
                        "privileges": ["ALL (" + ", ".join(sorted(table_privs)) + ")"]
                    })

        return {
            "admins": list(admin_users),
            "full_control_users": full_control_report,
            "potential_issues": potential_issues,
            "summary": {
                "admin_count": len(admin_users),
                "full_control_count": len(full_control_report),
                "issues_found": len(potential_issues)
            }
        }