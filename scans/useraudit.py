from typing import Dict, Any, Optional
from classes.BaseClasses.BaseScan import BaseScan
from schemas.requests import CheckResult

class UserAuditTest(BaseScan):
    def __init__(self):
        self.check_id = "USER_AUDIT_001"
        self.expected_privileges = {
            "db_admin": {"SELECT", "INSERT", "UPDATE", "DELETE"},
            "hr_role": {"SELECT", "INSERT", "UPDATE"},
            "finance_role": {"SELECT"},
            "intern_role": {"SELECT"}
        }

    async def run(self, conn, context: Dict[str, Any], args: Optional[Dict[str, Any]] = None) -> CheckResult:
        """
        Run user privilege audit check
        """
        try:
            # Query actual privileges based on engine type
            engine = context.get("engine", "mysql").lower()
            if engine == "mysql":
                query = """
                SELECT 
                    grantee AS user,
                    privilege_type AS privilege,
                    table_schema AS db,
                    '*' AS object
                FROM information_schema.SCHEMA_PRIVILEGES
                WHERE table_schema = %s

                UNION ALL

                SELECT 
                    grantee AS user,
                    privilege_type AS privilege,
                    table_schema AS db,
                    table_name AS object
                FROM information_schema.TABLE_PRIVILEGES
                WHERE table_schema = %s

                ORDER BY user, object, privilege;
                """
            else:
                # PostgreSQL query
                query = """
                SELECT 
                    grantee AS user,
                    privilege_type AS privilege,
                    table_schema AS db,
                    table_name AS object
                FROM information_schema.role_table_grants
                WHERE table_schema = $1
                ORDER BY user, object, privilege;
                """

            # Execute query and fetch results
            results = await conn.fetch(query, [context.get("database"), context.get("database")])

            # Build actual privileges dict {user: set(privileges)}
            actual_privileges = {}
            findings = []
            
            for row in results:
                user = row['user'].strip("'").split("@")[0]  # clean `'bob'@'localhost'`
                actual_privileges.setdefault(user, set()).add(row['privilege'])

            # Compare with expected and build findings
            status = "PASS"
            for role, expected in self.expected_privileges.items():
                actual = actual_privileges.get(role, set())
                missing = expected - actual
                extra = actual - expected

                finding = {
                    "role": role,
                    "expected": list(expected),
                    "actual": list(actual),
                    "missing": list(missing),
                    "extra": list(extra),
                    "status": "FAIL" if missing or extra else "PASS"
                }
                findings.append(finding)
                
                if missing or extra:
                    status = "FAIL"

            return CheckResult(
                check_id=self.check_id,
                status=status,
                message="User privilege audit completed",
                evidence={
                    "findings": findings,
                    "total_roles_checked": len(self.expected_privileges),
                    "roles_with_issues": len([f for f in findings if f["status"] == "FAIL"])
                },
                article_refs=["Art32"],
                severity="high" if status == "FAIL" else "low"
            )

        except Exception as e:
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Failed to perform user audit: {str(e)}",
                evidence={},
                article_refs=["Art32"],
                severity="high"
            )