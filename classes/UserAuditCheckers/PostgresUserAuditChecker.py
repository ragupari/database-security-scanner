from collections import defaultdict
from classes.BaseClasses.DatabaseUserAuditChecker import DatabaseUserAuditChecker

ALL_PRIVILEGES = {"INSERT", "SELECT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}

class PostgresUserAuditChecker(DatabaseUserAuditChecker):
    def analyze_role_table_grants(self, grants: dict, admin_users: list) -> dict:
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