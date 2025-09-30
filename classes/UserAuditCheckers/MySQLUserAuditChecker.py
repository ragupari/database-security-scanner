from collections import defaultdict
from classes.BaseClasses.DatabaseUserAuditChecker import DatabaseUserAuditChecker
import re

ALL_PRIVILEGES = {
    "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE",
    "REFERENCES", "TRIGGER", "CREATE", "DROP", "ALTER", "INDEX"
}

def parse_mysql_grant(grant_str: str) -> dict:
    """
    Parse a MySQL GRANT statement into structured info.
    Example input:
      "GRANT SELECT, INSERT ON `mydb`.`users` TO `appuser`@`%`"
    """
    match = re.match(r"GRANT (.+) ON (.+) TO (.+)", grant_str, re.IGNORECASE)
    if not match:
        return {"privileges": set(), "scope": None}

    privileges_part, scope, _ = match.groups()
    privileges = {p.strip().upper() for p in privileges_part.split(",")}

    # Handle special ALL PRIVILEGES
    if "ALL PRIVILEGES" in privileges or "ALL" in privileges:
        privileges = ALL_PRIVILEGES.copy()

    return {
        "privileges": privileges,
        "scope": scope.strip("`")
    }

class MySQLUserAuditChecker(DatabaseUserAuditChecker):
    def analyze_role_table_grants(self, grants: list[dict], admin_users: list[str]) -> dict:
        full_control_users = defaultdict(lambda: {"scopes": set(), "privileges": set()})
        potential_issues = []

        for g in grants:
            user = g["user"]
            grant_str = g["grant"]

            parsed = parse_mysql_grant(grant_str)
            privileges = parsed["privileges"]
            scope = parsed["scope"]

            full_control_users[user]["scopes"].add(scope)
            full_control_users[user]["privileges"].update(privileges)

            # Check for potential issues (skip admins)
            if user not in admin_users:
                for priv in privileges:
                    if priv in {"DELETE", "DROP", "TRUNCATE"}:
                        potential_issues.append({
                            "user": user,
                            "scope": scope,
                            "privilege": priv,
                            "reason": f"Non-admin has destructive privilege {priv}"
                        })
                # MySQL grants don’t have is_grantable in the same way as Postgres,
                # but if grant_str contains "WITH GRANT OPTION", we flag it
                if "WITH GRANT OPTION" in grant_str.upper():
                    potential_issues.append({
                        "user": user,
                        "scope": scope,
                        "privileges": list(privileges),
                        "reason": "Privilege is grantable (escalation risk)"
                    })

        # Detect full control users
        full_control_report = []
        for user, data in full_control_users.items():
            if user in admin_users:
                continue
            for scope in data["scopes"]:
                user_privs = {
                    p for g in grants
                    if g["user"] == user and scope in g["grant"]
                    for p in parse_mysql_grant(g["grant"])["privileges"]
                }
                if ALL_PRIVILEGES.issubset(user_privs):
                    full_control_report.append({
                        "user": user,
                        "scopes": [scope],
                        "privileges": ["ALL (" + ", ".join(sorted(user_privs)) + ")"]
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