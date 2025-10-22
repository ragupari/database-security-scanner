from classes.BaseClasses.DatabaseUserAuditChecker import DatabaseUserAuditChecker

class MySQLUserAuditChecker(DatabaseUserAuditChecker):
    def analyze_role_table_grants(self, collector_results: dict, admin_users: list[str]) -> dict:
        """
        Analyze MySQL user privileges and detect abnormalities.

        Returns:
            {
                "errors": {},
                "findings": [],
                "summary": { "total": int, "by_severity": {...} }
            }
        """
        findings = []
        errors = {}

        try:
            users = collector_results.get("users", [])
            users_access = collector_results.get("usersAccess", [])

            # Normalize admin usernames (strip @host if given)
            normalized_admins = {a.split("@")[0].lower() for a in admin_users}

            for u in users_access:
                user = u.get("user", "")
                grant = u.get("grant", "")

                # Extract username part before @ (e.g. "root@localhost" -> "root")
                username_only = user.split("@")[0].strip("`").lower()

                # Skip admin users (compare normalized)
                if username_only in normalized_admins:
                    continue

                grant_upper = grant.upper()

                # --- Analysis Rules ---
                if "ALL PRIVILEGES" in grant_upper:
                    findings.append({
                        "type": "mysql_excessive_privilege",
                        "severity": "high",
                        "object": user,
                        "detail": f"{user} has ALL PRIVILEGES"
                    })

                if "WITH GRANT OPTION" in grant_upper:
                    findings.append({
                        "type": "mysql_grant_option",
                        "severity": "medium",
                        "object": user,
                        "detail": f"{user} can grant privileges to others"
                    })

                if "ON *.*" in grant_upper and username_only not in normalized_admins:
                    findings.append({
                        "type": "mysql_global_privilege",
                        "severity": "critical",
                        "object": user,
                        "detail": f"{user} has global privileges (ON *.*)"
                    })

        except Exception as e:
            errors["user_permission_error"] = str(e)

        # --- Summary ---
        by_severity = {}
        for f in findings:
            s = f["severity"]
            by_severity[s] = by_severity.get(s, 0) + 1

        summary = {
            "total": len(findings),
            "by_severity": by_severity
        }

        return {
            "errors": errors,
            "findings": findings,
            "summary": summary
        }