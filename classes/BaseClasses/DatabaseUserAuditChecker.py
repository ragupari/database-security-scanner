
class DatabaseUserAuditChecker():
    """
    Base class for performing security audits on database users, roles, and privileges
    across different database engines (e.g., PostgreSQL, MySQL, etc.).

    This class defines a standardized interface that all database-specific
    audit checkers should follow. It focuses on analyzing user permission
    structures returned by the corresponding database collector function
    (`get_user_permissions()`), and identifying abnormal or excessive privileges.

    Subclasses such as `PostgresUserAuditChecker` or `MySQLUserAuditChecker`
    should override the `analyze_role_table_grants()` method to implement
    engine-specific logic while preserving the output format.

    ---
    Expected Workflow:
    1. A collector function (e.g., `get_user_permissions()`) retrieves permission data
       directly from the target database and returns it as a structured dictionary.
    2. This analyzer consumes that dictionary, compares it against baseline or
       configured admin users, and flags misconfigurations or privilege escalations.
    3. The result is a consistent, JSON-serializable report used by higher-level
       analyzers or CLI commands.

    ---
    Expected Input (`collector_results`):
        A dictionary containing privilege data (structure may vary by engine):
        - For PostgreSQL:
            {
                "roles": [...],
                "role_memberships": [...],
                "table_security": [...],
                ...
            }
        - For MySQL:
            {
                "users": [...],
                "usersAccess": [...],
                ...
            }

    ---
    Expected Output (Return Value):
        {
            "errors": { "<key>": "<error string>", ... },
            "findings": [
                {
                    "type": "<finding_code>",
                    "severity": "<critical|high|medium|low>",
                    "object": "<affected entity>",
                    "detail": "<description of finding>"
                },
                ...
            ],
            "summary": {
                "total": <int>,
                "by_severity": {
                    "critical": <int>,
                    "high": <int>,
                    "medium": <int>,
                    "low": <int>
                }
            }
        }

    ---
    Methods to Implement in Subclasses:
        def analyze_role_table_grants(
            self,
            collector_results: dict,
            admin_users: list[str]
        ) -> dict:
            Perform privilege and role-based audit checks and
            return a structured findings dictionary.
    """
    def analyze_role_table_grants(self, collector_results: dict, admin_users: list[str]) -> dict:
        raise NotImplementedError()