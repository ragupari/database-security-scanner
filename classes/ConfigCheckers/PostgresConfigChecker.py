import re
from typing import Optional
from classes.BaseClasses.DatabaseConfigChecker import DatabaseConfigChecker
from classes.ConcreteDBMSs.PostgresSQLDatabaseManagementSystem import PostgresSQLDatabaseManagementSystem


class PostgresConfigChecker(DatabaseConfigChecker):
    def __init__(self, dbms: PostgresSQLDatabaseManagementSystem):
        self.dbms = dbms
        # Rules for postgresql.conf
        self.rules_postgresql_conf = {
            "password_encryption": [("md5", "weak_password_encryption")],
            "ssl": [("off", "ssl_disabled")],
        }

        # Rules for pg_hba.conf
        self.rules_pg_hba_conf = {
            "method": [("trust", "hba_trust_authentication")],
        }

    def check_config(self, provided_paths: Optional[list[str]] = None ) -> dict[str, bool]:
        findings: dict[str, bool] = {}
        config_files = self.dbms.get_config_files(provided_paths=provided_paths)

        for path, config in config_files.items():
            if path.endswith("postgresql.conf"):
                self._check_postgresql_conf(config, findings)
            elif path.endswith("pg_hba.conf"):
                self._check_pg_hba_conf(config, findings)

        return findings

    def _check_postgresql_conf(self, config: str, findings: dict[str, bool]):
        lines = [
            line.strip().lower()
            for line in config.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        for line in lines:
            if "=" not in line:
                continue
            setting, value = [part.strip() for part in line.split("=", 1)]
            if setting in self.rules_postgresql_conf:
                for bad_value, finding_key in self.rules_postgresql_conf[setting]:
                    if value == bad_value:
                        findings[finding_key] = True

    def _check_pg_hba_conf(self, config: str, findings: dict[str, bool]):
        lines = []
        for raw_line in config.splitlines():
            raw_line = raw_line.strip()
            # Skip comments and empty lines
            if not raw_line or raw_line.startswith("#"):
                continue

            # Normalize whitespace: split on any whitespace (spaces/tabs), keep non-empty
            parts = re.split(r"\s+", raw_line)

            # Append as structured row (list of tokens)
            lines.append([p.lower() for p in parts])

        print(lines)
        # Example check: iterate through parsed tokens
        for row in lines:
            if len(row) > 0:
                key_words = ("trust", "password") 
                for word in key_words:
                    if word in row:
                        findings["weak_auth_method"] = True

            # if len(row) >= 5:
            #     conn_type, database, user, address, method = row[:5]
            #     # Do checks here (md5/scram-sha-256 etc.)
            #     if method in ("trust", "password"):  
            #         findings["weak_auth_method"] = True

        return findings
