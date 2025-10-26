import re
from typing import Optional
from CustomExceptions import InvalidConfigError
from classes.BaseClasses.DatabaseConfigChecker import DatabaseConfigChecker
from classes.ConcreteDBMSs.PostgresSQLDatabaseManagementSystem import PostgresSQLDatabaseManagementSystem


class PostgresConfigChecker(DatabaseConfigChecker):
    def __init__(self, dbms: PostgresSQLDatabaseManagementSystem):
        self.dbms = dbms
        # Rules for postgresql.conf
        self.rules_postgresql_conf = {
            "password_encryption": [("md5", "weak_password_encryption"), ("md4", "very_weak_password_encryption")],
            "ssl": [("off", "ssl_disabled")],
            "ssl_prefer_server_ciphers": [
                ("off", "weak_ssl_cipher_preference"),   # server should enforce stronger ciphers
            ],
        }

        # Rules for pg_hba.conf
        self.rules_pg_hba_conf = {
            "method": [("trust", "hba_trust_authentication")],
        }

    def check_config(self, host: str, username: str, password:str,provided_paths: Optional[list[str]] = None, is_sudo_required: bool = False ) -> dict[str, str]:
        findings: dict[str, str] = {}
        try:
            config_files = self.dbms.get_config_files(host, username, password,provided_paths=provided_paths, is_sudo_required=is_sudo_required)

            for path, config in config_files.items():
                if path.endswith("postgresql.conf"):
                    self._check_postgresql_conf(config, findings)
                elif path.endswith("pg_hba.conf"):
                    self._check_pg_hba_conf(config, findings)


            return findings
        
        except Exception as e:
            # print("Exception in PostgresConfigChecker.check_config", e)
            raise e

    def _check_postgresql_conf(self, config: str, findings: dict[str, bool]):
        lines = []
        if len(config) < 100 or config.find("is not in the sudoers file") != -1:
            raise InvalidConfigError(f"postgresql conf: {config}", len(config))
        
        for raw_line in config.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            # remove inline comments
            if "#" in line:
                line = line.split("#", 1)[0].strip()
            lines.append(line.lower())

        for line in lines:
            if "=" not in line:
                continue
            setting, value = [part.strip() for part in line.split("=", 1)]
            if setting in self.rules_postgresql_conf:
                for bad_value, finding_key in self.rules_postgresql_conf[setting]:
                    if value == bad_value:
                        findings[finding_key] = setting + ":" + bad_value
        return findings

    def _check_pg_hba_conf(self, config: str, findings: dict[str, str]):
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

        # Example check: iterate through parsed tokens
        for row in lines:
            if len(row) > 0:
                key_words = ("trust", "password") 
                for word in key_words:
                    if word in row:
                        findings["weak_auth_method"] = "True"

            # if len(row) >= 5:
            #     conn_type, database, user, address, method = row[:5]
            #     # Do checks here (md5/scram-sha-256 etc.)
            #     if method in ("trust", "password"):  
            #         findings["weak_auth_method"] = True

        return findings
