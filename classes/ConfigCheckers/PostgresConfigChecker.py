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
            "listen_addresses": [("\'*\'", "Database configured to listen on all network interfaces - exposes service to potential remote attacks")],
            "password_encryption": [("md5", "weak_password_encryption"), ("md4", "very_weak_password_encryption")],
            "ssl": [("off", "ssl_disabled")],
            "ssl_prefer_server_ciphers": [
                ("off", "weak_ssl_cipher_preference"),   # server should enforce stronger ciphers
            ],
            "log_connections": [("off", "connection_logging_disabled")],
            "log_disconnections": [("off", "disconnection_logging_disabled")],
            "log_duration": [("off", "query_duration_logging_disabled")],
            "log_statement": [("none", "query_statement_logging_disabled")],
            "log_lock_waits": [("off", "lock_wait_logging_disabled")],
            "log_checkpoints": [("off", "checkpoint_logging_disabled")],
            "log_hostname": [("off", "hostname_logging_disabled")],
            "log_line_prefix": [("''", "minimal_log_prefix"), ("", "minimal_log_prefix")],
            "authentication_timeout": [("0", "no_auth_timeout"), ("600", "long_auth_timeout")],
            "max_connections": [("5000", "very_high_max_connections"), ("10000", "excessive_max_connections")],
            "shared_buffers": [("128mb", "low_shared_buffers"), ("64mb", "very_low_shared_buffers")],
            "work_mem": [("1mb", "low_work_mem"), ("512kb", "very_low_work_mem")],
            "maintenance_work_mem": [("16mb", "low_maintenance_work_mem"), ("8mb", "very_low_maintenance_work_mem")],
            "wal_level": [("minimal", "minimal_wal_level")],
            "fsync": [("off", "fsync_disabled")],
            "full_page_writes": [("off", "full_page_writes_disabled")],
            "track_activities": [("off", "activity_tracking_disabled")],
            "track_counts": [("off", "count_tracking_disabled")],
            "autovacuum": [("off", "autovacuum_disabled")],
            "archive_mode": [("off", "archiving_disabled")],
            "shared_preload_libraries": [("''", "no_security_extensions"), ("", "no_security_extensions")],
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
