from typing import Optional
from CustomExceptions import InvalidConfigError
from classes.BaseClasses.DatabaseConfigChecker import DatabaseConfigChecker
from classes.ConcreteDBMSs.MySQLDatabaseManagementSystem import MySQLDatabaseManagementSystem

class MySQLConfigChecker(DatabaseConfigChecker):
    def __init__(self, dbms: MySQLDatabaseManagementSystem):
        self.dbms = dbms
        # Rules for my.cnf (or mysqld.cnf)
        self.rules_mysql_numeric = {
            "max_connections": {
                "min": 100,
                "max": 500,
                "recommend": 200,
                "issue": "Connection settings may be suboptimal"
            },
            "key_buffer_size": {
                "min": "32M",
                "max": "512M",
                "recommend": "128M",
                "issue": "Key buffer size not within recommended range"
            },
            "innodb_buffer_pool_size": {
                "min": "512M",
                "max": "8G",
                "recommend": "2G",
                "issue": "InnoDB buffer pool size outside safe range"
            },
        }

        self.rules_mysql_exact = {
            "skip-grant-tables": [
                ("ON", "skip_grant_tables_enabled")
            ],
            "local_infile": [
                ("ON", "local_infile_enabled")
            ],
            "secure_file_priv": [
                ("", "secure_file_priv_not_set")
            ],
            "require_secure_transport": [
                ("OFF", "secure_transport_disabled")
            ],
            "ssl": [
                ("OFF", "ssl_disabled")
            ],
            "default_authentication_plugin": [
                ("mysql_native_password", "weak_auth_plugin_used"),
                ("mysql_old_password", "very_weak_auth_plugin_used"),
            ],
        }

    def check_config(self, host: str, username: str, password: str, provided_paths: Optional[list[str]] = None, is_sudo_required: bool = False ) -> dict[str, str]:
        try:
            findings: dict[str, str] = {}
            config_files = self.dbms.get_config_files(host, username, password, provided_paths=provided_paths, is_sudo_required=is_sudo_required)

            for path, config in config_files.items():
                if path.endswith("my.cnf") or path.endswith("mysqld.cnf"):
                    self._check_mysql_conf(config, findings)

            return findings
        except Exception as e:
            print("Exception in MySQLConfigChecker.check_config", e)
            raise e

    def _check_mysql_conf(self, config: str, findings: dict[str, str]) -> dict[str, str]:
        """Check MySQL config (string) against rules"""
        
        if len(config) < 100 or config.find("is not in the sudoers file") != -1:
            raise InvalidConfigError(f"mysql conf: {config}", len(config))
        
        parsed_conf: dict[str, str] = {}

        # Parse lines into key=value pairs
        for raw_line in config.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            # remove inline comments
            if "#" in line:
                line = line.split("#", 1)[0].strip()
            if ";" in line:
                line = line.split(";", 1)[0].strip()
            if "=" in line:
                key, value = [part.strip() for part in line.split("=", 1)]
                parsed_conf[key.lower()] = value

        # --- Numeric rules ---
        for param, rules in self.rules_mysql_numeric.items():
            if param in parsed_conf:
                raw_value = parsed_conf[param].strip()
                current = self._parse_size(raw_value)

                min_val = self._parse_size(rules["min"]) if "min" in rules else None
                max_val = self._parse_size(rules["max"]) if "max" in rules else None
                recommend = self._parse_size(rules["recommend"]) if "recommend" in rules else None

                if min_val is not None and current < min_val:
                    findings[f"{param}_too_low"] = f"{param}={raw_value}, below minimum ({rules['min']})"
                elif max_val is not None and current > max_val:
                    findings[f"{param}_too_high"] = f"{param}={raw_value}, above maximum ({rules['max']})"
                elif recommend is not None and current != recommend:
                    findings[f"{param}_not_recommended"] = f"{param}={raw_value}, recommended {rules['recommend']}"

        # --- Exact rules ---
        for param, bad_values in self.rules_mysql_exact.items():
            if param in parsed_conf:
                raw_value = parsed_conf[param].strip()
                for bad_value, issue in bad_values:
                    if raw_value.upper() == bad_value.upper():
                        findings[issue] = f"{param} is set to {bad_value}"

        return findings
    
    def _parse_size(self, value) -> int:
        """
        Convert MySQL size strings like '128M', '2G', '64K' into integer bytes.
        If value is already int, return it as-is.
        """
        if isinstance(value, int):
            return value  # already numeric

        if not isinstance(value, str):
            raise ValueError(f"Unsupported config value type: {type(value)}")

        value = value.strip().upper()

        # Detect suffix
        multiplier = 1
        if value.endswith("K"):
            multiplier = 1024
            value = value[:-1]
        elif value.endswith("M"):
            multiplier = 1024 ** 2
            value = value[:-1]
        elif value.endswith("G"):
            multiplier = 1024 ** 3
            value = value[:-1]

        try:
            return int(float(value)) * multiplier
        except ValueError:
            raise ValueError(f"Invalid size format: {value}")


