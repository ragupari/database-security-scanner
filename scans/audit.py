# di_and_audit.py
from __future__ import annotations
from typing import Any, Iterable, List, Optional, Tuple, Protocol, Dict
from contextlib import contextmanager

# === Adapters (drivers) must exist in adapters.py ===
#   MySQLDB (mysql-connector), PostgresDB (psycopg3), SQLiteDB (stdlib)
from adapters import MySQLDB, PostgresDB, SQLiteDB


# =========================
# Dependency Injection (DI)
# =========================

class DB(Protocol):
    """Tiny, driver-agnostic DB interface the app depends on."""
    def execute(self, sql: str, params: Optional[Iterable[Any]] = None) -> None: ...
    def fetchall(self) -> List[Tuple[Any, ...]]: ...
    def fetchone(self) -> Optional[Tuple[Any, ...]]: ...
    def close(self) -> None: ...

class AuditChecker(Protocol):
    """Strategy interface for DB-flavor-specific audit checks."""
    def run(self, db: DB) -> Dict[str, Any]: ...

@contextmanager
def db_session(db: DB):
    """Ensure DB is closed after use."""
    try:
        yield db
    finally:
        db.close()

def db_factory(kind: str, **cfg: Any) -> DB:
    """Return a concrete DB adapter by kind."""
    k = kind.lower()
    if k in {"mysql", "mariadb"}:
        return MySQLDB(**cfg)
    if k in {"postgres", "postgresql", "pg"}:
        return PostgresDB(**cfg)
    if k in {"sqlite", "sqlite3"}:
        return SQLiteDB(**cfg)
    raise ValueError(f"Unsupported DB kind: {kind}")

def checker_factory(kind: str) -> AuditChecker:
    """Return an audit checker strategy by DB kind."""
    k = kind.lower()
    if k in {"mysql", "mariadb"}:
        return MySQLAuditChecker()
    if k in {"postgres", "postgresql", "pg"}:
        return PostgresAuditChecker()
    raise ValueError(f"No checker for DB kind: {kind}")


# =================
# Audit Check Logic
# =================

def _status_item(ok: bool, current: Any, rec: str, why: str) -> Dict[str, Any]:
    return {"ok": bool(ok), "current": current, "recommended": rec, "why": why}


# ---- MySQL / MariaDB ----
class MySQLAuditChecker:
    """
    Audit & Logging checks for MySQL/MariaDB.
    Uses only the DB Protocol, never imports concrete drivers.
    """

    def _fetch_map(self, db: DB, names: List[str]) -> Dict[str, str]:
        vals: Dict[str, str] = {}
        for v in names:
            db.execute("SHOW GLOBAL VARIABLES LIKE %s", (v,))
            for name, value in db.fetchall():
                vals[str(name)] = str(value)
        return vals

    def _fetch_plugins(self, db: DB) -> Dict[str, str]:
        db.execute("SELECT PLUGIN_NAME, PLUGIN_STATUS FROM INFORMATION_SCHEMA.PLUGINS")
        out: Dict[str, str] = {}
        for name, status in db.fetchall():
            out[str(name).lower()] = (str(status) or "").upper()
        return out

    def _get_version_flavor(self, db: DB) -> Tuple[str, str]:
        db.execute("SELECT VERSION()")
        version = str(db.fetchone()[0])
        db.execute("SELECT @@version_comment")
        comment = str(db.fetchone()[0])
        flavor = "MariaDB" if ("MariaDB" in version or "MariaDB" in comment) else "MySQL"
        return version, flavor

    def run(self, db: DB) -> Dict[str, Any]:
        version, flavor = self._get_version_flavor(db)
        plugins = self._fetch_plugins(db)

        vars_needed = [
            "general_log", "general_log_file", "log_output",
            "slow_query_log", "slow_query_log_file", "long_query_time",
            "log_queries_not_using_indexes",
            "log_error", "log_error_services",
            "log_bin", "binlog_format",
            "binlog_expire_logs_seconds", "expire_logs_days",
            "binlog_row_image", "binlog_rows_query_log_events",
            "audit_log_policy", "audit_log_format", "audit_log_rotate_on_size", "audit_log_file",
            "performance_schema", "time_zone", "system_time_zone",
        ]
        vals = self._fetch_map(db, vars_needed)

        audit_plugins = ["audit_log"] if flavor == "MySQL" else ["server_audit"]
        audit_present = any(p in plugins for p in audit_plugins)
        audit_enabled = any(plugins.get(p, "") == "ACTIVE" for p in audit_plugins)

        report: Dict[str, Any] = {"server": {"version": version, "flavor": flavor}, "checks": {}}

        report["checks"]["audit_plugin"] = _status_item(
            ok=audit_present and audit_enabled,
            current={p: plugins.get(p, "NOT INSTALLED") for p in audit_plugins},
            rec=f"Install & activate {' or '.join(audit_plugins)}",
            why="Tamper-resistant auditing (logins, DDL/DCL, sensitive DML)."
        )

        gl = (vals.get("general_log") or "OFF").upper()
        report["checks"]["general_log"] = _status_item(
            ok=(gl == "OFF"),
            current={"general_log": gl, "general_log_file": vals.get("general_log_file")},
            rec="general_log=OFF in prod (enable temporarily for debugging)",
            why="General log is very verbose; can degrade performance and fill disks."
        )

        sqlog = (vals.get("slow_query_log") or "OFF").upper()
        lqt = vals.get("long_query_time", "10")
        report["checks"]["slow_query_log"] = _status_item(
            ok=(sqlog == "ON"),
            current={
                "slow_query_log": sqlog,
                "slow_query_log_file": vals.get("slow_query_log_file"),
                "long_query_time": lqt,
                "log_queries_not_using_indexes": vals.get("log_queries_not_using_indexes"),
            },
            rec="slow_query_log=ON, long_query_time<=1s in prod",
            why="Captures slow statements for tuning & audit."
        )

        log_error = vals.get("log_error", "")
        services = vals.get("log_error_services", "")
        ok_err = bool(log_error or services)
        report["checks"]["error_log"] = _status_item(
            ok=ok_err,
            current={"log_error": log_error or "(stderr/journald)", "log_error_services": services or "(default)"},
            rec="Persist and monitor error logs (file or journald/systemd)",
            why="Essential for incident forensics and operational audit trail."
        )

        log_bin = (vals.get("log_bin") or "OFF").upper()
        binfmt = (vals.get("binlog_format") or "STATEMENT").upper()
        expire_sec = vals.get("binlog_expire_logs_seconds")
        expire_days = vals.get("expire_logs_days")
        retention_ok, retention_str = False, "unset"
        if expire_sec and str(expire_sec).isdigit():
            retention_ok = int(expire_sec) >= 7 * 24 * 3600
            retention_str = f"{int(expire_sec)//86400} days (binlog_expire_logs_seconds)"
        elif expire_days and str(expire_days).isdigit():
            retention_ok = int(expire_days) >= 7
            retention_str = f"{expire_days} days (expire_logs_days)"
        binlog_row_image = (vals.get("binlog_row_image") or "").upper()
        rows_query = (vals.get("binlog_rows_query_log_events") or "").upper()

        report["checks"]["binary_logging"] = _status_item(
            ok=(log_bin == "ON") and (binfmt in {"ROW", "MIXED"}) and retention_ok,
            current={
                "log_bin": log_bin,
                "binlog_format": binfmt,
                "retention": retention_str,
                "binlog_row_image": binlog_row_image or "(n/a)",
                "binlog_rows_query_log_events": rows_query or "(n/a)",
            },
            rec="log_bin=ON, binlog_format=ROW, retention>=7 days",
            why="Enables point-in-time recovery and change forensics."
        )

        if audit_present:
            policy = vals.get("audit_log_policy") or vals.get("server_audit_events")
            fmt = vals.get("audit_log_format")
            rotate = vals.get("audit_log_rotate_on_size") or vals.get("server_audit_file_rotate_size")
            fpath = vals.get("audit_log_file") or vals.get("server_audit_file_path")

            policy_ok = bool(policy) and str(policy).upper() not in {"OFF", "NONE"}
            rotate_ok = bool(rotate and str(rotate).isdigit() and int(rotate) > 0)
            format_ok = (str(fmt or "")).upper() in {"JSON", "NEW", "OLD"} or (report["server"]["flavor"] == "MariaDB")

            report["checks"]["audit_policy"] = _status_item(
                ok=policy_ok and rotate_ok and format_ok,
                current={"policy_or_events": policy or "(unset)", "format": fmt or "(n/a for MariaDB)",
                         "rotate_on_size": rotate or "(unset)", "file": fpath or "(default)"},
                rec="Enable events (CONNECT, DDL, DCL, relevant DML), set rotation, prefer JSON on MySQL",
                why="Structured, retained audit evidence."
            )

        ps = (vals.get("performance_schema") or "OFF").upper()
        report["checks"]["performance_schema"] = _status_item(
            ok=(ps == "ON"),
            current={"performance_schema": ps},
            rec="performance_schema=ON (tune consumers)",
            why="Fine-grained statement/connection telemetry for audit analytics."
        )

        tz = vals.get("time_zone", "SYSTEM")
        stz = vals.get("system_time_zone", "")
        report["checks"]["time_sync"] = _status_item(
            ok=True,
            current={"time_zone": tz, "system_time_zone": stz},
            rec="Use UTC at DB; ensure OS uses NTP/chrony",
            why="Consistent timestamps across distributed logs."
        )

        return report


# ---- PostgreSQL ----
class PostgresAuditChecker:
    """
    Audit & Logging checks for PostgreSQL.
    Focuses on logging_collector, log destinations, slow query capture, and pgaudit.
    """

    def _show(self, db: DB, name: str) -> str:
        db.execute("SHOW " + name)
        row = db.fetchone()
        return row[0] if row else "(unknown)"

    def run(self, db: DB) -> Dict[str, Any]:
        # Version
        version = self._show(db, "server_version")

        # Key logging settings to surface
        keys = [
            "logging_collector", "log_destination", "log_directory", "log_filename",
            "log_connections", "log_disconnections", "log_statement", "log_min_duration_statement"
        ]
        s = {k: self._show(db, k) for k in keys}

        # pgaudit presence
        db.execute("SELECT extname FROM pg_extension WHERE extname='pgaudit'")
        pgaudit_installed = db.fetchone() is not None

        report = {"server": {"version": version, "flavor": "PostgreSQL"}, "checks": {}}

        report["checks"]["logging_collector"] = _status_item(
            ok=s["logging_collector"].lower() == "on",
            current=s["logging_collector"],
            rec="logging_collector=on",
            why="Ensures logs are captured to files (not only stderr)."
        )
        report["checks"]["log_statement"] = _status_item(
            ok=s["log_statement"].lower() in {"ddl", "mod", "all"},
            current=s["log_statement"],
            rec="log_statement=ddl (or mod/all for high-compliance)",
            why="Records schema changes and data modifications."
        )
        report["checks"]["log_min_duration_statement"] = _status_item(
            ok=s["log_min_duration_statement"] not in {"-1", "0"},
            current=s["log_min_duration_statement"],
            rec="Set to e.g., 1000 (ms) for slow query capture",
            why="Captures slow statements for performance & audit."
        )
        report["checks"]["pgaudit"] = _status_item(
            ok=pgaudit_installed,
            current="installed" if pgaudit_installed else "not installed",
            rec="Install & configure pgaudit (shared_preload_libraries, pgaudit.log)",
            why="Fine-grained auditing of statements and privileges."
        )

        return report


# =========
# Usage API
# =========

def run_audit(db_kind: str, **db_cfg: Any) -> Dict[str, Any]:
    """
    One-call helper:
      - Builds the right DB adapter
      - Chooses the audit checker strategy
      - Runs checks and returns a JSON-able dict
    """
    checker = checker_factory(db_kind)
    db = db_factory(db_kind, **db_cfg)
    with db_session(db):
        return checker.run(db)


# Example CLI entrypoint (optional):
if __name__ == "__main__":
    import json
    # Example: MySQL / MariaDB
    # pip install mysql-connector-python
    report = run_audit(
        "mysql",
        host="127.0.0.1", port=3306,
        user="root", password="password", database="mysql"
    )
    print(json.dumps(report, indent=2))

    # Example: PostgreSQL
    # pip install psycopg[binary]
    # report = run_audit(
    #     "postgres",
    #     host="127.0.0.1", port=5432,
    #     user="postgres", password="password", dbname="postgres"
    # )
    # print(json.dumps(report, indent=2))
