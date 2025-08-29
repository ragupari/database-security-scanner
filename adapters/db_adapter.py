# adapters.py
from __future__ import annotations
from typing import Any, Iterable, List, Optional, Tuple

class DB:
    """Minimal runtime interface (shadowed by the Protocol in di.py at type-check time)."""
    def execute(self, sql: str, params: Optional[Iterable[Any]] = None) -> None: ...
    def fetchall(self) -> List[Tuple[Any, ...]]: ...
    def fetchone(self) -> Optional[Tuple[Any, ...]]: ...
    def close(self) -> None: ...


class MySQLDB(DB):
    """MySQL/MariaDB adapter using mysql-connector-python."""
    def __init__(self, **cfg: Any):
        import mysql.connector as mysql
        self._conn = mysql.connect(**cfg)
        self._cur = self._conn.cursor()

    def execute(self, sql: str, params: Optional[Iterable[Any]] = None) -> None:
        self._cur.execute(sql, params or ())

    def fetchall(self) -> List[Tuple[Any, ...]]:
        return list(self._cur.fetchall())

    def fetchone(self) -> Optional[Tuple[Any, ...]]:
        row = self._cur.fetchone()
        return row if row is not None else None

    def close(self) -> None:
        try:
            self._cur.close()
        finally:
            self._conn.close()


class PostgresDB(DB):
    """PostgreSQL adapter using psycopg (v3)."""
    def __init__(self, **cfg: Any):
        import psycopg
        self._conn = psycopg.connect(**cfg)
        self._cur = self._conn.cursor()

    def execute(self, sql: str, params: Optional[Iterable[Any]] = None) -> None:
        self._cur.execute(sql, params or ())

    def fetchall(self) -> List[Tuple[Any, ...]]:
        return list(self._cur.fetchall())

    def fetchone(self) -> Optional[Tuple[Any, ...]]:
        row = self._cur.fetchone()
        return row if row is not None else None

    def close(self) -> None:
        try:
            self._cur.close()
        finally:
            self._conn.close()


class SQLiteDB(DB):
    """SQLite adapter using stdlib sqlite3."""
    def __init__(self, path: str = ":memory:", **_: Any):
        import sqlite3
        self._conn = sqlite3.connect(path)
        self._cur = self._conn.cursor()

    def execute(self, sql: str, params: Optional[Iterable[Any]] = None) -> None:
        self._cur.execute(sql, params or ())

    def fetchall(self) -> List[Tuple[Any, ...]]:
        return list(self._cur.fetchall())

    def fetchone(self) -> Optional[Tuple[Any, ...]]:
        row = self._cur.fetchone()
        return row if row is not None else None

    def close(self) -> None:
        try:
            self._cur.close()
        finally:
            self._conn.close()
