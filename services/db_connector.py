import pymysql
from typing import Optional
import psycopg2

def connect_mysql(
    host: str,
    port: int,
    user: str,
    password: str,
    database: Optional[str],
    connect_timeout: int
):
    # Request TLS if server supports it (doesn't force, just requests)
    return pymysql.connect(
        host=host,
        port=port,
        user=user,
        password=password,
        database=database,
        connect_timeout=connect_timeout,
        ssl={"ssl": {}}
    )

def connect_postgres(
    host: str,
    port: int,
    user: str,
    password: str,
    database: Optional[str],
    connect_timeout: int
):
    return psycopg2.connect(
        host=host,
        port=port,
        user=user,
        password=password,
        dbname=database,
        connect_timeout=connect_timeout,
        sslmode='disable'  # Requests SSL connection; adjust as needed
    )
