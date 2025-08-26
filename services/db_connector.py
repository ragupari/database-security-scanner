import pymysql
from typing import Optional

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
