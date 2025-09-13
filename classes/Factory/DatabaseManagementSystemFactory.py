from typing import List, Optional
from fastapi import HTTPException
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.ConcreteDBMSs.MySQLDatabaseManagementSystem import MySQLDatabaseManagementSystem
from classes.ConcreteDBMSs.PostgresSQLDatabaseManagementSystem import PostgresSQLDatabaseManagementSystem
from schemas.requests import ConnectionIn


class DatabaseManagementSystemFactory():
    async def getDatabaseManagementSystem(self, engine: str, connection: ConnectionIn, checks: Optional[List[str]]) -> DatabaseManagementSystem:
        dbms = None
        if(engine == 'postgresql'):
            dbms = PostgresSQLDatabaseManagementSystem()
            await dbms.connect_with_password(
                user=connection.user,
                password=connection.password,
                host=connection.host,
                port=connection.port,
                database=connection.database,
            )
        elif(engine == 'mysql'):
            dbms = MySQLDatabaseManagementSystem()
            await dbms.connect_with_password(
                user=connection.user,
                password=connection.password,
                host=connection.host,
                port=connection.port,
                database=connection.database,
            )
        else:
            raise HTTPException(status_code=400, detail="This MVP supports mysql/mariadb only (extend later).")
        

        # based on checks initialise database
        await dbms.get_tables()
        await dbms.get_tables_attributes()

        return dbms