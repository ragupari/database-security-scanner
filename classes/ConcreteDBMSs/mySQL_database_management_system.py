from classes.BaseClasses.database_management_system import DatabaseManagementSystem


class MySQLDatabaseManagementSystem(DatabaseManagementSystem):
    async def connect_with_password(self, user: str, password: str, host: str, port: str, database: str):
        conn = None
        try:
            raise NotImplementedError
        except Exception as e:
            print(e)

    async def connect_with_password(self):
        raise NotImplementedError

    async def connect_with_keys(self):
        raise NotImplementedError
    
    async def fetch_tables(self):
        raise NotImplementedError
    
    async def fetch_tables_attributes(self):
        raise NotImplementedError    
    
    async def get_tables(self):
        raise NotImplementedError

    async def get_table_attributes(self, tablename):
        raise NotImplementedError

    async def get_tables_attributes(self, tablename):
        raise NotImplementedError
    
    async def select_table(self, tableName: str, limit: str) -> list[dict]:
        raise NotImplementedError