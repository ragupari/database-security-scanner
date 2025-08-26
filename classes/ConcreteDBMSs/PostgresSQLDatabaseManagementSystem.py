import asyncpg
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem


class PostgresSQLDatabaseManagementSystem(DatabaseManagementSystem):
    async def connect_with_password(self, user: str, password: str, host: str, port: str, database: str):
        db_url = f"postgresql://{user}:{password}@{host}:{port}/{database}"
        conn = None
        try:
            self.connection = await asyncpg.connect(db_url)
        except Exception as e:
            print(e)


    def connect_with_keys(self):
        raise NotImplementedError
    

    async def fetch_tables(self):
        if not self.connection:
            raise RuntimeError("Not connected to database")

        query = """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'public'
        """
        rows = await self.connection.fetch(query)
        self.tables = [row["table_name"] for row in rows]
        

    async def fetch_tables_attributes(self):
        if not self.connection:
            raise RuntimeError("Not connected to database")

        query = """
            SELECT column_name, data_type
            FROM information_schema.columns
            WHERE table_name = $1
        """
        for table in self.tables:
            rows = await self.connection.fetch(query, table)

            attributes = [(row["column_name"], row["data_type"]) for row in rows]

            if self.tables_attribute is None:
                self.tables_attribute = {}
            self.tables_attribute[table] = attributes  


    async def get_tables(self):
        if self.tables != None:
            return self.tables
        else:
            await self.fetch_tables()
            return self.tables


    async def get_table_attributes(self, tablename: str):
        if not self.connection:
            raise RuntimeError("Not connected to database")

        query = """
            SELECT column_name, data_type
            FROM information_schema.columns
            WHERE table_name = $1
        """
        rows = await self.connection.fetch(query, tablename)

        attributes = [(row["column_name"], row["data_type"]) for row in rows]

        if self.tables_attribute is None:
            self.tables_attribute = {}
        self.tables_attribute[tablename] = attributes

        return attributes
    
    async def get_tables_attributes(self):
        if self.tables_attribute != None:
            return self.tables_attribute
        else:
            await self.fetch_tables_attributes()
            return self.tables_attribute

    async def select_table(self, tableName: str, limit: str)-> list[dict]:
        if not self.connection:
            raise RuntimeError("Not connected to database")
        
        query = f"SELECT * FROM {tableName} LIMIT $1"
        rows = await self.connection.fetch(query, limit)

        # Convert asyncpg Record objects to dicts
        data = [dict(row) for row in rows]

        return data