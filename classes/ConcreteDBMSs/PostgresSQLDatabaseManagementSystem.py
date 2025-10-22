import os
import re
from typing import Optional
import asyncpg
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from services.RemoteConfigFileLoader import RemoteConfigFileLoader


class PostgresSQLDatabaseManagementSystem(DatabaseManagementSystem):
    async def connect_with_password(self, user: str, password: str, host: str, port: str, database: str):
        db_url = f"postgresql://{user}:{password}@{host}:{port}/{database}"
        try:
            self.connection = await asyncpg.connect(db_url)
            self.connection_pool = await asyncpg.create_pool(
                dsn=db_url,
                min_size=1,   # minimum connections in the pool
                max_size=10,   # maximum connections (tune as needed)
                command_timeout=60  # optional timeout
            )
            print("✅ Postgres Connection pool created successfully")
        except Exception as e:
            print(e)


    def connect_with_keys(self):
        raise NotImplementedError
    
    async def close_connection(self):
        await self.connection.close()
        self.connection = None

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

        # ✅ cache check first
        if self.tables_attribute and tablename in self.tables_attribute:
            return self.tables_attribute[tablename]
        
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

    async def select_table(self, tableName: str, limit: int)-> list[dict]:
        if self.connection_pool:
            async with self.connection_pool.acquire() as connection:
                rows = await connection.fetch(f"SELECT * FROM {tableName} LIMIT $1", limit)
                return [dict(row) for row in rows]
        
        # Fallback to single connection
        if self.connection:
            query = f"SELECT * FROM {tableName} LIMIT $1"
            rows = await self.connection.fetch(query, limit)

            # Convert asyncpg Record objects to dicts
            data = [dict(row) for row in rows]

            return data
            
        # if both connection_pool and connection not exisit
        raise RuntimeError("Database connection not established.")

    def find_config_paths(self, host: str, username: str, password:str) -> list[str]:
        try:
            finder = RemoteConfigFileLoader(host, username, password)
            finder.connect()
            keywords = ["postgresql.conf", "pg_hba.conf"]
            file_paths = finder.find_config_files(keywords)
            finder.disconnect()
            if len(file_paths) > 0:
                return file_paths
            else:
                raise FileNotFoundError("PostgreSQL config not found.")
        except Exception as e:
            print("Exeption in find_config_paths", e)

    def get_config_files(self, host: str, username: str, password:str, provided_paths: Optional[list[str]] = None) -> dict[str, str]:
        try:
            paths = provided_paths
            if provided_paths == None:
                paths = self.find_config_paths(host, username, password)

            print(paths)
            config_files = {}
            finder = RemoteConfigFileLoader(host, username, password)
            finder.connect()
            for path in paths:
                content = finder.load_file_content(path, password=password)
                config_files[path] = content
            finder.disconnect()
            return config_files
        except Exception as e:
            print("Exeption in get_config_files", e)
    
    async def get_version_details(self) -> dict:
        if not self.connection:
            raise RuntimeError("Not connected to database")

        query = "SHOW server_version;"

        try:
            version_full = await self.connection.fetchval(query)  # asyncpg fetch single value
            # Extract the version pattern (numbers with dot) at the start
            match = re.match(r"(\d+\.\d+)", version_full)
            if match:
                version = match.group(1)
            else:
                version = None
            return {"version": version, "version_comment": "postgres"}

        except Exception as e:
            print(f"❌ Error fetching Postgres version: {e}")
            raise

    async def get_user_permissions(self) -> dict:
        """Return the users and their access"""
        query = """
        SELECT * FROM information_schema.role_table_grants
        """
        rows = await self.connection.fetch(query)

        # Convert asyncpg Record objects to dicts
        usersAccess = [dict(row) for row in rows]

        query = """
        SELECT DISTINCT grantee FROM information_schema.role_table_grants
        """
        rows = await self.connection.fetch(query)
        users = [row["grantee"] for row in rows]

        return {"users": users, "usersAccess": usersAccess}