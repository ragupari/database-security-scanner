from typing import Optional
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
import pymysql
import asyncio
from services.RemoteConfigFileLoader import RemoteConfigFileLoader

class MySQLDatabaseManagementSystem(DatabaseManagementSystem):
    async def connect_with_password(self, user: str, password: str, host: str, port: str, database: str):
        try:
            self.connection = await asyncio.to_thread(
                pymysql.connect,
                host=host,
                user=user,
                password=password,
                database=database,
                port=port,
                cursorclass=pymysql.cursors.DictCursor  # returns rows as dicts
            )
        except Exception as e:
            print(e)

    async def connect_with_keys(self):
        raise NotImplementedError
    
    async def close_connection(self):
        if self.connection:
            try:
                await asyncio.to_thread(self.connection.close)
                self.connection = None
                print("✅ MySQL connection closed")
            except Exception as e:
                print(f"❌ Error closing MySQL connection: {e}")
    
    async def fetch_tables(self):
        if not self.connection:
            raise RuntimeError("Not connected to database")

        query = """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = %s
        """
        try:
            # Run query in a thread pool since PyMySQL is sync
            def _fetch():
                with self.connection.cursor() as cursor:
                    cursor.execute(query, (self.connection.db.decode(),))  # .db is bytes in pymysql
                    return cursor.fetchall()

            rows = await asyncio.to_thread(_fetch)
            # pymysql DictCursor returns dicts like {"table_name": "users"}
            self.tables = [row["TABLE_NAME"] for row in rows]

        except Exception as e:
            print(f"❌ Error fetching tables: {e}")
            raise
    
    async def fetch_tables_attributes(self):
        if not self.connection:
            raise RuntimeError("Not connected to database")

        query = """
            SELECT column_name, data_type
            FROM information_schema.columns
            WHERE table_schema = %s AND table_name = %s
        """

        try:
            if self.tables_attribute is None:
                self.tables_attribute = {}

            db_name = self.connection.db.decode()  # pymysql stores db as bytes

            for table in self.tables:
                def _fetch():
                    with self.connection.cursor() as cursor:
                        cursor.execute(query, (db_name, table))
                        return cursor.fetchall()

                rows = await asyncio.to_thread(_fetch)

                attributes = [(row["COLUMN_NAME"], row["DATA_TYPE"]) for row in rows]
                self.tables_attribute[table] = attributes


        except Exception as e:
            print(f"❌ Error fetching table attributes: {e}")
            raise   
    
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
            WHERE table_schema = %s AND table_name = %s
        """

        try:
            db_name = self.connection.db.decode()  # pymysql stores db as bytes

            def _fetch():
                with self.connection.cursor() as cursor:
                    cursor.execute(query, (db_name, tablename))
                    return cursor.fetchall()

            rows = await asyncio.to_thread(_fetch)

            attributes = [(row["COLUMN_NAME"], row["DATA_TYPE"]) for row in rows]

            if self.tables_attribute is None:
                self.tables_attribute = {}

            # ✅ cache result for reuse
            self.tables_attribute[tablename] = attributes

            return attributes

        except Exception as e:
            print(f"❌ Error fetching attributes for {tablename}: {e}")
            raise

    async def get_tables_attributes(self):
        if self.tables_attribute != None:
            return self.tables_attribute
        else:
            await self.fetch_tables_attributes()
            return self.tables_attribute
    
    async def select_table(self, tableName: str, limit: int) -> list[dict]:
        if not self.connection:
            raise RuntimeError("Not connected to database")

        query = f"SELECT * FROM `{tableName}` LIMIT %s"

        try:
            def _fetch():
                with self.connection.cursor() as cursor:
                    cursor.execute(query, (limit,))
                    return cursor.fetchall()  # already list[dict] because of DictCursor

            rows = await asyncio.to_thread(_fetch)

            return rows

        except Exception as e:
            print(f"❌ Error selecting from {tableName}: {e}")
            raise

    def find_config_paths(self, host: str, username: str, password:str) -> list[str]:
        finder = RemoteConfigFileLoader(host, username, password)
        finder.connect()
        keywords = ["my.cnf"]
        file_paths = finder.find_config_files(keywords)
        finder.disconnect()
        if len(file_paths) > 0:
            return file_paths
        else:
            raise FileNotFoundError("MySQL config not found.")
    
    def get_config_files(self, host: str, username: str, password:str, provided_paths: Optional[list[str]] = None) -> dict[str, str]:
        paths = provided_paths
        if provided_paths == None:
            paths = self.find_config_paths(host, username, password)

        print(paths)
        config_files = {}
        finder = RemoteConfigFileLoader(host, username, password)
        finder.connect()
        try:
            for path in paths:
                content = finder.load_file_content(path, password=password)
                config_files[path] = content
            finder.disconnect()
        except Exception as e:
            print(e)
        return config_files
    
    async def get_version_details(self) -> dict:
        if not self.connection:
            raise RuntimeError("Not connected to database")

        query = "SELECT @@version AS version, @@version_comment AS version_comment;"

        def _fetch():
            with self.connection.cursor() as cursor:
                cursor.execute(query)
                return cursor.fetchone()  # returns a tuple (v, vc)

        try:
            return await asyncio.to_thread(_fetch)

        except Exception as e:
            print(f"❌ Error fetching MySQL version: {e}")
            raise
    
    async def get_user_permissions(self) -> dict:
        """Return MySQL users and their access"""

        users = []
        usersAccess = []

        with self.connection.cursor(pymysql.cursors.DictCursor) as cur:
            # Get all users from mysql.user
            cur.execute("SELECT DISTINCT user, host FROM mysql.user;")
            rows = cur.fetchall()
            for row in rows:
                username = row["user"]
                host = row["host"]
                user_identifier = f"{username}@{host}"
                users.append(user_identifier)

                # Fetch grants for each user
                cur.execute(f"SHOW GRANTS FOR `{username}`@`{host}`;")
                grants = cur.fetchall()

                for g in grants:
                    # Each grant is stored in the first column
                    grant_string = list(g.values())[0]
                    usersAccess.append({
                        "user": user_identifier,
                        "grant": grant_string
                    })

        return {"users": users, "usersAccess": usersAccess}
    
    def get_engine(self):
        return "MySQL"
    
    def get_dbname(self):
        if not self.connection:
            raise RuntimeError("Not connected to database")
        return self.connection.db.decode()  # pymysql stores db as bytes