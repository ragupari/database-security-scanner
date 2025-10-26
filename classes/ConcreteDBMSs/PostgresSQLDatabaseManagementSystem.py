import re
import json
from pathlib import Path
from typing import Optional
import asyncpg
from utils.jsonSerializers import make_serializable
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
        """Closes both single connection and pool safely."""
        try:
            # ✅ Close pool first (handles multiple acquired connections)
            if self.connection_pool:
                await self.connection_pool.close()
                self.connection_pool = None
                print("🧹 Connection pool closed")

            # ✅ Then close the direct connection (if open)
            if self.connection and not self.connection.is_closed():
                await self.connection.close()
                self.connection = None
                print("🧹 Direct connection closed")

        except Exception as e:
            print(f"⚠️ Error closing connections: {e}")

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

    def find_config_paths(self, host: str, username: str, password:str, is_sudo_required: bool = False ) -> list[str]:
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

    def get_config_files(self, host: str, username: str, password:str, provided_paths: Optional[list[str]] = None, is_sudo_required: bool = False ) -> dict[str, str]:
        try:
            paths = provided_paths
            if provided_paths == None:
                paths = self.find_config_paths(host, username, password, is_sudo_required)

            print(paths)
            config_files = {}
            finder = RemoteConfigFileLoader(host, username, password)
            finder.connect()
            for path in paths:
                content = finder.load_file_content(path, password=password, is_sudo_required=is_sudo_required)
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
        """
        Collect a comprehensive snapshot of PostgreSQL user, role, and privilege data
        for full audit analysis. Will skip unavailable views automatically.

        Returns a dictionary containing information on:
        - Role and membership details
        - Privileges (tables, schemas, routines, sequences, databases)
        - Object ownership
        - Default ACLs
        - RLS policies
        """

        queries = {
            # --- 1) TABLE PRIVILEGES ---
            "table_grants": """
                SELECT grantee, table_schema, table_name, privilege_type, is_grantable
                FROM information_schema.role_table_grants WHERE grantee='PUBLIC'
            """,

            # --- 2) COLUMN PRIVILEGES ---
            "column_grants": """
                SELECT grantee, table_schema, table_name, column_name, privilege_type, is_grantable
                FROM information_schema.role_column_grants WHERE grantee='PUBLIC'
            """,

            # --- 3) ROUTINE PRIVILEGES (FUNCTIONS, PROCEDURES) ---
            "routine_grants": """
                SELECT grantee, routine_schema, routine_name, privilege_type, is_grantable
                FROM information_schema.role_routine_grants WHERE grantee='PUBLIC'
            """,

            # --- 4) USAGE PRIVILEGES (TYPES, SEQUENCES, ETC.) ---
            "usage_grants": """
                SELECT grantee, object_schema, object_name, object_type, privilege_type, is_grantable
                FROM information_schema.role_usage_grants WHERE grantee='PUBLIC'
            """,

            # --- 5) USER DEFINED TYPE PRIVILEGES ---
            "udt_grants": """
                SELECT grantee, udt_schema, udt_name, privilege_type, is_grantable
                FROM information_schema.role_udt_grants WHERE grantee='PUBLIC'
            """,

            # --- 6) ROLES (SAFE SYSTEM CATALOG) ---
            "roles": """
                SELECT rolname, rolsuper, rolcreaterole, rolcreatedb,
                    rolcanlogin, rolreplication, rolbypassrls,
                    COALESCE(rolvaliduntil::text, 'never') AS rolvaliduntil
                FROM pg_roles
            """,

            # --- 7) ROLE MEMBERSHIPS ---
            "role_memberships": """
                SELECT
                    pg_get_userbyid(roleid) AS role_name,
                    pg_get_userbyid(member) AS member_name,
                    pg_get_userbyid(grantor) AS grantor_name,
                    admin_option
                FROM pg_auth_members
            """,

            # --- 8) TABLE SECURITY (OWNERSHIP + RLS FLAGS) ---
            "table_security": """
                SELECT
                    c.oid::regclass::text AS table_name,
                    n.nspname AS schema_name,
                    r.rolname AS owner,
                    c.relrowsecurity AS rls_enabled,
                    c.relforcerowsecurity AS rls_enforced,
                    c.relkind
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_roles r ON r.oid = c.relowner
                WHERE c.relkind IN ('r', 'p', 'v', 'm')  -- regular, partitioned, view, matview
                AND n.nspname NOT IN ('pg_catalog', 'information_schema')
            """,

            # --- 9) COLUMNS (USED FOR SENSITIVE DATA CHECKS) ---
            "columns": """
                SELECT table_schema, table_name, column_name, data_type
                FROM information_schema.columns
                WHERE table_schema NOT IN ('pg_catalog', 'information_schema') LIMIT 10
            """,
        }

        results = {}
        # Ensure table_grants is a list for injecting artificial abnormal grant later if needed to test
        results["table_grants"] = results.get("table_grants", [])

        for key, query in queries.items():
            try:
                rows = await self.connection.fetch(query)
                results[key] = [dict(row) for row in rows]
            except Exception as e:
                # Store as an empty list but log the error text separately
                results[key] = []
                results[f"{key}_error"] = str(e)

        return results

    async def collect_normal_grants(self, output_file: str = "postgresql_normal_grants.json") -> dict:
        """
        Collect the baseline/default grants from a freshly installed PostgreSQL database.
        Stores them as raw tuples so the analyzer can compare and omit these normal grants.
        """
        queries = {
            "normal_table_grants": """
                SELECT grantee, table_schema, table_name, privilege_type, is_grantable
                FROM information_schema.role_table_grants
                WHERE grantee='PUBLIC'
            """,
            "normal_column_grants": """
                SELECT grantee, table_schema, table_name, column_name, privilege_type, is_grantable
                FROM information_schema.role_column_grants
                WHERE grantee='PUBLIC'
            """,
            "normal_routine_grants": """
                SELECT grantee, routine_schema, routine_name, privilege_type, is_grantable
                FROM information_schema.role_routine_grants
                WHERE grantee='PUBLIC'
            """,
            "normal_usage_grants": """
                SELECT grantee, object_schema, object_name, object_type, privilege_type, is_grantable
                FROM information_schema.role_usage_grants WHERE grantee='PUBLIC'
            """,
            "normal_udt_grants": """
                SELECT grantee, udt_schema, udt_name, privilege_type, is_grantable
                FROM information_schema.role_udt_grants WHERE grantee='PUBLIC'
            """,
            "normal_roles": """
                SELECT rolname, rolsuper, rolcreaterole, rolcreatedb,
                    rolcanlogin, rolreplication, rolbypassrls,
                    COALESCE(rolvaliduntil::text, 'never') AS rolvaliduntil
                FROM pg_roles WHERE pg_roles.rolname LIKE 'pg_%';
            """,
            "normal_role_memberships": """
                SELECT
                    pg_get_userbyid(roleid) AS role_name,
                    pg_get_userbyid(member) AS member_name,
                    pg_get_userbyid(grantor) AS grantor_name,
                    admin_option
                FROM pg_auth_members
            """,
            "normal_table_security": """
                SELECT
                    c.oid::regclass::text AS table_name,
                    n.nspname AS schema_name,
                    r.rolname AS owner,
                    c.relrowsecurity AS rls_enabled,
                    c.relforcerowsecurity AS rls_enforced,
                    c.relkind
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_roles r ON r.oid = c.relowner
                WHERE c.relkind IN ('r', 'p', 'v', 'm')  -- regular, partitioned, view, matview
                AND n.nspname NOT IN ('pg_catalog', 'information_schema')
            """,
            "normal_columns": """
                SELECT table_schema, table_name, column_name, data_type
                FROM information_schema.columns
                WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
            """,
            # Add other grant types if needed
        }

        normal_results = {}
        for key, query in queries.items():
            try:
                rows = await self.connection.fetch(query)
                # Store as list of tuples
                normal_results[key] = [tuple(row.values()) for row in rows]
            except Exception as e:
                normal_results[key] = []
                normal_results[f"{key}_error"] = str(e)

        # Convert tuples to lists so JSON is serializable
        serializable_results = {
            k: [list(t) for t in v] if isinstance(v, list) else v
            for k, v in normal_results.items()
        }
        serializable_results = make_serializable(serializable_results)
        try:
            # Save to JSON file
            Path(output_file).parent.mkdir(parents=True, exist_ok=True)
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(serializable_results, f, indent=2)

            print(f"Normal grants saved to {output_file}")
            return normal_results
        
        except Exception as e:
            print(e)