from typing import Optional

class DatabaseManagementSystem():
    def __init__(self):
        self.engine : str | None = None
        self.dbname : str | None = None
        
        # self.databases : list[str] | None = None for multiple database scan
        self.tables : list[str] | None = None
        self.tables_attribute : dict | None = None

        

        # Connection-related instance variable
        self.connection = None

    async def connect_with_password(self):
        raise NotImplementedError

    async def connect_with_keys(self):
        raise NotImplementedError
    
    def get_dbname(self):
        raise NotImplementedError
    
    async def close_connection(self):
        raise NotImplementedError
    
    async def fetch_tables(self):
        raise NotImplementedError
    
    async def fetch_tables_attributes(self):
        raise NotImplementedError    
    
    async def get_tables(self):
        raise NotImplementedError
    
    def get_engine(self):
        raise NotImplementedError

    async def get_table_attributes(self, tablename):
        raise NotImplementedError

    async def get_tables_attributes(self, tablename):
        raise NotImplementedError
    
    async def select_table(self, tableName: str, limit: str) -> list[dict]:
        raise NotImplementedError

    def find_config_paths(self, provided_paths: Optional[list[str]] = None) -> list[str]:
        """Return the path to the configuration file (default if not provided)."""
        raise NotImplementedError

    def get_config_files(self) -> dict[str, str]:
        """Return the raw config file contents as a string"""
        raise NotImplementedError
    
    async def get_version_details(self) -> dict:
        """Return the version, version comments as dict"""
        raise NotImplementedError
    
    async def get_user_permissions(self) -> dict:
        """Return the users and their access"""
        raise NotImplementedError


