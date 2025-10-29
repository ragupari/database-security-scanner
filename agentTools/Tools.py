from langchain_community.tools import BaseTool
from pydantic import BaseModel, Field
from typing import Optional, Type, Dict, Any, ClassVar, Type

from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem

# Tool Input Schemas
class GetConfigFilesInput(BaseModel):
    description: str = Field(description="Description of what config files to get")

class GetVersionInput(BaseModel):
    description: str = Field(description="Description of why version info is needed")

class GetUserPermissionsInput(BaseModel):
    description: str = Field(description="Description of why user permissions are needed")

class GetTablesInput(BaseModel):
    description: str = Field(description="Description of why table information is needed")

class GetTableAttributesInput(BaseModel):
    tablename: str = Field(description="Name of the table to get attributes for")
    description: str = Field(description="Description of why table attributes are needed")

class SelectTableInput(BaseModel):
    tablename: str = Field(description="Name of the table to select from")
    limit: int = Field(description="Number of rows to return", default=10)
    description: str = Field(description="Description of why table data is needed")

# Tool Implementations with proper type annotations
class GetConfigFilesTool(BaseTool):
    name: ClassVar[str] = "get_config_files"
    description: ClassVar[str] = "Get database configuration files content for security analysis"
    args_schema: ClassVar[Type[BaseModel]] = GetConfigFilesInput
    
    # Declare the fields that Pydantic should ignore
    dbms: DatabaseManagementSystem = Field(exclude=True)  # Mark as excluded from serialization
    remote_args: Dict[str, Any] = Field(exclude=True)
    config_paths: Optional[list[str]] = Field(exclude=True)
    
    def __init__(self, dbms: DatabaseManagementSystem, remote_args: Dict[str, Any], config_paths: Optional[list[str]]):
        # Use super().__init__() to set the fields  
        super().__init__(dbms=dbms, remote_args=remote_args, config_paths=config_paths)

    def _run(self, description: str) -> str:
        return "Use async version of this tool"

    async def _arun(self, description: str) -> str:
        is_sudo_required = self.remote_args.get("is_sudo_required")
        if is_sudo_required != None:
            is_sudo_required = str(is_sudo_required).strip().lower() == "true"
        try:
            config_files = self.dbms.get_config_files(
                host=self.remote_args.get("host"),
                username=self.remote_args.get("username"), 
                password=self.remote_args.get("password"),
                provided_paths=self.config_paths,
                is_sudo_required= is_sudo_required
            )
            return f"Config files content:\n{config_files}"
        except Exception as e:
            return f"Error getting config files: {str(e)}"

class GetVersionDetailsTool(BaseTool):
    name: ClassVar[str] = "get_version_details"
    description: ClassVar[str] = "Get database version information for vulnerability assessment"
    args_schema: ClassVar[Type[BaseModel]] = GetVersionInput
    
    # Declare the fields that Pydantic should ignore
    dbms: DatabaseManagementSystem = Field(exclude=True)

    def __init__(self, dbms: DatabaseManagementSystem):
        # Use super().__init__() to set the fields
        super().__init__(dbms=dbms)

    def _run(self, description: str) -> str:
        return "Use async version"

    async def _arun(self, description: str) -> str:
        try:
            version_info = await self.dbms.get_version_details()
            return f"Version details:\n{version_info}"
        except Exception as e:
            return f"Error getting version details: {str(e)}"

class GetUserPermissionsTool(BaseTool):
    name: ClassVar[str] = "get_user_permissions" 
    description: ClassVar[str] = "Get database user permissions and access controls for security review"
    args_schema: ClassVar[Type[BaseModel]] = GetUserPermissionsInput

    # Declare the fields that Pydantic should ignore
    dbms: DatabaseManagementSystem = Field(exclude=True)

    def __init__(self, dbms: DatabaseManagementSystem):
        # Use super().__init__() to set the fields
        super().__init__(dbms=dbms)

    def _run(self, description: str) -> str:
        return "Use async version"

    async def _arun(self, description: str) -> str:
        try:
            permissions = await self.dbms.get_user_permissions()
            return f"User permissions:\n{permissions}"
        except Exception as e:
            return f"Error getting user permissions: {str(e)}"

class GetTablesTool(BaseTool):
    name: ClassVar[str] = "get_tables"
    description: ClassVar[str] = "Get list of all tables in the database"
    args_schema: ClassVar[Type[BaseModel]] = GetTablesInput

    # Declare the fields that Pydantic should ignore
    dbms: DatabaseManagementSystem = Field(exclude=True)

    def __init__(self, dbms: DatabaseManagementSystem):
        # Use super().__init__() to set the fields
        super().__init__(dbms=dbms)

    def _run(self, description: str) -> str:
        return "Use async version"

    async def _arun(self, description: str) -> str:
        try:
            tables = await self.dbms.get_tables()
            return f"Database tables:\n{tables}"
        except Exception as e:
            return f"Error getting tables: {str(e)}"

class GetTableAttributesTool(BaseTool):
    name: ClassVar[str] = "get_table_attributes"
    description: ClassVar[str] = "Get column names and data types for a specific table"
    args_schema: ClassVar[Type[BaseModel]] = GetTableAttributesInput

    # Declare the fields that Pydantic should ignore
    dbms: DatabaseManagementSystem = Field(exclude=True)

    def __init__(self, dbms: DatabaseManagementSystem):
        # Use super().__init__() to set the fields
        super().__init__(dbms=dbms)

    def _run(self, tablename: str, description: str) -> str:
        return "Use async version"

    async def _arun(self, tablename: str, description: str) -> str:
        try:
            attributes = await self.dbms.get_table_attributes(tablename)
            return f"Table '{tablename}' attributes:\n{attributes}"
        except Exception as e:
            return f"Error getting table attributes: {str(e)}"

class SelectTableTool(BaseTool):
    name: ClassVar[str] = "select_table_data"
    description: ClassVar[str] = "Select sample data from a specific table for analysis"
    args_schema: ClassVar[Type[BaseModel]] = SelectTableInput

    # Declare the fields that Pydantic should ignore
    dbms: DatabaseManagementSystem = Field(exclude=True)

    def __init__(self, dbms: DatabaseManagementSystem):
        # Use super().__init__() to set the fields
        super().__init__(dbms=dbms)

    def _run(self, tablename: str, limit: int = 10, description: str = "") -> str:
        return "Use async version"

    async def _arun(self, tablename: str, limit: int = 10, description: str = "") -> str:
        try:
            data = await self.dbms.select_table(tablename, limit)
            return f"Sample data from '{tablename}' (limit {limit}):\n{data}"
        except Exception as e:
            return f"Error selecting table data: {str(e)}"

class SecurityBestPracticesTool(BaseTool):
    name: ClassVar[str] = "security_best_practices"
    description: ClassVar[str] = "Get security best practices and compliance requirements for database security"
    args_schema: ClassVar[Type[BaseModel]] = BaseModel

    def _run(self) -> str:
        security_guide = """
        POSTGRESQL SECURITY BEST PRACTICES:
        
        AUTHENTICATION:
        - Use strong password encryption (scram-sha-256)
        - Implement certificate-based authentication
        - Restrict connection methods in pg_hba.conf
        
        AUTHORIZATION:
        - Follow principle of least privilege
        - Regularly review user permissions
        - Limit superuser access
        
        ENCRYPTION:
        - Enable SSL/TLS for connections
        - Encrypt sensitive data at rest
        - Use encrypted connections for replication
        
        AUDITING:
        - Enable comprehensive logging
        - Monitor failed login attempts
        - Log all DDL and DML statements
        """
        return security_guide

    async def _arun(self) -> str:
        return self._run()