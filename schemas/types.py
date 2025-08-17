from pydantic import BaseModel
from typing import Optional


class Credential(BaseModel):
    username: str
    password: str

class DBMetaData(BaseModel):
    tables: list[str]
    table_attributes: dict

class PasswordFieldInfo(BaseModel):
    table: str
    password_column: str
    salt_column: Optional[str] = None

class NotSecurePasswordField(BaseModel):
    table: str
    password_column: str