from pydantic import BaseModel
from typing import List, Optional , Dict ,Any

from schemas.types import Credential, DBMetaData, NotSecurePasswordField


class EnumerateSuccessResponse(BaseModel):
    status: str
    valid_credentials: List[Credential]


class PasswordScanSuccessResponse(BaseModel):
    status: str
    not_secure_password_columns: list[NotSecurePasswordField]

class ConfigScanSuccessResponse(BaseModel):
    status: str
    result: dict[str, bool]

class UserAuditResponse(BaseModel):
    status:str
    engine:str
    target:str
    results: Dict[str, Any]

class ErrorResponse(BaseModel):
    detail: str
