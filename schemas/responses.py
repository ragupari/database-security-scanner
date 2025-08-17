from pydantic import BaseModel
from typing import List, Optional

from schemas.types import Credential, DBMetaData, NotSecurePasswordField


class EnumerateSuccessResponse(BaseModel):
    status: str
    valid_credentials: List[Credential]


class PasswordScanSuccessResponse(BaseModel):
    status: str
    not_secure_password_columns: list[NotSecurePasswordField]


class ErrorResponse(BaseModel):
    detail: str
