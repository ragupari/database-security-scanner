from pydantic import BaseModel
from typing import Any, Dict, List, Optional

from schemas.enums import HashType

class Credential(BaseModel):
    username: str
    password: str

class DBMetaData(BaseModel):
    tables: list[str]
    table_attributes: dict

class PasswordFieldInfo(BaseModel):
    table: str
    password_column: str
    confidence : float
    salt_column: Optional[str] = None

class DetectionResult(BaseModel):
    type: HashType
    confidence: float  # 0.0 - 1.0
    reasons: List[str]
    normalized: Optional[str] = None

class NotSecurePasswordField(BaseModel):
    table: str
    password_column: str
    confidence : float
    detection_result: Optional[DetectionResult]

class NotSecureSaltField(BaseModel):
    table: str
    password_column: str
    confidence : float
    detection_result: Dict[str, Any]