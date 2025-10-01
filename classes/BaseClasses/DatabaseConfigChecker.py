
from typing import Optional


class DatabaseConfigChecker():
    def check_config(self, host: str, username: str, password:str, provided_paths: Optional[list[str]] = None) -> dict[str, bool]:
        """Analyze config string and return findings"""
        pass