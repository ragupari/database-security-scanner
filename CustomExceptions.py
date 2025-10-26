

class InvalidConfigError(Exception):
    """Raised when the PostgreSQL configuration file is invalid or too short."""
    def __init__(self, message: str, config_length: int):
        super().__init__(message)
        self.config_length = config_length

class InvalidSudoError(Exception):
    """Raised when the wrong sudo credentials given"""
    def __init__(self, message: str, config_length: int):
        super().__init__(message)