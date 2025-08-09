import re

def sanitize_identifier(name: str, allowed_names: set = None) -> str:
    """
    Sanitize and validate a SQL identifier (table or column name).
    1) If allowed_names is provided, checks if name is in the whitelist.
    2) Else validates name against allowed pattern: letters, digits, underscore only.
    Raises ValueError if invalid.
    """
    if allowed_names:
        if name not in allowed_names:
            raise ValueError(f"Identifier '{name}' not in allowed list.")
        return name
    
    # Validate format: letters, digits, underscore, no spaces, start with letter or underscore
    if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', name):
        raise ValueError(f"Invalid identifier format: {name}")
    
    return name