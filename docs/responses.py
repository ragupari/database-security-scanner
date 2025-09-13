from schemas.responses import ConfigScanSuccessResponse, EnumerateSuccessResponse, ErrorResponse, PasswordScanSuccessResponse

db_login_responses = {
    200: {
        "description": "Valid credentials found",
        "model": EnumerateSuccessResponse
    },
    401: {
        "description": "Unauthorized",
        "model": ErrorResponse
    },
    500: {
        "description": "Internal server error",
        "model": ErrorResponse
    }
}


db_password_scan_responses = {
    200: {
        "description": "Scan Success",
        "model": PasswordScanSuccessResponse
    },
    401: {
        "description": "Unauthorized",
        "model": ErrorResponse
    },
    500: {
        "description": "Internal server error",
        "model": ErrorResponse
    }
}

db_config_scan_responses = {
    200: {
        "description": "Scan Success",
        "model": ConfigScanSuccessResponse
    },
    401: {
        "description": "Unauthorized",
        "model": ErrorResponse
    },
    500: {
        "description": "Internal server error",
        "model": ErrorResponse
    }
}