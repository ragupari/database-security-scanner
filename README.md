# Database Security Scanner

This project is a tool designed to scan and enumerate databases for weak or default credentials. It attempts to connect to a given database host using a list of common usernames and passwords and reports valid credentials found.

---

## Features
- Enumerates usernames and passwords against a target PostgreSQL server
- Supports specifying host, port, and database name
- Easily extendable credential lists (via JSON file or request input)
- Uses async connections for efficiency

---

## Initial Setup & Usage

### 1. Install dependencies
```bash
    pip install -r requirements.txt
```

### 2. Credentials List
You can store your username and password lists in a JSON file pointed by the environment variable CREDENTIALS_JSON_PATH or modify it directly in the code.

JSON file should follow below structure to work out of the box. A dummy list available in `"./resources/credentials.json"`
```bash
    {
        "usernames": ["vulnuser", "postgres", "admin", "user", "testuser"],
        "passwords": ["password", "123456", "admin", "letmein", "123", "weakpass", "testpass"]
    }
```

### 3. Add environment variables
see .env.example file

```bash
    CREDENTIALS_JSON_PATH=<path to above password list>
```

### 4. Run the FastAPI app

```bash
    uvicorn main:app --reload
```

### 5. Test it out
Navigate to http://127.0.0.1:8000/docs

## Running tests

### Example
```bash
    python -m unittest tests/hash_detector_test.py
```

## API Endpoints Example
### V1 endpoint request example
```json
{
    "engine": "mysql",
    "connection": {
        "host": "localhost",
        "port": 3306,
        "user": "",
        "password": "",
        "database": ""
    },
    "checks": [
        // Supported Checks
        "D1_PII_DATA",
        "V1_SUPPORTED_VERSION"
    ],
    "timeout_sec": 0
}
```

For actual example see [APIExamples.md](./APIExamples.md)

## Additional Notes

### Start vulnerable Postgres Database
```bash
    pg_ctl -D <./path to postgres data directory>  start
```

### Database connection URL format
```bash
    postgresql://<username>:<password>@<host>:<port>/<database_name>
    postgresql://vulnuser:12345@localhost:5433/vuln_db
```

### Notes
- Make sure PostgreSQL is configured to require passwords (i.e., md5 authentication in pg_hba.conf).
- This tool is intended for authorized testing only.
- Extend the credential lists as needed for better coverage.