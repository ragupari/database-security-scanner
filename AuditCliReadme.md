## ⚙️ Management CLI — `manage.py`

The `manage.py` script provides a command-line interface (CLI) to help database audit operations such as collecting baseline grants from supported database engines.
It uses [**Typer**](https://typer.tiangolo.com/) for an intuitive and Pythonic CLI experience.

---

### 🧩 Overview

This CLI currently supports:

1. `collectnormalgrants`

* ✅ **PostgreSQL** (via `PostgresSQLDatabaseManagementSystem`)
* 🧱 *Future support*: MySQL, MSSQL, Oracle, etc.

Each database engine implements its own logic to collect *baseline (“normal”)* privileges from a clean instance.
These baselines are stored as `.json` files and used later to detect abnormal grants during auditing (scanning).

---

### 📦 Installation

Make sure you have Python 3.9+ and install dependencies:

```bash
pip install -r requirements.txt
```

If you’re developing locally and the CLI isn’t executable yet, run it via:

```bash
python -m cli.manage --help
```

---

### 🚀 Commands

#### 🧱 1. `collectnormalgrants`

Collects the default baseline (normal) privileges from a specific database engine and saves them as a JSON file.

**Usage:**

```bash
python -m cli.manage collectnormalgrants <database_engine> [OPTIONS]
```

**Example:**

```bash
python -m cli.manage collectnormalgrants postgresql --output-file baseline_postgres.json
```

**Arguments:**

| Argument          | Description                              | Required |
| ----------------- | ---------------------------------------- | -------- |
| `database_engine` | Database engine name (e.g. `postgresql`) | ✅ Yes    |

**Options:**

| Option          | Description                                                          | Default              |
| --------------- | -------------------------------------------------------------------- | -------------------- |
| `--output-file` | Path to the JSON file where collected baseline grants will be stored | `normal_grants.json` |

---

### 🧠 Example Output

```bash
✅ PostgreSQL baseline grants saved to baseline_postgres.json
```

And your `baseline_postgres.json` might look like:

```json
{
  "normal_table_grants": [
    ["PUBLIC", "pg_catalog", "pg_type", "SELECT", "NO"],
    ["PUBLIC", "pg_catalog", "pg_authid", "SELECT", "NO"]
  ],
  "normal_usage_grants": [
    ["PUBLIC", "pg_catalog", "default", "COLLATION", "USAGE", "NO"]
  ]
}
```

---

### ⚡️ Adding  `collectnormalgrants` for New Engines

To add a new database engine (like MySQL or MSSQL):

1. Implement a class in `classes/ConcreteDBMSs/<EngineName>DatabaseManagementSystem.py`
   with an async method:

   ```python
   async def collect_normal_grants(self, output_file: str) -> None:
       ...
   ```

2. Register it in the CLI registry inside `cli/manage.py`:

   ```python
   SUPPORTED_ENGINES = {
       "postgresql": PostgresSQLDatabaseManagementSystem,
       "mysql": MySQLDatabaseManagementSystem,
   }
   ```

Then run:

```bash
python -m cli.manage collectnormalgrants mysql
```

---

### 🧰 Tips for Development

* You can connect to your local or containerized database by modifying the default connection info in `cli/manage.py`
* The CLI uses `asyncio.run()` — so all DB interactions are non-blocking.
* T use this baseline data later during audits to automatically detect **abnormal privilege grants** move this to `resources` folder and use it in a proper `UserAuditChecker` under `UserAuditCheckers` folder

---
