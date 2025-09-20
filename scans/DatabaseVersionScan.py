import re
from datetime import date, timedelta
from typing import Dict, Any, Optional
from classes.BaseClasses.BaseScan import BaseScan
from schemas.requests import CheckResult
from config import EOL_WARN_DAYS
from utils.EOL_fetcher import fetch_version_eol_data

# fetch EOL data at module load time
SUPPORT_MATRIX = fetch_version_eol_data()


engines = ["mysql", "mariadb", "postgres", "sqlite"]
def detect_engine(version_comment: str, engines: list[str]) -> str:
    """
    Detects the database engine from a version comment.

    Args:
        version_comment (str): The version comment string from the DB.
        engines (list[str]): List of engines to check for (case-insensitive).

    Returns:
        str: The detected engine, or "unknown" if none matched.
    """
    vc = (version_comment or "").lower()
    for engine in engines:
        if engine.lower() in vc:
            return engine.lower()
    return "unknown"

def _major_minor(version_string: str) -> str:
    m = re.search(r"(\d+)\.(\d+)", version_string or "")
    return f"{m.group(1)}.{m.group(2)}" if m else version_string

class DatabaseVersionScan(BaseScan):
    check_id = "V1_SUPPORTED_VERSION"

    async def run(self, dbms, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> CheckResult:
        versionDetails = await dbms.get_version_details()

        version_comment=versionDetails.get("version_comment") 
        version_string=versionDetails.get("version")

        engine = detect_engine(version_comment, engines)
        version = _major_minor(version_string)

        eol_str = SUPPORT_MATRIX.get(engine, {}).get(version) \
                  or SUPPORT_MATRIX.get(engine, {}).get(version.split('.')[0])
        if not eol_str:
            return CheckResult(
                check_id=self.check_id,
                status="FAIL",
                message="Unknown lifecycle: not in support matrix",
                evidence={"engine": engine, "line": version, "version_string": version_string, "version_comment": version_comment},
                article_refs=["Art. 25 GDPR Data protection by design and by default"],
                severity="high"
            )

        y,m,d = [int(x) for x in eol_str.split("-")]
        eol = date(y, m, d)
        today = date.today()

        if eol < today:
            return CheckResult(
                check_id=self.check_id,
                status="FAIL",
                message=f"EOL reached on {eol.isoformat()}",
                evidence={"engine": engine, "line": version, "version_string": version_string, "version_comment": version_comment},
                article_refs=["Art. 25 GDPR Data protection by design and by default"],
                severity="high"
            )
        if eol <= today + timedelta(days=EOL_WARN_DAYS):
            return CheckResult(
                check_id=self.check_id,
                status="WARN",
                message=f"Within {EOL_WARN_DAYS} days of EOL ({eol.isoformat()})",
                evidence={"engine": engine, "line": version, "version_string": version_string, "version_comment": version_comment},
                article_refs=["Art. 25 GDPR Data protection by design and by default"],
                severity="medium"
            )
        return CheckResult(
            check_id=self.check_id,
            status="PASS",
            message=f"Supported until {eol.isoformat()}",
            evidence={"engine": engine, "line": version, "version_string": version_string, "version_comment": version_comment},
            article_refs=["Art. 25 GDPR Data protection by design and by default"],
            severity="medium"
        )
