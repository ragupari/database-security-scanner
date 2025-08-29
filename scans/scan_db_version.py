import re
from datetime import date, timedelta
from typing import Dict, Any
from classes.BaseClasses.base_test import BaseTest
from schemas.requests import CheckResult
from config import SUPPORT_MATRIX, EOL_WARN_DAYS



def _detect_engine(version_comment: str) -> str:
    vc = (version_comment or "").lower()
    if "mariadb" in vc:
        return "mariadb"
    return "mysql"

def _major_minor(version_string: str) -> str:
    m = re.search(r"(\d+)\.(\d+)", version_string or "")
    return f"{m.group(1)}.{m.group(2)}" if m else version_string

class SupportedVersionTest(BaseTest):
    check_id = "V1_SUPPORTED_VERSION"

    def run(self, conn, context: Dict[str, Any]) -> CheckResult:
        with conn.cursor() as cur:
            cur.execute("SELECT @@version AS v, @@version_comment AS vc;")
            v, vc = cur.fetchone()
        engine = _detect_engine(vc)
        line = _major_minor(v)

        eol_str = SUPPORT_MATRIX.get(engine, {}).get(line) \
                  or SUPPORT_MATRIX.get(engine, {}).get(line.split('.')[0])
        if not eol_str:
            return CheckResult(
                check_id=self.check_id,
                status="FAIL",
                message="Unknown lifecycle: not in support matrix",
                evidence={"engine": engine, "line": line, "version_string": v, "version_comment": vc},
                article_refs=["Art32"],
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
                evidence={"engine": engine, "line": line, "eol_date": eol.isoformat(), "version_string": v, "version_comment": vc},
                article_refs=["Art32"],
                severity="high"
            )
        if eol <= today + timedelta(days=EOL_WARN_DAYS):
            return CheckResult(
                check_id=self.check_id,
                status="WARN",
                message=f"Within {EOL_WARN_DAYS} days of EOL ({eol.isoformat()})",
                evidence={"engine": engine, "line": line, "eol_date": eol.isoformat(), "version_string": v, "version_comment": vc},
                article_refs=["Art32"],
                severity="medium"
            )
        return CheckResult(
            check_id=self.check_id,
            status="PASS",
            message=f"Supported until {eol.isoformat()}",
            evidence={"engine": engine, "line": line, "eol_date": eol.isoformat(), "version_string": v, "version_comment": vc},
            article_refs=["Art32"],
            severity="medium"
        )
