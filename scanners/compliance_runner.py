import time, uuid
from typing import List, Dict, Any, Tuple
from scans.base_test import BaseTest
from schemas.requests import CheckResult
from scans.scan_db_version import SupportedVersionTest
from scans.scan_PII_data import PiiDataTest

# register tests here
REGISTERED_TESTS : dict[str, BaseTest] = {
    "V1_SUPPORTED_VERSION": SupportedVersionTest(),
    "D1_PII_DATA": PiiDataTest()
    # add more later: "J1_TLS": TlsRequiredTest(), ...
}

def run_checks(conn, requested_check_ids: List[str] | None) -> List[CheckResult]:
    checks = REGISTERED_TESTS
    if requested_check_ids:
        checks = {cid: REGISTERED_TESTS[cid] for cid in requested_check_ids if cid in REGISTERED_TESTS}

    results: List[CheckResult] = []
    context: Dict[str, Any] = {}  # shared context if needed later
    for test in checks.values():
        try:
            results.append(test.run(conn, context))
        except Exception as e:
            results.append(CheckResult(
                check_id=getattr(test, "check_id", "UNKNOWN"),
                status="ERROR",
                message=f"{type(e).__name__}: {e}",
                evidence={},
                severity="high"
            ))
    return results

def summarize(results: List[CheckResult]) -> Dict[str, int]:
    s = {"pass":0, "warn":0, "fail":0, "error":0}
    for r in results:
        s[r.status.lower()] += 1
    return s

def create_scan_metadata(target: str) -> Tuple[str, str]:
    started = time.time()
    return str(uuid.uuid4()), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started))
