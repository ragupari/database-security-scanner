import time, uuid
from typing import List, Dict, Any, Optional, Tuple
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from scans.ConfigFilesScan import ConfigFilesScan
from classes.BaseClasses.BaseScan import BaseScan
from scans.BrutePasswordFieldScan import BrutePasswordFieldScan
from schemas.requests import CheckResult
from scans.DatabaseVersionScan import DatabaseVersionScan
from scans.PiiDataScan import PiiDataScan

# register tests here
REGISTERED_TESTS : dict[str, BaseScan] = {
    "V1_SUPPORTED_VERSION": DatabaseVersionScan(),
    "D1_PII_DATA": PiiDataScan(),
    "BRUTE_PASSWORD_FIELD_SCAN": BrutePasswordFieldScan(),
    "CONFIG_FILES_SCAN": ConfigFilesScan()
    # add more later: "J1_TLS": TlsRequiredTest(), ...
}

async def run_checks(dbms : DatabaseManagementSystem , requested_check_ids: List[str] | None, args: Optional[Dict[str, Any]]) -> List[CheckResult]:
    checks = REGISTERED_TESTS
    if requested_check_ids:
        checks = {cid: REGISTERED_TESTS[cid] for cid in requested_check_ids if cid in REGISTERED_TESTS}
        
    results: List[CheckResult] = []
    context: Dict[str, Any] = {}
    for test in checks.values():
        try:
            results.append(await test.run(dbms, context, args))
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
