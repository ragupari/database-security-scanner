# Interfaces
import inspect
import re
from collections import Counter
from typing import List, Optional
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from schemas.types import NotSecurePasswordField, NotSecureSaltField, PasswordFieldInfo
from utils.hash_detector import detect_hash, shannon_entropy


class IHashedPasswordCheckStrategy:
    async def isHashed(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        raise NotImplementedError
    
class ISaltedPasswordCheckStrategy:
    async def isSalted(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> bool:
        raise NotImplementedError

# 
class PasswordCheckStrategy(IHashedPasswordCheckStrategy, ISaltedPasswordCheckStrategy):
    async def isHashed(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        raise NotImplementedError

    async def isSalted(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecureSaltField]:
        # Check if password has salt value stored with it.
        pass


# Concrete class
class BrutePasswordCheckStrategy(PasswordCheckStrategy):
    async def isHashed(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        try:
            if len(passwordFieldInfo) == 0:
                return []
            notSecure : list[NotSecurePasswordField] = []
            i = 0
            for info in passwordFieldInfo:
                data = await dbms.select_table(tableName=info.table, limit=5)
                if len(data) > 0:
                    password = str(data[0].get(info.password_column))
                    if password != None and len(password) > 0:
                        reslut = detect_hash(password)
                        if reslut.type == "unknown":
                            notSecure.append(NotSecurePasswordField(table=info.table, password_column=info.password_column, confidence=info.confidence, detection_result=reslut))
            return notSecure
        except Exception as e:
            current_func = inspect.currentframe().f_code.co_name
            trace = inspect.trace()
            print(f"Error occured in {current_func}", e, trace, sep="\n")

    async def isSalted(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecureSaltField]:
        """
        Analyze password fields to determine if values are hashed and whether salts are used.
        Returns list of NotSecureSaltField for fields that look insecure (plaintext, unsalted, static salt, weak params).
        """
        SAMPLE_LIMIT = 20
        UNIQUE_RATIO_THRESHOLD = 0.6   # if unique hashes less than this, suspect unsalted/shared passwords
        ENTROPY_THRESHOLD_PLAINTEXT = 3.5  # below this for short strings -> likely plaintext
        findings: List[NotSecureSaltField] = []

        try:
            if not passwordFieldInfo:
                return []

            for info in passwordFieldInfo:
                table = info.table
                col = info.password_column

                # 1) sample rows
                try:
                    rows = await dbms.select_table(tableName=table, limit=SAMPLE_LIMIT)
                except Exception as e:
                    # couldn't sample; skip with unknown detection result
                    findings.append(NotSecureSaltField(
                        table=table,
                        password_column=col,
                        confidence=0.0,
                        detection_result={"status": "UNKNOWN", "reason": f"sampling_failed: {str(e)}"}
                    ))
                    continue

                values = []
                for r in rows:
                    v = r.get(col)
                    if v is None:
                        continue
                    vs = str(v).strip()
                    if vs != "":
                        values.append(vs)

                if not values:
                    # no sample data found
                    continue

                # 2) basic stats
                unique_vals = set(values)
                uniqueness_ratio = len(unique_vals) / len(values) if values else 0.0
                entropies = [shannon_entropy(str(v)) for v in values]
                avg_entropy = sum(entropies) / len(entropies)

                # 3) detect formats per-sample
                formats = [detect_hash_format(str(v)) for v in values]
                formats_count = Counter(formats)

                # 4) check for bcrypt/argon2 presence (these embed salt -> good)
                if formats_count.get("bcrypt", 0) > 0:
                    # check bcrypt cost if available
                    costs = [_parse_bcrypt_cost(str(v)) for v in values if detect_hash_format(str(v)) == "bcrypt"]
                    costs = [c for c in costs if c is not None]
                    min_cost = min(costs) if costs else None
                    notes = ["bcrypt detected; salt is embedded"]
                    severity = "PASS"
                    if min_cost and min_cost < 10:
                        notes.append(f"bcrypt cost low ({min_cost}) -> consider increasing rounds")
                        severity = "WARN"
                    detection = {
                        "status": "HASHED_SALTED_EMBEDDED",
                        "algorithm": "bcrypt",
                        "costs_sample": costs,
                        "salted": True,
                        "evidence": {
                            "sample_masked": [mask_value(v) for v in values[:3]],
                            "uniqueness_ratio": uniqueness_ratio,
                            "avg_entropy": avg_entropy,
                        },
                        "notes": notes
                    }
                    # bcrypt with reasonable cost -> normally OK, don't add to findings unless weak
                    if severity != "PASS":
                        findings.append(NotSecureSaltField(table=table, password_column=col, confidence=0.6, detection_result=detection))
                    continue  # done for this column

                if formats_count.get("argon2", 0) > 0:
                    # argon2 detected -> salted embedded
                    detection = {
                        "status": "HASHED_SALTED_EMBEDDED",
                        "algorithm": "argon2",
                        "salted": True,
                        "evidence": {
                            "sample_masked": [mask_value(v) for v in values[:3]],
                            "uniqueness_ratio": uniqueness_ratio,
                            "avg_entropy": avg_entropy,
                        },
                        "notes": ["argon2 detected; embedded salt"]
                    }
                    # assume argon2 OK (could parse params if needed)
                    findings.append(NotSecureSaltField(table=table, password_column=col, confidence=0.9, detection_result=detection)) if False else None
                    # do NOT flag as insecure by default; continue to next
                    continue

                # 5) search for sibling salt column names
                try:
                    cols = await dbms.get_table_columns(table)
                except Exception:
                    cols = []
                salt_candidates = [c for c in cols if isinstance(c, str) and "salt" in c.lower()]

                if salt_candidates:
                    # sample the salt column values
                    salt_col = salt_candidates[0]
                    salt_vals = []
                    for r in rows:
                        sv = r.get(salt_col)
                        if sv is None: continue
                        salt_vals.append(str(sv))
                    salt_unique = len(set(salt_vals)) if salt_vals else 0
                    salt_count = len(salt_vals)
                    salt_uniqueness_ratio = (salt_unique / salt_count) if salt_count else 0.0

                    # evaluate salt strength heuristics
                    salt_entropy = sum(shannon_entropy(s) for s in salt_vals) / salt_count if salt_count else 0.0
                    detection = {
                        "status": "HASHED_WITH_SEPARATE_SALT",
                        "salt_column": salt_col,
                        "salt_uniqueness_ratio": salt_uniqueness_ratio,
                        "salt_sample_masked": [mask_value(v) for v in salt_vals[:3]],
                        "evidence": {
                            "sample_masked": [mask_value(v) for v in values[:3]],
                            "uniqueness_ratio": uniqueness_ratio,
                            "avg_entropy": avg_entropy,
                        },
                        "notes": []
                    }
                    # static/weak salt
                    if salt_uniqueness_ratio < 0.8 or salt_entropy < 3.0:
                        detection["notes"].append("salt appears constant or low-entropy -> insecure")
                        findings.append(NotSecureSaltField(table=table, password_column=col, confidence=0.6, detection_result=detection))
                        continue
                    else:
                        # salted per-row looks OK; mark as safe (no finding)
                        continue

                # 6) if values look like raw hex (md5/sha) without adjacent salt -> warn
                if all(f in ("md5", "sha1", "sha256", "hex_blob") for f in formats):
                    notes = []
                    if uniqueness_ratio < UNIQUE_RATIO_THRESHOLD:
                        notes.append("many duplicate hashes for different rows -> likely unsalted or same passwords reused")
                        findings.append(NotSecureSaltField(
                            table=table,
                            password_column=col,
                            confidence=0.9,
                            detection_result={
                                "status": "HASHED_POSSIBLE_UNSALTED",
                                "algorithm_candidates": list(set(formats)),
                                "uniqueness_ratio": uniqueness_ratio,
                                "avg_entropy": avg_entropy,
                                "evidence": {"sample_masked": [mask_value(v) for v in values[:3]]},
                                "notes": notes
                            }
                        ))
                        continue
                    else:
                        # hashed but unknown salt provenance -> medium severity
                        findings.append(NotSecureSaltField(
                            table=table,
                            password_column=col,
                            confidence=0.5,
                            detection_result={
                                "status": "HASHED_UNKNOWN_SALT",
                                "algorithm_candidates": list(set(formats)),
                                "uniqueness_ratio": uniqueness_ratio,
                                "avg_entropy": avg_entropy,
                                "evidence": {"sample_masked": [mask_value(v) for v in values[:3]]},
                                "notes": ["hash-like values present but no salt column found; manual review recommended"]
                            }
                        ))
                        continue

                # 7) plaintext or weak-encoded detection
                # short length and low entropy -> likely plaintext
                if any((len(str(v)) < 60 and shannon_entropy(str(v)) < ENTROPY_THRESHOLD_PLAINTEXT) for v in values):
                    findings.append(NotSecureSaltField(
                        table=table,
                        password_column=col,
                        confidence=0.99,
                        detection_result={
                            "status": "PLAINTEXT",
                            "evidence": {"sample_masked": [mask_value(v) for v in values[:3]]},
                            "notes": ["sample values look like plaintext or weak encoding (low entropy)"]
                        }
                    ))
                    continue

                # 8) unknown but high entropy -> possibly hashed but cannot confirm salt -> warn
                if avg_entropy > 4.0:
                    findings.append(NotSecureSaltField(
                        table=table,
                        password_column=col,
                        confidence=0.4,
                        detection_result={
                            "status": "UNKNOWN_POSSIBLE_HASH",
                            "uniqueness_ratio": uniqueness_ratio,
                            "avg_entropy": avg_entropy,
                            "evidence": {"sample_masked": [mask_value(v) for v in values[:3]]},
                            "notes": ["High entropy, looks like hash/blob but no clear algorithm/salt found"]
                        }
                    ))
                    continue

                # default: insufficient evidence -> skip
                continue

            return findings

        except Exception as e:
            # Log with stack trace info for debugging (do not leak sensitive info in production)
            current_func = inspect.currentframe().f_code.co_name
            trace = inspect.trace()
            print(f"Error occured in {current_func}", e, trace, sep="\n")
            # return whatever findings we accumulated so far
            return findings


class RegexPasswordCheckStrategy(PasswordCheckStrategy):
    async def isHashed(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        # Check if password matches known hash regex (bcrypt, sha256, etc.)
        # what if you want to sample some data and check length of them
        pass

    async def isSalted(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        # Check if password has salt value stored with it.
        pass


class AIPasswordCheckStrategy(PasswordCheckStrategy):
    async def isHashed(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        # Check if password matches known hash regex (bcrypt, sha256, etc.)
        # what if you want to sample some data and check length of them
        pass

    async def isSalted(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        # Check if password has salt value stored with it.
        pass

# --- Helpers ---
BCRYPT_RE = re.compile(r"^\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}$")
ARGON2_RE = re.compile(r"^\$argon2(id|i|d)\$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+=*$")

def detect_hash_format(s: str) -> str:
    if not s or not isinstance(s, str):
        return "empty"
    s = s.strip()
    if BCRYPT_RE.match(s):
        return "bcrypt"
    if s.startswith("$argon2"):
        return "argon2"
    low = s.lower()
    if "pbkdf2" in low or "pbkdf2" in s:
        return "pbkdf2"
    if HEX_RE.match(s):
        L = len(s)
        if L == 32:
            return "md5"
        if L == 40:
            return "sha1"
        if L == 64:
            return "sha256"
        return "hex_blob"
    if BASE64_RE.match(s) and len(s) > 20:
        return "base64_blob"
    # fallback: looks random? check char set + length heuristics later
    return "unknown"


def mask_value(s: str, keep=4) -> str:
    if s is None:
        return ""
    s = str(s)
    if len(s) <= keep * 2:
        return "<masked>"
    return f"{s[:keep]}...{s[-keep:]}"

def _parse_bcrypt_cost(s: str) -> Optional[int]:
    m = BCRYPT_RE.match(s)
    if not m:
        return None
    try:
        return int(m.group(1))
    except Exception:
        return None