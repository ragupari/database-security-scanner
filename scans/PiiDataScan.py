import re
import math
from typing import Dict, Any, List, Optional, Tuple
from classes.BaseClasses.BaseScan import BaseScan
from schemas.requests import CheckResult

# --- Config knobs ---
SAMPLE_SIZE = 500
ENTROPY_THRESHOLD = 4.2  # bits/char: higher => more random looking
HASH_LENGTHS = {32, 40, 44, 64}  # md5, sha1, base64(32), sha256

# Column name heuristics
NAME_REGEXES = [
    r'(?i)(first_?name|last_?name|full_?name|fname|lname|name$)',
    r'(?i)(email)',
    r'(?i)(phone|mobile|contact|tel)',
    r'(?i)(nic|national_?_?id|nid|ssn|passport|id_?number|idno)',
    r'(?i)(dob|birth|birthday|age)',
    r'(?i)(gender|sex)',
    r'(?i)(address|street|lane|city|state|province|zip|postal|postcode|country)',
    r'(?i)(geo|lat|latitude|lon|lng|longitude|location)',
    r'(?i)(ip(_?addr(ess)?)?|ipv4|ipv6|mac)',
    r'(?i)(credit|card|cc|pan|iban|bank|account|swift|ifsc)',
    r'(?i)(medical|health|diagnos(is|es)|allergy|blood|prescription|disease)',
    r'(?i)(religion|ethnic|race|politic|union|biometric|genetic)',
    r'(?i)(photo|image|face|finger|voice)'
]

# Content validators (plaintext signals)
VALIDATORS = {
    "email": re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$'),
    "nic_lk": re.compile(r'^(?:[0-9]{9}[VvXx]|[0-9]{12})$'),
    "phone_lk": re.compile(r'^(?:\+?94|0)7[0-9]{8}$'),
    "phone_generic": re.compile(r'^\+?[0-9][0-9\-\s]{7,20}$'),
    "passport_generic": re.compile(r'^[A-Za-z0-9]{6,12}$'),
    "ipv4": re.compile(r'^(?:25[0-5]|2[0-4][0-9]|[01]?\d?\d)(?:\.(?:25[0-5]|2[0-4][0-9]|[01]?\d?\d)){3}$'),
    "ipv6": re.compile(r'^([0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}$'),
    "mac": re.compile(r'^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$'),
    "base64ish": re.compile(r'^[A-Za-z0-9+/=]{20,}$'),
    "name_like": re.compile(r"^[A-Za-z][A-Za-z\-\'\s]{1,59}$"),
    "address_tokens": re.compile(r"(?i)(street|st\.?|road|rd\.?|lane|ln\.?|avenue|ave\.?|city|village|no\.?|apt|block)"),
    "cc_digits": re.compile(r'^[0-9]{13,19}$'),
}

# Types to scan
TEXTY_TYPES_MYSQL = {
    'varchar','char','text','tinytext','mediumtext','longtext','json','enum','set'
}
BINARY_TYPES_MYSQL = {'binary','varbinary','blob','tinyblob','mediumblob','longblob'}

TEXTY_TYPES_PG = {'character varying','varchar','character','char','text','json','jsonb','citext'}
BINARY_TYPES_PG = {'bytea'}


def _luhn_ok(num: str) -> bool:
    digits = ''.join(ch for ch in num if ch.isdigit())
    if not (13 <= len(digits) <= 19):
        return False
    tot, alt = 0, False
    for d in digits[::-1]:
        n = ord(d) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        tot += n
        alt = not alt
    return (tot % 10) == 0


def _entropy_per_char(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    H = 0.0
    for c in freq.values():
        p = c / n
        H -= p * math.log2(p)
    return H


def _flagged_by_name(colname: str) -> bool:
    return any(re.search(rx, colname) for rx in NAME_REGEXES)


def _is_texty(engine: str, dt: str) -> bool:
    dt = (dt or "").lower()
    if engine == "mysql":
        return any(dt.startswith(t) for t in TEXTY_TYPES_MYSQL)
    return dt in TEXTY_TYPES_PG


def _is_binary(engine: str, dt: str) -> bool:
    dt = (dt or "").lower()
    if engine == "mysql":
        return any(dt.startswith(t) for t in BINARY_TYPES_MYSQL)
    return dt in BINARY_TYPES_PG


def _quote(engine: str, ident: str) -> str:
    if engine == "mysql":
        return f"`{ident.replace('`','``')}`"
    return '"' + ident.replace('"', '""') + '"'


def _active_dbname(conn, engine: str) -> str:
    cur = conn.cursor()
    try:
        if engine == "mysql":
            cur.execute("SELECT DATABASE()")
        else:  # postgresql
            cur.execute("SELECT current_database()")
        row = cur.fetchone()
        return (row[0] or "").strip() if row else ""
    finally:
        cur.close()


def _fetch_columns(conn, engine: str, dbname: str) -> List[Dict[str, Any]]:
    # Ensure we have a database name; infer from connection if needed
    if not dbname:
        dbname = _active_dbname(conn, engine)
        if not dbname:
            raise RuntimeError("No database/schema specified and active DB could not be determined")

    cur = conn.cursor()
    try:
        if engine == "mysql":
            cur.execute("""
                SELECT c.TABLE_SCHEMA, c.TABLE_NAME, c.COLUMN_NAME, c.DATA_TYPE,
                       IFNULL(c.CHARACTER_MAXIMUM_LENGTH,0)
                FROM information_schema.columns c
                JOIN information_schema.tables t
                  ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
                WHERE c.TABLE_SCHEMA = %s
                  AND t.TABLE_TYPE = 'BASE TABLE'
            """, (dbname,))
        else:  # postgresql
            cur.execute("""
                SELECT c.table_schema, c.table_name, c.column_name, c.data_type,
                       COALESCE(c.character_maximum_length,0)
                FROM information_schema.columns c
                JOIN information_schema.tables t
                  ON t.table_schema = c.table_schema AND t.table_name = c.table_name
                WHERE c.table_catalog = %s
                  AND c.table_schema NOT IN ('pg_catalog','information_schema')
                  AND t.table_type = 'BASE TABLE'
            """, (dbname,))
        rows = cur.fetchall()
    finally:
        cur.close()

    return [
        dict(schema=r[0], table=r[1], column=r[2], data_type=r[3], char_len=int(r[4]))
        for r in rows
    ]


def _sample_column(conn, engine: str, schema: str, table: str, column: str, n: int) -> List[str]:
    qschema = _quote(engine, schema)
    qtable = _quote(engine, table)
    qcol = _quote(engine, column)
    sql = f"SELECT {qcol} FROM {qschema}.{qtable} WHERE {qcol} IS NOT NULL LIMIT %s"
    cur = conn.cursor()
    cur.execute(sql, (n,))
    vals: List[str] = []
    for (v,) in cur.fetchall():
        if v is None:
            continue
        if isinstance(v, bytes):
            try:
                v = v.decode('utf-8', 'ignore')
            except Exception:
                v = ""
        else:
            v = str(v)
        vals.append(v)
    cur.close()
    return vals


def _pattern_hits(vals: List[str]) -> Dict[str, int]:
    hits = {
        k: 0
        for k in [
            "email",
            "nic_lk",
            "phone",
            "passport",
            "ipv4",
            "ipv6",
            "mac",
            "name_like",
            "address_like",
            "credit_card_luhn",
        ]
    }
    for s in vals:
        if not s:
            continue
        if VALIDATORS["email"].match(s):
            hits["email"] += 1
        if VALIDATORS["nic_lk"].match(s):
            hits["nic_lk"] += 1
        if VALIDATORS["phone_lk"].match(s) or VALIDATORS["phone_generic"].match(s):
            hits["phone"] += 1
        if VALIDATORS["passport_generic"].match(s):
            hits["passport"] += 1
        if VALIDATORS["ipv4"].match(s):
            hits["ipv4"] += 1
        if VALIDATORS["ipv6"].match(s):
            hits["ipv6"] += 1
        if VALIDATORS["mac"].match(s):
            hits["mac"] += 1
        if VALIDATORS["name_like"].match(s):
            hits["name_like"] += 1
        if VALIDATORS["address_tokens"].search(s):
            hits["address_like"] += 1
        digits = ''.join(ch for ch in s if ch.isdigit())
        if VALIDATORS["cc_digits"].match(digits) and _luhn_ok(digits):
            hits["credit_card_luhn"] += 1
    return {k: v for k, v in hits.items() if v > 0}


def _base64ish_hits(vals: List[str]) -> int:
    n = 0
    for s in vals:
        if VALIDATORS["base64ish"].match(s or ""):
            n += 1
    return n


def _fixed_length_hint(vals: List[str]) -> bool:
    if not vals:
        return False
    lens = {len(s) for s in vals if s is not None}
    return len(lens) == 1 and next(iter(lens)) in HASH_LENGTHS


def _avg_len(vals: List[str]) -> float:
    if not vals:
        return 0.0
    return round(sum(len(s) for s in vals) / len(vals), 2)


def _pct_printable(vals: List[str]) -> float:
    if not vals:
        return 0.0
    printable = 0
    for s in vals:
        try:
            s.encode('utf-8').decode('utf-8')
            printable += 1
        except Exception:
            pass
    return round(100 * printable / len(vals), 2)


def _classify(signals: Dict[str, Any]) -> Tuple[int, str]:
    # Risk scoring (positive => plaintext risk; negative => crypto-ish)
    score = 0
    pii_keys = [
        "email",
        "nic_lk",
        "phone",
        "passport",
        "ipv4",
        "ipv6",
        "mac",
        "credit_card_luhn",
        "name_like",
        "address_like",
    ]
    if any(signals["pattern_hits"].get(k, 0) > 0 for k in pii_keys):
        score += 3
    if signals["flagged_by_name"]:
        score += 2
    if signals["binary_type"] or signals["fixed_length_hint"]:
        score -= 2
    if signals["base64ish_hits"] > 0:
        score -= 1
    if signals["entropy_bits_per_char"] >= ENTROPY_THRESHOLD:
        score -= 1

    if any(
        signals["pattern_hits"].get(k, 0) > 0
        for k in ["email", "nic_lk", "phone", "passport", "ipv4", "ipv6", "mac", "credit_card_luhn"]
    ):
        return score, "PLAINTEXT_PII"
    if (
        signals["binary_type"]
        or signals["fixed_length_hint"]
        or signals["base64ish_hits"] > 0
        or signals["entropy_bits_per_char"] >= ENTROPY_THRESHOLD
    ):
        return score, "TOKENIZED_OR_ENCRYPTED_LIKE"
    return score, "UNKNOWN"


class PiiDataScan(BaseScan):
    """
    Scans columns for sensitive PII and classifies storage as PLAINTEXT_PII vs TOKENIZED_OR_ENCRYPTED_LIKE.
    Works for MySQL and PostgreSQL.
    """
    check_id = "D1_PII_DATA"

    async def run(self, conn, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> CheckResult:
        """
        context expects:
          - engine: "mysql" | "postgresql"
          - database: current DB name (for MySQL it's schema; for PG it’s catalog)
          - sample_size (optional)
        """
        engine = (context.get("engine") or "mysql").lower()
        dbname = (context.get("database") or context.get("schema") or "").strip()
        sample_size = int(context.get("sample_size") or SAMPLE_SIZE)

        try:
            columns = _fetch_columns(conn, engine, dbname)
        except Exception as e:
            return CheckResult(
                check_id=self.check_id,
                status="FAIL",
                message=f"Failed to enumerate columns: {e}",
                evidence={"engine": engine, "database": dbname},
                article_refs=["Art32"],
                severity="high",
            )

        findings: List[Dict[str, Any]] = []
        scanned = 0
        plaintext_hits = 0
        pii_columns = 0

        for col in columns:
            dt = (col["data_type"] or "").lower()
            texty = _is_texty(engine, dt)
            binary = _is_binary(engine, dt)
            if not (texty or binary):
                continue

            name_flag = _flagged_by_name(col["column"])
            vals: List[str] = []
            try:
                vals = _sample_column(conn, engine, col["schema"], col["table"], col["column"], sample_size)
            except Exception:
                # skip columns we cannot sample
                pass

            if not vals and not name_flag:
                continue  # nothing to infer

            patt = _pattern_hits(vals)
            b64 = _base64ish_hits(vals)
            fixed = _fixed_length_hint(vals[:100])
            ent_joined = '\n'.join(vals[:50])
            entropy = _entropy_per_char(ent_joined) if ent_joined else 0.0

            signals = {
                "flagged_by_name": name_flag,
                "pattern_hits": patt,
                "avg_len": _avg_len(vals),
                "pct_printable": _pct_printable(vals),
                "fixed_length_hint": fixed,
                "base64ish_hits": b64,
                "binary_type": binary,
                "entropy_bits_per_char": round(entropy, 2),
            }

            score, klass = _classify(signals)
            scanned += 1
            if name_flag or patt:
                pii_columns += 1
            if klass == "PLAINTEXT_PII":
                plaintext_hits += 1

            findings.append({
                "schema": col["schema"],
                "table": col["table"],
                "column": col["column"],
                "data_type": f"{dt}{'(' + str(col['char_len']) + ')' if col.get('char_len') else ''}",
                "signals": signals,
                "risk_score": score,
                "classification": klass,
            })

        # Roll up status
        if plaintext_hits > 0:
            status = "FAIL"
            msg = f"Found {plaintext_hits} column(s) containing plaintext PII"
            severity = "high"
        elif pii_columns > 0:
            status = "WARN"
            msg = "PII columns detected but look tokenized/encrypted (verify key mgmt & separation)"
            severity = "medium"
        else:
            status = "PASS"
            msg = "No PII detected or all sampled columns look tokenized/encrypted"
            severity = "medium"

        table_names = sorted({c["table"] for c in columns})

        return CheckResult(
            check_id=self.check_id,
            status=status,
            message=msg,
            evidence={
                "engine": engine,
                "database": dbname or _active_dbname(conn, engine),
                "tables": table_names,
                "summary": {
                    "columns_scanned": scanned,
                    "pii_columns_flagged": pii_columns,
                    "plaintext_pii_columns": plaintext_hits,
                },
                "findings": findings[:200],  # cap evidence size
            },
            article_refs=["Art32"],
            severity=severity,
        )
