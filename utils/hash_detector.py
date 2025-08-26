# hash_detector.py
from __future__ import annotations
from dataclasses import dataclass
from typing import List
import math
import re

from schemas.enums import HashType
from schemas.types import DetectionResult

# ---------- Utilities ----------

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")  # std base64
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9\-_]+={0,2}$")  # url-safe base64

# PHC formats (Password Hashing Competition style)
# bcrypt is *not* PHC, but has a stable prefix.
_BCRYPT_RE = re.compile(r"^\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}$")
# Argon2 (PHC): $argon2(id|i|d)$v=19$m=...,t=...,p=...$salt$hash
_ARGON2_RE = re.compile(
    r"^\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/._-]+\$[A-Za-z0-9+/._-]+=?=?$"
)
# scrypt (PHC-ish used by libsodium/Passlib): $scrypt$N=...,r=...,p=...$salt$hash
_SCRYPT_RE = re.compile(
    r"^\$scrypt\$N=\d+,r=\d+,p=\d+\$[A-Za-z0-9+/._-]+\$[A-Za-z0-9+/._-]+=?=?$"
)
# PBKDF2 (PHC-ish common enc): $pbkdf2-(sha1|sha256|sha512)$<rounds>$salt$hash
_PBKDF2_RE = re.compile(
    r"^\$pbkdf2-(?:sha1|sha256|sha512)\$\d+\$[A-Za-z0-9+/._-]+\$[A-Za-z0-9+/._-]+=?=?$"
)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def chi_square_uniform_hex(s: str) -> float:
    """Lower is better (close to uniform). Uses 16 bins; only makes sense for hex strings."""
    s = s.lower()
    counts = [0] * 16
    m = {
        "0": 0,
        "1": 1,
        "2": 2,
        "3": 3,
        "4": 4,
        "5": 5,
        "6": 6,
        "7": 7,
        "8": 8,
        "9": 9,
        "a": 10,
        "b": 11,
        "c": 12,
        "d": 13,
        "e": 14,
        "f": 15,
    }
    for ch in s:
        counts[m[ch]] += 1
    n = len(s)
    if n == 0:
        return float("inf")
    expected = n / 16
    return sum((obs - expected) ** 2 / expected for obs in counts)


def _looks_base64(s: str) -> bool:
    return bool(_BASE64_RE.fullmatch(s)) and len(s) % 4 == 0


def _looks_base64url(s: str) -> bool:
    return bool(_BASE64URL_RE.fullmatch(s)) and len(s) % 4 == 0


# ---------- Core detection ----------


def detect_hash(s: str) -> DetectionResult:
    s = s.strip()
    reasons: List[str] = []
    # 1) Structured formats first (high confidence)
    if _BCRYPT_RE.fullmatch(s):
        return DetectionResult(
            type=HashType.BCRYPT,
            confidence=1.0,
            reasons=["Matches bcrypt format $2[aby]$<cost>$<22 salt><31 hash>"],
        )
    if _ARGON2_RE.fullmatch(s):
        return DetectionResult(type=HashType.ARGON2, confidence=0.95, reasons=["Matches Argon2 PHC string"])
    if _SCRYPT_RE.fullmatch(s):
        return DetectionResult(type=HashType.SCRYPT, confidence=0.9, reasons=["Matches scrypt PHC-like string"])
    if _PBKDF2_RE.fullmatch(s):
        return DetectionResult(type=HashType.PBKDF2, confidence=0.9, reasons=["Matches PBKDF2 PHC-like string"])

    # 2) Hex digests with canonical lengths
    if _HEX_RE.fullmatch(s):
        n = len(s)
        reasons.append(f"Hex charset, length={n}")
        # canonical hex digest lengths
        hex_map = {
            32: HashType.MD5,
            40: HashType.SHA1,
            56: HashType.SHA224,
            64: HashType.SHA256,
            96: HashType.SHA384,
            128: HashType.SHA512,
        }
        if n in hex_map:
            # randomness heuristics (optional but helpful)
            ent = shannon_entropy(s.lower())
            chi = chi_square_uniform_hex(s)
            reasons.append(
                f"Entropy≈{ent:.2f} (max 4.0 for hex), chi²={chi:.1f} (lower≈more uniform)"
            )
            conf = 0.85
            # boost if looks fairly random
            if ent > 3.5 and chi < 30:
                conf = 0.93
                reasons.append("Hex distribution looks uniformly random")
            return DetectionResult(type=hex_map[n], confidence=conf, reasons=reasons, normalized=s.lower())
        # generic hex (unknown algorithm)
        ent = shannon_entropy(s.lower())
        reasons.append(f"Unknown hex length; entropy≈{ent:.2f}")
        return DetectionResult(type=HashType.HEX, confidence=0.6, reasons=reasons, normalized=s.lower())

    # 3) Base64 / Base64URL
    if _looks_base64(s):
        reasons.append(
            "Matches standard Base64 (A–Z a–z 0–9 + / with = padding; length multiple of 4)"
        )
        # we *cannot* know which algorithm—just flag as base64 blob
        return DetectionResult(type=HashType.BASE64, confidence=0.6, reasons=reasons)
    if _looks_base64url(s):
        reasons.append(
            "Matches Base64URL (- _ with optional = padding; length multiple of 4)"
        )
        return DetectionResult(type=HashType.BASE64URL, confidence=0.6, reasons=reasons)

    # 4) Fallback: entropy heuristic for long random-looking tokens
    ent = shannon_entropy(s)
    reasons.append(f"No format match. Entropy≈{ent:.2f}")
    conf = 0.2
    if len(s) >= 24 and ent >= 4.0:
        conf = 0.4
        reasons.append("Looks machine-generated (high entropy, decent length)")
    return DetectionResult(type=HashType.UNKNOWN, confidence=conf, reasons=reasons)


# ---------- Convenience helpers ----------


def is_probably_hash(s: str, min_confidence: float = 0.5) -> bool:
    """Quick gate to decide if something is likely a hash/encoded digest."""
    return detect_hash(s).confidence >= min_confidence
