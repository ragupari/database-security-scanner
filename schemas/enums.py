from enum import Enum


class HashType(str, Enum):
    BCRYPT = "bcrypt"
    ARGON2 = "argon2"
    SCRYPT = "scrypt"
    PBKDF2 = "pbkdf2"
    MD5 = "MD5"
    SHA1 = "SHA-1"
    SHA224 = "SHA-224"
    SHA256 = "SHA-256"
    SHA384 = "SHA-384"
    SHA512 = "SHA-512"
    HEX = "hex"
    BASE64 = "base64"
    BASE64URL = "base64url"
    UNKNOWN = "unknown"