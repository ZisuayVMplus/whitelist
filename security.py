import hashlib
import hmac
import os
import secrets
import time

# RFC 1924 Base85 alphabet (ครบ 85 ตัวพอดี ไม่มี ', ", \, /, ช่องว่าง)
BASE85_ALPHABET = (
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    "!#$%&()*+-;<=>?@^_`{|}~"
)

KEY_PEPPER = os.environ["KEY_PEPPER"].encode()
HWID_PEPPER = os.environ["HWID_PEPPER"].encode()
RESPONSE_SECRET = os.environ["RESPONSE_SECRET"].encode()


def generate_base85_key(length: int = 32) -> str:
    return "".join(secrets.choice(BASE85_ALPHABET) for _ in range(length))


def mask_key(raw_key: str) -> str:
    if len(raw_key) <= 6:
        return "*" * len(raw_key)
    return f"{raw_key[:4]}...{raw_key[-4:]}"


def hash_key(raw_key: str) -> str:
    return hmac.new(KEY_PEPPER, raw_key.encode(), hashlib.sha256).hexdigest()


def hash_hwid(client_hwid_digest: str) -> str:
    return hmac.new(HWID_PEPPER, client_hwid_digest.encode(), hashlib.sha256).hexdigest()


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def sign_verify_response(
    status: str, nonce: str, ts: int, hwid_digest: str, script_sha256: str
) -> str:
    payload = f"{status}|{nonce}|{ts}|{hwid_digest}|{script_sha256}".encode()
    return hmac.new(RESPONSE_SECRET, payload, hashlib.sha256).hexdigest()


def generate_nonce() -> str:
    return secrets.token_hex(24)


def is_timestamp_fresh(ts: int, max_skew_seconds: int = 60) -> bool:
    return abs(int(time.time()) - int(ts)) <= max_skew_seconds


def constant_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)
