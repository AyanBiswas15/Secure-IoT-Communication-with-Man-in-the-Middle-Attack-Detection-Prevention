"""HMAC-SHA256 helpers (Stage 3).

HMAC proves two things: the sender knew the secret key, and the message was not changed
after it was signed. Keys are 32 random bytes written as 64 hex characters.
"""
import hashlib
import hmac


def sign(key_hex: str, text: str) -> str:
    return hmac.new(bytes.fromhex(key_hex), text.encode("utf-8"), hashlib.sha256).hexdigest()


def verify(key_hex: str, text: str, tag) -> bool:
    """Constant-time comparison, so response time does not leak how many characters matched."""
    if not isinstance(tag, str):
        return False
    expected = sign(key_hex, text)
    return hmac.compare_digest(expected.encode("ascii"), tag.lower().encode("utf-8", "replace"))
