"""Password hashing (stdlib scrypt: no extra install, safe on any Python version)."""
import hashlib
import hmac
import secrets

N, R, P = 2 ** 14, 8, 1


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=N, r=R, p=P)
    return f"scrypt${N}${R}${P}${salt.hex()}${h.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p))
        return hmac.compare_digest(calc.hex(), h)
    except Exception:
        return False


def token() -> str:
    return secrets.token_urlsafe(32)


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


DUMMY_HASH = hash_password("dummy-password-for-timing")  # makes unknown-email logins take the same time
