"""Local password verification for dashboard settings."""
from hashlib import pbkdf2_hmac
from hmac import compare_digest
from secrets import token_bytes

ITERATIONS = 600_000


def verify(path, password):
    salt_hex, digest_hex = path.read_text(encoding="ascii").splitlines()
    salt, digest = bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)
    if len(salt) != 16 or len(digest) != 32:
        raise ValueError("Invalid settings password record.")
    candidate = pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return compare_digest(candidate, digest)


def set_password(path, password):
    salt = token_bytes(16)
    digest = pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    staged = path.with_suffix(".tmp")
    staged.write_text(f"{salt.hex()}\n{digest.hex()}\n", encoding="ascii")
    staged.replace(path)
