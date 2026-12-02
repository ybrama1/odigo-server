"""The password hash the client sends at login (it never sends the password)."""

import hashlib

# The 19 bytes the client puts in front of the password before hashing
HASH_PREFIX = bytes.fromhex("43551278fec53b12") + b"r v" + bytes.fromhex("f1f3059086acd3cc")


def login_hash(password: bytes, key_blob: bytes) -> bytes:
    """What the client sends instead of the password:
    MD5(prefix + password + the first 4 bytes of our key, inverted), with
    every byte after the prefix XORed with 0x52."""
    tail = password + bytes(~b & 0xFF for b in key_blob[:4])
    return hashlib.md5(HASH_PREFIX + bytes(b ^ 0x52 for b in tail)).digest()

