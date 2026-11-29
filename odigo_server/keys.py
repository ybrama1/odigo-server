"""The server's RSA key, which the client asks for before registering.

The client sends an AuthRequest, takes the key from the reply and encrypts a
secret with it (PKCS#1 v1.5, type 2) before it sends Registration [V
CCryptoRsa::EncryptPublicImpl 0x10004310, client 0x1003ab40]. Key format
[V CPublicKey::SerializeFromArray 0x10005e00, RSAREF style, big-endian]:
`bits:u16 | exponent:128 bytes | modulus:128 bytes`.
"""

import secrets

BITS, SIZE, EXPONENT = 1024, 128, 65537


def _is_prime(n: int) -> bool:
    if n % 2 == 0:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(24):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime() -> int:
    while True:
        p = secrets.randbits(BITS // 2) | (3 << (BITS // 2 - 2)) | 1  # top two bits set: n has BITS bits
        if _is_prime(p) and (p - 1) % EXPONENT:
            return p


class ServerKey:
    def __init__(self, modulus: int, private_exponent: int) -> None:
        self.n, self.d = modulus, private_exponent

    @classmethod
    def generate(cls) -> "ServerKey":
        p, q = _prime(), _prime()
        while p == q:
            q = _prime()
        return cls(p * q, pow(EXPONENT, -1, (p - 1) * (q - 1)))

    def public_blob(self) -> bytes:
        return (BITS.to_bytes(2, "big") + EXPONENT.to_bytes(SIZE, "big")
                + self.n.to_bytes(SIZE, "big"))

    def decrypt(self, block: bytes) -> bytes:
        """The secret inside one encrypted block; ValueError if the padding is wrong."""
        plain = pow(int.from_bytes(block, "big"), self.d, self.n).to_bytes(SIZE, "big")
        end = plain.find(b"\0", 2)
        if plain[:2] != b"\0\2" or end < 10:
            raise ValueError("bad PKCS#1 padding")
        return plain[end + 1:]
