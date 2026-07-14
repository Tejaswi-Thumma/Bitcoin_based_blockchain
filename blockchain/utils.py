import hashlib

def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(
        hashlib.sha256(data).digest()
    ).digest()

def hash160(data: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(hashlib.sha256(data).digest())
    return h.digest()

def to_hex(b: bytes) -> str:
    return b.hex()

def from_hex(s: str) -> bytes:
    return bytes.fromhex(s)