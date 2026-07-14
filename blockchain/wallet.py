import hashlib

from ecdsa import (
    SigningKey,
    VerifyingKey,
    SECP256k1,
    BadSignatureError
)

from blockchain.utils import (
    hash160,
    to_hex,
    from_hex
)
class Wallet:
    """
    Represents a Bitcoin-style wallet.
    - Private key  : 32-byte SECP256k1 scalar
    - Public key   : 65-byte uncompressed point
    - Address      : hex of HASH160(pubkey)  (simplified — no Base58Check)
    """

    def __init__(self):
        self._sk: SigningKey = SigningKey.generate(curve=SECP256k1)
        self._vk: VerifyingKey = self._sk.get_verifying_key()

    # ── serialisation ─────────────────────────────────────────────────────────

    @property
    def private_key_hex(self) -> str:
        return to_hex(self._sk.to_string())

    @property
    def public_key_bytes(self) -> bytes:
        # uncompressed: 0x04 || x || y
        return b"\x04" + self._vk.to_string()

    @property
    def public_key_hex(self) -> str:
        return to_hex(self.public_key_bytes)

    @property
    def address(self) -> str:
        """Simplified address = hex(HASH160(pubkey))."""
        return to_hex(hash160(self.public_key_bytes))

    # ── signing ───────────────────────────────────────────────────────────────

    def sign(self, data: bytes) -> bytes:
        """Sign raw bytes; returns DER-encoded signature."""
        return self._sk.sign(data, hashfunc=hashlib.sha256)

    # ── static verification ───────────────────────────────────────────────────

    @staticmethod
    def verify(pubkey_bytes: bytes, signature: bytes, data: bytes) -> bool:
        try:
            vk = VerifyingKey.from_string(pubkey_bytes[1:], curve=SECP256k1)  # strip 0x04
            return vk.verify(signature, data, hashfunc=hashlib.sha256)
        except (BadSignatureError, Exception):
            return False

    def __repr__(self):
        return f"Wallet(address={self.address[:16]}…)"

