import struct
import time

from typing import Optional

from blockchain.utils import (
    sha256d,
    to_hex,
    from_hex
)

from blockchain.merkle import merkle_root
from blockchain.transaction import Transaction
class BlockHeader:
    def __init__(self, version: int, prev_hash: str, merkle_root_: str,
                 timestamp: int, bits: int, nonce: int = 0):
        self.version = version
        self.prev_hash = prev_hash
        self.merkle_root = merkle_root_
        self.timestamp = timestamp
        self.bits = bits          # compact difficulty target
        self.nonce = nonce

    def serialize(self) -> bytes:
        """80-byte header (simplified)."""
        return (
            struct.pack("<I", self.version) +
            from_hex(self.prev_hash) +
            from_hex(self.merkle_root) +
            struct.pack("<I", self.timestamp) +
            struct.pack("<I", self.bits) +
            struct.pack("<I", self.nonce)
        )

    def hash(self) -> str:
        return to_hex(sha256d(self.serialize()))

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "prev_hash": self.prev_hash,
            "merkle_root": self.merkle_root,
            "timestamp": self.timestamp,
            "bits": self.bits,
            "nonce": self.nonce,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "BlockHeader":
        return cls(d["version"], d["prev_hash"], d["merkle_root"],
                   d["timestamp"], d["bits"], d["nonce"])


class Block:
    VERSION = 1

    def __init__(self, prev_hash: str, transactions: list[Transaction],
                 bits: int, timestamp: Optional[int] = None):
        self.transactions = transactions
        self.header = BlockHeader(
            version=self.VERSION,
            prev_hash=prev_hash,
            merkle_root_=merkle_root([tx.txid() for tx in transactions]),
            timestamp=timestamp or int(time.time()),
            bits=bits,
        )

    @property
    def hash(self) -> str:
        return self.header.hash()

    def to_dict(self) -> dict:
        return {
            "header": self.header.to_dict(),
            "transactions": [tx.to_dict() for tx in self.transactions],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        header = BlockHeader.from_dict(d["header"])
        txs = [Transaction.from_dict(t) for t in d["transactions"]]
        blk = cls.__new__(cls)
        blk.header = header
        blk.transactions = txs
        return blk

    def __repr__(self):
        return (f"Block(hash={self.hash[:16]}…, "
                f"txs={len(self.transactions)}, "
                f"nonce={self.header.nonce})")

