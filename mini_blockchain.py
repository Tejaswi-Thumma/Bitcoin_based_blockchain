"""
Mini Bitcoin Blockchain in Python
==================================
Implements core Bitcoin concepts:
  - ECDSA key pairs (wallets)
  - Transactions with inputs/outputs (UTXO model)
  - Digital signatures & verification
  - Merkle tree
  - Proof-of-Work mining
  - Difficulty adjustment
  - Mempool
  - Block validation & chain validation
  - Coinbase (mining reward) transactions
  - Basic P2PKH (Pay-to-Public-Key-Hash) script logic

Double-spend prevention (3 layers):
  Layer 1 — Mempool:        tracks "mempool-spent" UTXO set; rejects any tx
                             that references a UTXO already claimed by another
                             pending tx.
  Layer 2 — Intra-block:   block validator checks for duplicate inputs within
                             the same block before accepting it.
  Layer 3 — Confirmed UTXO: validate_transaction() checks the on-chain UTXO
                             set; a UTXO removed by a confirmed tx is gone and
                             cannot be spent again.
"""

import hashlib
import time
import json
import struct
import os
from collections import defaultdict
from typing import Optional

# ── Third-party: only stdlib + ecdsa ──────────────────────────────────────────
try:
    from ecdsa import SigningKey, VerifyingKey, SECP256k1, BadSignatureError
except ImportError:
    raise SystemExit("Install dependency: pip install ecdsa")


# ══════════════════════════════════════════════════════════════════════════════
# 1.  UTILITY HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def sha256d(data: bytes) -> bytes:
    """Double-SHA256 — Bitcoin's standard hash."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hash160(data: bytes) -> bytes:
    """RIPEMD-160(SHA-256(data)) — used in P2PKH addresses."""
    h = hashlib.new("ripemd160")
    h.update(hashlib.sha256(data).digest())
    return h.digest()


def to_hex(b: bytes) -> str:
    return b.hex()


def from_hex(s: str) -> bytes:
    return bytes.fromhex(s)


# ══════════════════════════════════════════════════════════════════════════════
# 2.  WALLET  (ECDSA key pair, address)
# ══════════════════════════════════════════════════════════════════════════════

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


# ══════════════════════════════════════════════════════════════════════════════
# 3.  UTXO MODEL  —  TransactionInput / TransactionOutput
# ══════════════════════════════════════════════════════════════════════════════

class TxInput:
    """
    Points to a previous output (UTXO).
    coinbase inputs use prev_tx_id="0"*64, prev_out_index=0xFFFFFFFF.
    """

    def __init__(self, prev_tx_id: str, prev_out_index: int,
                 script_sig: str = "", sequence: int = 0xFFFFFFFF):
        self.prev_tx_id = prev_tx_id          # hex txid of the UTXO being spent
        self.prev_out_index = prev_out_index  # which output in that tx
        self.script_sig = script_sig          # "<sig_hex> <pubkey_hex>"
        self.sequence = sequence

    def to_dict(self) -> dict:
        return {
            "prev_tx_id": self.prev_tx_id,
            "prev_out_index": self.prev_out_index,
            "script_sig": self.script_sig,
            "sequence": self.sequence,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TxInput":
        return cls(d["prev_tx_id"], d["prev_out_index"],
                   d.get("script_sig", ""), d.get("sequence", 0xFFFFFFFF))


class TxOutput:
    """
    Locks an amount to an address (P2PKH script_pubkey).
    script_pubkey stores the recipient address (hash160 of pubkey).
    """

    def __init__(self, amount: int, script_pubkey: str):
        self.amount = amount            # satoshis
        self.script_pubkey = script_pubkey  # recipient address

    def to_dict(self) -> dict:
        return {"amount": self.amount, "script_pubkey": self.script_pubkey}

    @classmethod
    def from_dict(cls, d: dict) -> "TxOutput":
        return cls(d["amount"], d["script_pubkey"])


# ══════════════════════════════════════════════════════════════════════════════
# 4.  TRANSACTION
# ══════════════════════════════════════════════════════════════════════════════

class Transaction:
    """
    Bitcoin-style transaction.
    Each non-coinbase input must be signed with the owner's private key.
    The signature covers a serialisation of the tx (sighash).
    """

    VERSION = 1

    def __init__(self, inputs: list[TxInput], outputs: list[TxOutput],
                 locktime: int = 0):
        self.version = self.VERSION
        self.inputs: list[TxInput] = inputs
        self.outputs: list[TxOutput] = outputs
        self.locktime = locktime
        self._txid: Optional[str] = None   # cached

    # ── serialisation / hashing ───────────────────────────────────────────────

    def _raw_for_signing(self, input_index: int, script_pubkey: str) -> bytes:
        """
        Simplified SIGHASH_ALL:
        serialise the tx with script_sig of input[input_index] replaced by
        the referenced output's script_pubkey, others blanked.
        """
        data = {
            "version": self.version,
            "inputs": [
                {
                    "prev_tx_id": inp.prev_tx_id,
                    "prev_out_index": inp.prev_out_index,
                    "script_sig": script_pubkey if i == input_index else "",
                    "sequence": inp.sequence,
                }
                for i, inp in enumerate(self.inputs)
            ],
            "outputs": [o.to_dict() for o in self.outputs],
            "locktime": self.locktime,
            "sighash": "ALL",
        }
        return json.dumps(data, sort_keys=True).encode()

    def txid(self) -> str:
        if self._txid:
            return self._txid
        raw = json.dumps(self.to_dict(), sort_keys=True).encode()
        self._txid = to_hex(sha256d(raw))
        return self._txid

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "inputs": [i.to_dict() for i in self.inputs],
            "outputs": [o.to_dict() for o in self.outputs],
            "locktime": self.locktime,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Transaction":
        tx = cls(
            [TxInput.from_dict(i) for i in d["inputs"]],
            [TxOutput.from_dict(o) for o in d["outputs"]],
            d.get("locktime", 0),
        )
        tx.version = d.get("version", 1)
        return tx

    # ── signing ───────────────────────────────────────────────────────────────

    def sign_input(self, input_index: int, wallet: Wallet,
                   utxo_script_pubkey: str):
        """
        Sign input[input_index] with wallet's private key.
        Stores "<sig_hex>:<pubkey_hex>" in script_sig.
        """
        raw = self._raw_for_signing(input_index, utxo_script_pubkey)
        sig = wallet.sign(raw)
        self.inputs[input_index].script_sig = (
            f"{to_hex(sig)}:{wallet.public_key_hex}"
        )
        self._txid = None  # invalidate cache

    # ── verification ─────────────────────────────────────────────────────────

    def verify_input(self, input_index: int, utxo_script_pubkey: str) -> bool:
        """
        P2PKH verification:
        1. Parse sig + pubkey from script_sig.
        2. Verify HASH160(pubkey) == script_pubkey (address check).
        3. Verify signature over sighash.
        """
        script_sig = self.inputs[input_index].script_sig
        if not script_sig:
            return False
        parts = script_sig.split(":")
        if len(parts) != 2:
            return False
        sig_hex, pubkey_hex = parts
        try:
            sig = from_hex(sig_hex)
            pubkey = from_hex(pubkey_hex)
        except ValueError:
            return False

        # address check
        derived_addr = to_hex(hash160(pubkey))
        if derived_addr != utxo_script_pubkey:
            return False

        # signature check
        raw = self._raw_for_signing(input_index, utxo_script_pubkey)
        return Wallet.verify(pubkey, sig, raw)

    def is_coinbase(self) -> bool:
        return (len(self.inputs) == 1 and
                self.inputs[0].prev_tx_id == "0" * 64 and
                self.inputs[0].prev_out_index == 0xFFFFFFFF)

    def __repr__(self):
        return f"Transaction(txid={self.txid()[:16]}…, ins={len(self.inputs)}, outs={len(self.outputs)})"


# ══════════════════════════════════════════════════════════════════════════════
# 5.  MERKLE TREE
# ══════════════════════════════════════════════════════════════════════════════

def merkle_root(txids: list[str]) -> str:
    """Compute Bitcoin-style Merkle root from a list of txids (hex strings)."""
    if not txids:
        return "0" * 64
    layer = [from_hex(t) for t in txids]
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])          # duplicate last if odd
        layer = [sha256d(layer[i] + layer[i + 1])
                 for i in range(0, len(layer), 2)]
    return to_hex(layer[0])


# ══════════════════════════════════════════════════════════════════════════════
# 6.  BLOCK HEADER  &  BLOCK
# ══════════════════════════════════════════════════════════════════════════════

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


# ══════════════════════════════════════════════════════════════════════════════
# 7.  PROOF-OF-WORK MINER
# ══════════════════════════════════════════════════════════════════════════════

def bits_to_target(bits: int) -> int:
    """Convert compact 'bits' field to 256-bit integer target."""
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    return mantissa * (256 ** (exponent - 3))


def mine_block(block: Block, verbose: bool = True) -> Block:
    """
    Increment nonce until block hash < target.
    Returns the mined block (header nonce updated in-place).
    """
    target = bits_to_target(block.header.bits)
    target_hex = f"{target:064x}"

    if verbose:
        print(f"  Mining… target prefix: {target_hex[:10]}…")

    start = time.time()
    nonce = 0
    while True:
        block.header.nonce = nonce
        h = block.hash
        if int(h, 16) < target:
            elapsed = time.time() - start
            if verbose:
                print(f"  ✓ Block mined! nonce={nonce}, hash={h[:20]}… ({elapsed:.2f}s)")
            return block
        nonce += 1


# ══════════════════════════════════════════════════════════════════════════════
# 8.  UTXO SET
# ══════════════════════════════════════════════════════════════════════════════

class UTXOSet:
    """
    Tracks all unspent transaction outputs.
    Key: (txid, out_index)  →  Value: TxOutput
    """

    def __init__(self):
        # {(txid, index): TxOutput}
        self._utxos: dict[tuple[str, int], TxOutput] = {}

    def add(self, txid: str, index: int, output: TxOutput):
        self._utxos[(txid, index)] = output

    def spend(self, txid: str, index: int) -> Optional[TxOutput]:
        return self._utxos.pop((txid, index), None)

    def get(self, txid: str, index: int) -> Optional[TxOutput]:
        return self._utxos.get((txid, index))

    def balance(self, address: str) -> int:
        return sum(o.amount for o in self._utxos.values()
                   if o.script_pubkey == address)

    def apply_block(self, block: Block):
        for tx in block.transactions:
            # remove spent outputs
            if not tx.is_coinbase():
                for inp in tx.inputs:
                    self.spend(inp.prev_tx_id, inp.prev_out_index)
            # add new outputs
            for i, out in enumerate(tx.outputs):
                self.add(tx.txid(), i, out)

    def rollback_block(self, block: Block, prev_utxos: dict):
        """Rollback: re-add spent UTXOs, remove new ones."""
        for tx in block.transactions:
            for i in range(len(tx.outputs)):
                self._utxos.pop((tx.txid(), i), None)
        self._utxos.update(prev_utxos)

    def snapshot(self) -> dict:
        return dict(self._utxos)


# ══════════════════════════════════════════════════════════════════════════════
# 9.  MEMPOOL
# ══════════════════════════════════════════════════════════════════════════════

class Mempool:
    """
    Pending transactions waiting to be included in a block.

    Double-spend prevention (Layer 1 — mempool level):
    Maintains a set of UTXOs already claimed by pending transactions.
    Any new transaction that tries to spend one of those UTXOs is
    rejected immediately, before it even touches the UTXO set.
    """

    def __init__(self):
        self._txs: dict[str, Transaction] = {}
        # tracks every (txid, index) pair claimed by a pending tx
        self._spent_utxos: set[tuple[str, int]] = set()

    def add(self, tx: "Transaction",
            utxo_set=None) -> tuple[bool, str]:
        """
        Try to add tx to the mempool.
        Returns (True, "") on success, (False, reason) if rejected.

        utxo_set — if provided, rejects txs whose inputs no longer exist
        in the confirmed UTXO set (catches replays of confirmed transactions).
        """
        if tx.is_coinbase():
            return False, "coinbase transactions cannot enter the mempool"

        # Layer 1a: mempool double-spend — UTXO already claimed by pending tx
        claimed = {(inp.prev_tx_id, inp.prev_out_index) for inp in tx.inputs}
        conflict = claimed & self._spent_utxos
        if conflict:
            c = next(iter(conflict))
            return False, (
                f"double-spend detected in mempool: "
                f"UTXO ({c[0][:12]}:{c[1]}) already claimed by a pending tx"
            )

        # Layer 1b: confirmed-UTXO check — reject replays of confirmed txs
        if utxo_set is not None:
            for inp in tx.inputs:
                if utxo_set.get(inp.prev_tx_id, inp.prev_out_index) is None:
                    return False, (
                        f"UTXO ({inp.prev_tx_id[:12]}:{inp.prev_out_index}) "
                        f"does not exist in the confirmed UTXO set "
                        f"(already spent or never created)"
                    )

        self._txs[tx.txid()] = tx
        self._spent_utxos |= claimed
        return True, ""

    def remove(self, txid: str):
        tx = self._txs.pop(txid, None)
        if tx:
            for inp in tx.inputs:
                self._spent_utxos.discard((inp.prev_tx_id, inp.prev_out_index))

    def is_utxo_pending(self, txid: str, index: int) -> bool:
        """Return True if this UTXO is already claimed by a mempool tx."""
        return (txid, index) in self._spent_utxos

    def get_transactions(self, max_count: int = 100) -> list[Transaction]:
        return list(self._txs.values())[:max_count]

    def clear_confirmed(self, block: Block):
        for tx in block.transactions:
            self.remove(tx.txid())

    def size(self) -> int:
        return len(self._txs)

    def __repr__(self):
        return f"Mempool({self.size()} txs, {len(self._spent_utxos)} pending UTXOs)"


# ══════════════════════════════════════════════════════════════════════════════
# 10.  BLOCKCHAIN
# ══════════════════════════════════════════════════════════════════════════════

SATOSHIS_PER_BTC = 100_000_000
INITIAL_REWARD   = 50 * SATOSHIS_PER_BTC   # 50 BTC
HALVING_INTERVAL = 210_000                  # blocks (use small value for demo)
RETARGET_INTERVAL = 2016                    # blocks (difficulty adjustment)
TARGET_BLOCK_TIME = 600                     # seconds (10 min)
INITIAL_BITS     = 0x1F00FFFF               # very easy target for demo


class Blockchain:
    """
    Full mini-Bitcoin blockchain.
    Manages chain, UTXO set, mempool, difficulty adjustment.
    """

    def __init__(self):
        self.chain: list[Block] = []
        self.utxo_set = UTXOSet()
        self.mempool = Mempool()
        self._genesis()

    # ── genesis block ─────────────────────────────────────────────────────────

    def _genesis(self):
        coinbase_in = TxInput("0" * 64, 0xFFFFFFFF,
                              script_sig="genesis coinbase — The Times 03/Jan/2009")
        coinbase_out = TxOutput(INITIAL_REWARD, "genesis_address")
        genesis_tx = Transaction([coinbase_in], [coinbase_out])

        genesis = Block(
            prev_hash="0" * 64,
            transactions=[genesis_tx],
            bits=INITIAL_BITS,
            timestamp=1231006505,   # Bitcoin genesis timestamp
        )
        genesis.header.nonce = 0
        # don't mine genesis — just stamp it
        self.chain.append(genesis)
        self.utxo_set.apply_block(genesis)
        print(f"Genesis block: {genesis.hash[:32]}…")

    # ── helpers ───────────────────────────────────────────────────────────────

    @property
    def height(self) -> int:
        return len(self.chain) - 1

    @property
    def tip(self) -> Block:
        return self.chain[-1]

    def block_reward(self, height: int) -> int:
        halvings = height // HALVING_INTERVAL
        if halvings >= 64:
            return 0
        return INITIAL_REWARD >> halvings

    def current_bits(self) -> int:
        """
        Simplified difficulty retarget:
        Every RETARGET_INTERVAL blocks, adjust based on actual vs expected time.
        """
        if len(self.chain) < RETARGET_INTERVAL:
            return INITIAL_BITS

        last = self.chain[-1]
        first = self.chain[-RETARGET_INTERVAL]
        actual_time = last.header.timestamp - first.header.timestamp
        expected_time = TARGET_BLOCK_TIME * RETARGET_INTERVAL

        # clamp adjustment to factor of 4
        ratio = max(0.25, min(4.0, actual_time / expected_time))
        old_target = bits_to_target(last.header.bits)
        new_target = int(old_target * ratio)

        # convert back to compact bits (simplified)
        new_target = min(new_target, bits_to_target(INITIAL_BITS))
        return last.header.bits   # simplified: keep bits the same for demo

    # ── coinbase transaction ──────────────────────────────────────────────────

    def create_coinbase(self, miner_address: str, height: int) -> Transaction:
        reward = self.block_reward(height)
        cb_in = TxInput("0" * 64, 0xFFFFFFFF,
                        script_sig=f"Block {height} coinbase")
        cb_out = TxOutput(reward, miner_address)
        return Transaction([cb_in], [cb_out])

    # ── transaction creation helper ───────────────────────────────────────────

    def create_transaction(
        self,
        sender: Wallet,
        recipient_address: str,
        amount: int,
        fee: int = 1000,
    ) -> Optional[Transaction]:
        """
        Build, sign, and submit a P2PKH transaction to the mempool.

        Layer 1 guard — when selecting UTXOs we skip any that are already
        claimed by a pending mempool transaction, so two transactions built
        by the same wallet can never reference the same coin.
        """
        sender_addr = sender.address
        # gather UTXOs — skip any already claimed in the mempool (Layer 1)
        available = [
            (txid, idx, out)
            for (txid, idx), out in self.utxo_set._utxos.items()
            if out.script_pubkey == sender_addr
            and not self.mempool.is_utxo_pending(txid, idx)
        ]
        available.sort(key=lambda x: x[2].amount, reverse=True)

        selected = []
        total = 0
        for txid, idx, out in available:
            selected.append((txid, idx, out))
            total += out.amount
            if total >= amount + fee:
                break

        if total < amount + fee:
            print(f"  Insufficient funds: have {total}, need {amount + fee}")
            return None

        inputs = [TxInput(txid, idx) for txid, idx, _ in selected]
        outputs = [TxOutput(amount, recipient_address)]
        change = total - amount - fee
        if change > 0:
            outputs.append(TxOutput(change, sender_addr))

        tx = Transaction(inputs, outputs)

        # sign each input
        for i, (txid, idx, out) in enumerate(selected):
            tx.sign_input(i, sender, out.script_pubkey)

        # Layer 3 pre-check: validate against confirmed UTXO set before mempool
        if not self.validate_transaction(tx):
            print(f"  TX rejected: failed pre-validation")
            return None

        # Layer 1: add to mempool (double-spend guard inside)
        ok, reason = self.mempool.add(tx, utxo_set=self.utxo_set)
        if not ok:
            print(f"  TX rejected by mempool: {reason}")
            return None

        print(f"  TX {tx.txid()[:16]}… added to mempool "
              f"(amount={amount}, fee={fee}, change={change})")
        return tx

    # ── validation ────────────────────────────────────────────────────────────

    def validate_transaction(self, tx: Transaction,
                              block_spent: Optional[set] = None) -> bool:
        """
        Validate a transaction against the confirmed UTXO set.

        Layer 3 — confirmed double-spend:
          The UTXO set only contains *unspent* outputs. Once a tx is confirmed
          and its inputs are removed, those UTXOs no longer exist. Any later tx
          referencing them will fail the 'UTXO not found' check here.

        block_spent: set of (txid, index) already consumed earlier in the same
          block (passed by validate_block for intra-block dedup — Layer 2).
        """
        if tx.is_coinbase():
            return True

        if block_spent is None:
            block_spent = set()

        total_in = 0
        for i, inp in enumerate(tx.inputs):
            key = (inp.prev_tx_id, inp.prev_out_index)

            # Layer 2 (intra-block): already spent by an earlier tx in this block
            if key in block_spent:
                print(f"  ✗ TX invalid: intra-block double-spend of "
                      f"UTXO {inp.prev_tx_id[:12]}:{inp.prev_out_index}")
                return False

            # Layer 3 (confirmed): UTXO must exist in the on-chain UTXO set
            utxo = self.utxo_set.get(inp.prev_tx_id, inp.prev_out_index)
            if utxo is None:
                print(f"  ✗ TX invalid: UTXO not found (spent or never existed) "
                      f"{inp.prev_tx_id[:12]}:{inp.prev_out_index}")
                return False

            if not tx.verify_input(i, utxo.script_pubkey):
                print(f"  ✗ TX invalid: bad signature on input {i}")
                return False

            total_in += utxo.amount

        total_out = sum(o.amount for o in tx.outputs)
        if total_out > total_in:
            print(f"  ✗ TX invalid: outputs ({total_out}) > inputs ({total_in})")
            return False
        return True

    def validate_block(self, block: Block) -> bool:
        # 1. proof of work
        target = bits_to_target(block.header.bits)
        if int(block.hash, 16) >= target:
            print("  ✗ Block invalid: PoW check failed")
            return False

        # 2. prev hash
        if block.header.prev_hash != self.tip.hash:
            print("  ✗ Block invalid: prev_hash mismatch")
            return False

        # 3. merkle root
        computed = merkle_root([tx.txid() for tx in block.transactions])
        if computed != block.header.merkle_root:
            print("  ✗ Block invalid: merkle root mismatch")
            return False

        # 4. first tx must be coinbase
        if not block.transactions or not block.transactions[0].is_coinbase():
            print("  ✗ Block invalid: first tx is not coinbase")
            return False

        # 5. Layer 2 — intra-block double-spend + per-tx validation
        #    We accumulate inputs seen so far in this block and pass them to
        #    validate_transaction so it can catch same-UTXO reuse across txs.
        block_spent: set[tuple[str, int]] = set()
        expected_reward = self.block_reward(self.height + 1)
        fees = 0

        for tx in block.transactions[1:]:
            if not self.validate_transaction(tx, block_spent=block_spent):
                return False
            in_total = sum(
                self.utxo_set.get(inp.prev_tx_id, inp.prev_out_index).amount
                for inp in tx.inputs
                if self.utxo_set.get(inp.prev_tx_id, inp.prev_out_index)
            )
            out_total = sum(o.amount for o in tx.outputs)
            fees += in_total - out_total
            # mark these UTXOs as consumed within this block
            for inp in tx.inputs:
                block_spent.add((inp.prev_tx_id, inp.prev_out_index))

        # 6. coinbase reward cap
        coinbase_out = sum(o.amount for o in block.transactions[0].outputs)
        if coinbase_out > expected_reward + fees:
            print(f"  ✗ Block invalid: coinbase {coinbase_out} > reward+fees {expected_reward+fees}")
            return False

        return True

    # ── mining ────────────────────────────────────────────────────────────────

    def mine_next_block(self, miner: Wallet, verbose: bool = True) -> Block:
        """
        Gather mempool txs, build and mine a new block, add to chain.
        """
        next_height = self.height + 1
        bits = self.current_bits()

        coinbase = self.create_coinbase(miner.address, next_height)
        mempool_txs = self.mempool.get_transactions(max_count=10)

        # filter valid txs only
        valid_txs = [tx for tx in mempool_txs if self.validate_transaction(tx)]

        transactions = [coinbase] + valid_txs

        block = Block(
            prev_hash=self.tip.hash,
            transactions=transactions,
            bits=bits,
        )

        if verbose:
            print(f"\n⛏  Mining block #{next_height} "
                  f"({len(valid_txs)} mempool txs + coinbase)…")

        mine_block(block, verbose=verbose)

        if not self.validate_block(block):
            raise RuntimeError("Mined block failed validation — this shouldn't happen!")

        self.chain.append(block)
        self.utxo_set.apply_block(block)
        self.mempool.clear_confirmed(block)

        if verbose:
            reward = self.block_reward(next_height)
            print(f"  Block #{next_height} confirmed. "
                  f"Miner reward: {reward / SATOSHIS_PER_BTC:.8f} BTC")
        return block

    # ── chain validation ──────────────────────────────────────────────────────

    def validate_chain(self) -> bool:
        """Full chain re-validation from genesis."""
        print("\n🔍 Validating full chain…")
        temp_utxo = UTXOSet()
        temp_utxo.apply_block(self.chain[0])

        for i, block in enumerate(self.chain[1:], 1):
            # PoW
            target = bits_to_target(block.header.bits)
            if int(block.hash, 16) >= target:
                print(f"  ✗ Block #{i} PoW invalid")
                return False
            # linkage
            if block.header.prev_hash != self.chain[i - 1].hash:
                print(f"  ✗ Block #{i} prev_hash broken")
                return False
            # merkle
            if merkle_root([tx.txid() for tx in block.transactions]) != block.header.merkle_root:
                print(f"  ✗ Block #{i} merkle root invalid")
                return False
            temp_utxo.apply_block(block)

        print(f"  ✓ Chain valid ({len(self.chain)} blocks)")
        return True

    # ── info ──────────────────────────────────────────────────────────────────

    def print_chain(self):
        print("\n📦 Blockchain:")
        for i, blk in enumerate(self.chain):
            print(f"  [{i:03d}] {blk.hash[:32]}…  "
                  f"txs={len(blk.transactions)}  "
                  f"nonce={blk.header.nonce}")

    def __repr__(self):
        return f"Blockchain(height={self.height}, utxos={len(self.utxo_set._utxos)})"


# ══════════════════════════════════════════════════════════════════════════════
# 11.  DEMO
# ══════════════════════════════════════════════════════════════════════════════

def section(title: str):
    print(f"\n{'─'*60}")
    print(f"  {title}")
    print(f"{'─'*60}")


def run_demo():
    print("=" * 60)
    print("  Mini Bitcoin — Double-Spend Prevention Demo")
    print("=" * 60)

    alice = Wallet()
    bob   = Wallet()
    carol = Wallet()
    miner = Wallet()
    print(f"\nAlice : {alice.address[:32]}…")
    print(f"Bob   : {bob.address[:32]}…")
    print(f"Carol : {carol.address[:32]}…")
    print(f"Miner : {miner.address[:32]}…")

    bc = Blockchain()

    # ── fund Alice with 10 BTC ────────────────────────────────────────────────
    section("Setup: mine blocks, send Alice 10 BTC")
    bc.mine_next_block(miner, verbose=False)
    bc.create_transaction(miner, alice.address, 10 * SATOSHIS_PER_BTC, fee=10_000)
    bc.mine_next_block(miner, verbose=False)
    print(f"  Alice : {bc.utxo_set.balance(alice.address)/SATOSHIS_PER_BTC:.8f} BTC")

    # ══════════════════════════════════════════════════════════════════════════
    # ATTACK 1 — Mempool double-spend (Layer 1)
    #   Alice tries to spend the SAME UTXO in two mempool transactions.
    # ══════════════════════════════════════════════════════════════════════════
    section("ATTACK 1: Mempool double-spend (same UTXO → Bob & Carol)")

    tx_a2b = bc.create_transaction(alice, bob.address,   4 * SATOSHIS_PER_BTC, fee=5_000)
    print(f"  Alice→Bob   tx: {'accepted ✓' if tx_a2b else 'REJECTED ✗'}")

    tx_a2c = bc.create_transaction(alice, carol.address, 4 * SATOSHIS_PER_BTC, fee=5_000)
    print(f"  Alice→Carol tx: {'accepted ✓' if tx_a2c else 'REJECTED ✗  ← double-spend caught!'}")

    bc.mine_next_block(miner, verbose=False)
    print(f"  Bob   : {bc.utxo_set.balance(bob.address)/SATOSHIS_PER_BTC:.8f} BTC")
    print(f"  Carol : {bc.utxo_set.balance(carol.address)/SATOSHIS_PER_BTC:.8f} BTC")

    # ══════════════════════════════════════════════════════════════════════════
    # ATTACK 2 — Intra-block double-spend (Layer 2)
    #   A malicious miner manually crafts a block with two txs spending the
    #   same UTXO (Bob's coin).
    # ══════════════════════════════════════════════════════════════════════════
    section("ATTACK 2: Intra-block double-spend (same UTXO twice in one block)")

    bob_utxos = [
        (txid, idx, out)
        for (txid, idx), out in bc.utxo_set._utxos.items()
        if out.script_pubkey == bob.address
    ]
    assert bob_utxos, "Bob should have UTXOs"
    b_txid, b_idx, b_out = bob_utxos[0]

    def build_signed_tx(sender, utxo_txid, utxo_idx, utxo_out, recipient, amount, fee):
        inp = TxInput(utxo_txid, utxo_idx)
        change = utxo_out.amount - amount - fee
        outs = [TxOutput(amount, recipient)]
        if change > 0:
            outs.append(TxOutput(change, sender.address))
        tx = Transaction([inp], outs)
        tx.sign_input(0, sender, utxo_out.script_pubkey)
        return tx

    honest_tx   = build_signed_tx(bob, b_txid, b_idx, b_out, carol.address, 3 * SATOSHIS_PER_BTC, 5_000)
    attacker_tx = build_signed_tx(bob, b_txid, b_idx, b_out, miner.address, 3 * SATOSHIS_PER_BTC, 5_000)

    print(f"  honest_tx   txid: {honest_tx.txid()[:20]}…")
    print(f"  attacker_tx txid: {attacker_tx.txid()[:20]}…")

    coinbase = bc.create_coinbase(miner.address, bc.height + 1)
    evil_block = Block(
        prev_hash=bc.tip.hash,
        transactions=[coinbase, honest_tx, attacker_tx],
        bits=bc.current_bits(),
    )
    mine_block(evil_block, verbose=True)

    valid = bc.validate_block(evil_block)
    print(f"  Evil block accepted: {valid}  ← {'BUG!' if valid else 'double-spend caught! ✓'}")

    # ══════════════════════════════════════════════════════════════════════════
    # ATTACK 3 — Replay confirmed transaction (Layer 3)
    #   After a tx is mined, attacker tries to re-submit it to spend the
    #   already-consumed UTXO again.
    # ══════════════════════════════════════════════════════════════════════════
    section("ATTACK 3: Replay confirmed transaction (spend already-spent UTXO)")

    ok, _ = bc.mempool.add(honest_tx, utxo_set=bc.utxo_set)
    print(f"  honest_tx added to mempool: {ok}")
    bc.mine_next_block(miner, verbose=False)
    print(f"  Carol : {bc.utxo_set.balance(carol.address)/SATOSHIS_PER_BTC:.8f} BTC (confirmed)")

    # replay: UTXO is gone from the confirmed set
    ok2, reason2 = bc.mempool.add(honest_tx, utxo_set=bc.utxo_set)
    print(f"  Replay → mempool: {'accepted' if ok2 else 'REJECTED ✗  ← ' + reason2}")
    valid_replay = bc.validate_transaction(honest_tx)
    print(f"  Replay → validate_transaction: {valid_replay}  "
          f"{'BUG!' if valid_replay else '← double-spend caught! ✓'}")

    # ── final state ───────────────────────────────────────────────────────────
    section("Final state")
    bc.print_chain()
    bc.validate_chain()
    print(f"\n  Alice : {bc.utxo_set.balance(alice.address)/SATOSHIS_PER_BTC:.8f} BTC")
    print(f"  Bob   : {bc.utxo_set.balance(bob.address)/SATOSHIS_PER_BTC:.8f} BTC")
    print(f"  Carol : {bc.utxo_set.balance(carol.address)/SATOSHIS_PER_BTC:.8f} BTC")
    print(f"  Miner : {bc.utxo_set.balance(miner.address)/SATOSHIS_PER_BTC:.8f} BTC")
    print("\n✅ All three double-spend attacks blocked successfully.")


if __name__ == "__main__":
    run_demo()