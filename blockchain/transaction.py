import json
from typing import Optional

from blockchain.wallet import Wallet
from blockchain.utils import (
    sha256d,
    hash160,
    to_hex,
    from_hex
)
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

