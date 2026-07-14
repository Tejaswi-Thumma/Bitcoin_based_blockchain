from blockchain.transaction import Transaction
from blockchain.block import Block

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

