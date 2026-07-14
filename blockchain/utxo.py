from typing import Optional

from blockchain.block import Block
from blockchain.transaction import TxOutput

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

