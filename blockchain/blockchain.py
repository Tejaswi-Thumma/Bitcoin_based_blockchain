from typing import Optional

from blockchain.wallet import Wallet

from blockchain.transaction import (
    Transaction,
    TxInput,
    TxOutput
)

from blockchain.block import Block

from blockchain.utxo import UTXOSet

from blockchain.mempool import Mempool

from blockchain.mining import (
    bits_to_target,
    mine_block
)

from blockchain.merkle import merkle_root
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

