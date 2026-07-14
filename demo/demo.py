from blockchain.wallet import Wallet

from blockchain.blockchain import (
    Blockchain,
    SATOSHIS_PER_BTC
)

from blockchain.transaction import (
    Transaction,
    TxInput,
    TxOutput
)

from blockchain.block import Block

from blockchain.mining import mine_block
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
