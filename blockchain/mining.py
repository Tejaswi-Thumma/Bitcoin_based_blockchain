import time

from blockchain.block import Block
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
