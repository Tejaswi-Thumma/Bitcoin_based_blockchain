from blockchain.utils import (
    sha256d,
    to_hex,
    from_hex
)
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
