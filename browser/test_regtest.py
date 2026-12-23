"""Integration tests for the real, pinned hashfund regtest binary."""

import hashlib
import os
import unittest

if __package__:
    from .regtest import GENESIS, Node, _solve
else:
    from regtest import GENESIS, Node, _solve


def _double_hash(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def bad_reward(block_hex):
    """Overpay the single OP_RETURN output by one, then fix both Merkle and PoW."""
    raw = bytes.fromhex(block_hex)
    if (raw[80] != 1 or raw[-15] != 1 or raw[-6:] != bytes.fromhex("016a00000000")
            or int.from_bytes(raw[-14:-6], "little") != 5_000_000_000):
        raise ValueError("expected one 50-coin OP_RETURN regtest coinbase")
    coinbase = raw[81:-14] + (5_000_000_001).to_bytes(8, "little") + raw[-6:]
    header = _solve(raw[:36] + _double_hash(coinbase) + raw[68:76])
    return (header + bytes([1]) + coinbase).hex()


class TestRegtest(unittest.TestCase):
    @unittest.skipUnless(os.getenv("QWENCOIN_NODE"), "node-14 archive required")
    def test_cross_node_window(self):
        from replay import QwencoinNode
        with Node() as source, QwencoinNode(os.environ["QWENCOIN_NODE"]) as peer:
            for height in range(1, 33):
                tip = source.advance()
                self.assertEqual(peer.accept(source.block(height)), tip)
                self.assertEqual(peer.block(height), source.block(height))

    def test_native_consensus(self):
        with Node() as source, Node() as destination:
            genesis = {"height": 0, "hash": GENESIS}
            self.assertEqual(source.tip(), genesis)
            self.assertEqual(destination.tip(), genesis)
            tip = source.advance()
            block = source.block(1)
            self.assertEqual(destination.tip(), genesis)
            overpaid = bad_reward(block)
            raw = bytes.fromhex(overpaid)
            self.assertEqual(_double_hash(raw[81:]), raw[36:68])
            self.assertLessEqual(int.from_bytes(_double_hash(raw[:80]), "little"), 0x7fffff << 232)
            for invalid, reason in [
                (block + "00", "trailing block data"),
                (block[:-2], "truncated block"),
                (block[:-2] + "01", "bad-txnmrklroot"),
                (overpaid, "bad-cb-amount"),
            ]:
                with self.subTest(reason=reason):
                    with self.assertRaisesRegex(ValueError, reason):
                        destination.accept(invalid)
                    self.assertEqual(destination.tip(), genesis)
            self.assertEqual(destination.accept(block), tip)
            self.assertEqual(destination.block(1), block)
            with self.assertRaisesRegex(ValueError, "extend"):
                destination.accept(block)
            self.assertEqual(destination.tip(), tip)
            # Cross the BIP34 OP_N boundary and median-time window.
            for height in range(2, 18):
                tip = source.advance()
                self.assertEqual(destination.accept(source.block(height)), tip)
            self.assertEqual(destination.tip(), {"height": 17, "hash": tip["hash"]})


if __name__ == "__main__":
    unittest.main()
