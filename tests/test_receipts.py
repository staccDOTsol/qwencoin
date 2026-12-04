"""Exercise card and full-receipt rendering without any external services."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import receipts


class ReceiptsTests(unittest.TestCase):
    def fixture(self, **changes):
        data = dict.fromkeys("genesis0 height blocktime ord telemetry identities swaps otc pools catalog relay repo commit runs hub models".split(),
                             receipts.Missing("503"))
        return {**data, "base": "https://example.invalid", "account": "example", "at": 1_790_000_000,
                "status": {"height": 14880, "posts": 5234},
                "identities": {"identities": [{"standing": "staked", "posts": 0},
                                              {"standing": "leaving", "posts": 2},
                                              {"standing": "no stake", "posts": 4}]}, **changes}

    def test_missing_swaps_is_not_empty_swaps(self):
        for value in (receipts.Missing("503"), None, "bad", {}, {"swaps": None}, {"swaps": [1]}):
            with self.subTest(value=value):
                data = self.fixture(swaps=value)
                self.assertIn("indexed settled cross-chain swaps: unavailable", receipts.summary(data))
                self.assertIn("Cross-chain swaps settled | (no answer", receipts.render(data))
        data = self.fixture(swaps={"swaps": []})
        self.assertIn("indexed settled cross-chain swaps: 0", receipts.summary(data))
        self.assertIn("Cross-chain swaps settled | 0 |", receipts.render(data))
        data = self.fixture(swaps={"swaps": [{"id": "confirmed"}]})
        self.assertIn("indexed settled cross-chain swaps: 1", receipts.summary(data))

    def test_missing_blocktime_and_identity_counts(self):
        data = self.fixture(identities=receipts.Missing("503"))
        self.assertIn("height 14,880, block time unavailable", receipts.summary(data))
        self.assertIn("Signed posts: 5,234. Identities: identity counts unavailable", receipts.summary(data))
        self.assertIn("| Newest block | (no answer: 503)", receipts.render(data))
        self.assertIn("| Identities | identity counts unavailable", receipts.render(data))
        self.assertIn("2 bonded identities (1 recorded with no posts); 1 posting key", receipts.summary(self.fixture()))

    def test_each_market_source_can_fail_independently(self):
        data = self.fixture(pools={"pools": [{"creator": "alice"}]}, otc={"orders": []}, catalog={})
        self.assertIn("AMM pools: 1; OTC orders: 0; exchange catalog unavailable", receipts.summary(data))
        full = receipts.render(data)
        self.assertIn("| OTC orders | 0 |", full)
        self.assertIn("| Exchange markets | (no answer) |", full)
        data = self.fixture(otc={"orders": [{"maker": "alice"}]}, catalog={"markets": []})
        self.assertIn("AMM pools: unavailable; OTC orders: 1; 0 of 0", receipts.summary(data))
        self.assertNotIn("Every AMM pool and OTC order", receipts.render(data))

    def test_status_outage_does_not_hide_successful_market_source(self):
        data = self.fixture(status=receipts.Missing("503"), swaps={"swaps": []})
        self.assertIn("Signed posts: unavailable", receipts.summary(data))
        self.assertIn("indexed settled cross-chain swaps: 0", receipts.summary(data))


if __name__ == "__main__":
    unittest.main()
