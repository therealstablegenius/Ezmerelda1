import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ezmerelda_mission.rate_limit import RateCap, RateCapConfig


class RateCapTests(unittest.TestCase):
    def setUp(self):
        self.now = [1000.0]
        self.cap = RateCap(
            RateCapConfig(burst=3, refill_per_minute=6, per_client_daily=5,
                          global_daily=8),
            salt=b"test-salt", clock=lambda: self.now[0])

    def test_burst_then_refill(self):
        for _ in range(3):
            self.assertTrue(self.cap.check("1.2.3.4").allowed)
        blocked = self.cap.check("1.2.3.4")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.reason, "burst_rate_cap")
        self.assertGreater(blocked.retry_after_seconds, 0)
        self.now[0] += 10  # 6/min -> 1 token in 10s
        self.assertTrue(self.cap.check("1.2.3.4").allowed)

    def test_clients_are_independent_and_hashed(self):
        for _ in range(3):
            self.cap.check("1.2.3.4")
        self.assertTrue(self.cap.check("5.6.7.8").allowed)
        self.assertNotIn("1.2.3.4", str(self.cap.cost_log))

    def test_daily_and_global_caps(self):
        self.now[0] += 3600
        for i in range(5):
            self.now[0] += 60
            self.assertTrue(self.cap.check("1.2.3.4").allowed, i)
        self.assertEqual(self.cap.check("1.2.3.4").reason, "client_daily_cap")

    def test_input_and_history_caps(self):
        self.assertEqual(self.cap.check("x", input_chars=1001).reason, "input_too_long")
        self.assertEqual(
            self.cap.check("x", history_messages=11).reason, "history_too_long")

    def test_salt_required(self):
        with self.assertRaises(ValueError):
            RateCap(salt=b"")


if __name__ == "__main__":
    unittest.main()
