#!/usr/bin/env python3
"""Tests for the bounded signal scorer — impact amplifiers must actually score."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from learning_engine.scoring.engine import score  # noqa: E402


class TestScoring(unittest.TestCase):
    def test_impact_amplifiers_score_above_zero(self):
        # cross-tenant admin bypass is the highest-value impact; it must not be 0.
        self.assertGreater(score({"cross_tenant": 1, "admin_bypass": 1})["score"], 0.3)

    def test_amplifier_beats_cosmetic(self):
        self.assertGreater(
            score({"cross_tenant": 1})["score"],
            score({"missing_security_headers": 1})["score"],
        )

    def test_boost_still_multiplies(self):
        # base weight 0.15 * (1 + 0.30 boost) = 0.195 > 0.15.
        self.assertGreater(score({"cross_tenant": 1})["matched"]["cross_tenant"], 0.15)


if __name__ == "__main__":
    unittest.main(verbosity=2)
