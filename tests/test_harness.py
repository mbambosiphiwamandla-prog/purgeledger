"""Tests for the scenario harness itself."""

from __future__ import annotations

import unittest

from purgeledger import harness


class HarnessTests(unittest.TestCase):
    def test_every_scenario_passes(self):
        results = harness.run()
        failed = [item for item in results if not item["passed"]]
        self.assertEqual(failed, [], [item["scenario"] for item in failed])

    def test_scenario_names(self):
        names = [item["scenario"] for item in harness.run()]
        for expected in (
            "clean_purge",
            "legal_hold",
            "shadow_copy",
            "missing_basis",
            "redaction",
            "vacuum_clears_deleted_rows",
            "idempotent_rerun",
            "tampered_ledger",
            "truncated_ledger",
            "policy_drift",
        ):
            self.assertIn(expected, names)
        self.assertEqual(len(names), 10)

    def test_each_scenario_checks_something(self):
        for item in harness.run():
            self.assertGreater(len(item["checks"]), 2, item["scenario"])

    def test_unknown_scenario_raises(self):
        with self.assertRaises(ValueError):
            harness.run(scenario="nope")

    def test_render(self):
        text = harness.render(harness.run())
        self.assertIn("10/10 scenarios passed", text)


if __name__ == "__main__":
    unittest.main()
