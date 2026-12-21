"""Tests for policy loading and validation."""

from __future__ import annotations

import json
import unittest

from purgeledger.policy import PolicyError, load_policy, policy_sha256
from tests.helpers import SHIPPED_POLICY, TempCase, shipped_policy_payload, write_policy


class ShippedPolicyTests(TempCase):
    def setUp(self):
        super().setUp()
        self.policy = load_policy(str(SHIPPED_POLICY))

    def test_identity(self):
        self.assertEqual(self.policy.policy_id, "PURGE-DEMO-2026-12")
        self.assertEqual(self.policy.version, "1.0.0")
        self.assertEqual(self.policy.jurisdiction, "ZA-POPIA")

    def test_counts(self):
        self.assertEqual(len(self.policy.rules), 6)
        self.assertEqual(len(self.policy.protected), 1)
        self.assertEqual(len(self.policy.holds), 1)

    def test_rule_lookup(self):
        rule = self.policy.rule_for("db:candidates")
        self.assertIsNotNone(rule)
        self.assertEqual(rule.id, "R-CANDIDATES")
        self.assertEqual(rule.age_basis, "closed_at")
        self.assertEqual(rule.retain.label, "12m")
        self.assertEqual(rule.action, "delete")
        self.assertIsNone(self.policy.rule_for("db:nowhere"))

    def test_redact_rule_keeps_its_columns(self):
        rule = self.policy.rule_for("db:payment_cards")
        self.assertEqual(rule.action, "redact")
        self.assertEqual(rule.redact_columns, ["pan", "cvv", "cardholder_name"])

    def test_protected_lookup(self):
        entry = self.policy.protected_for("db:audit_log")
        self.assertIsNotNone(entry)
        self.assertIn("Companies Act", entry.basis)
        self.assertIsNone(self.policy.protected_for("db:candidates"))

    def test_holds_lookup(self):
        holds = self.policy.holds_for("db:candidates")
        self.assertEqual(len(holds), 1)
        self.assertEqual(holds[0].id, "H-2026-014")
        self.assertEqual(holds[0].selector, {"candidate_id": "CAND-1042"})

    def test_referenced_datasets(self):
        referenced = self.policy.referenced_datasets()
        self.assertIn("db:candidates", referenced)
        self.assertIn("files:exports", referenced)
        self.assertIn("db:audit_log", referenced)

    def test_digest_is_hex(self):
        self.assertEqual(len(self.policy.sha256), 64)
        self.assertEqual(self.policy.sha256, policy_sha256(str(SHIPPED_POLICY)))

    def test_as_dict_round_trips(self):
        payload = self.policy.as_dict()
        self.assertEqual(payload["policy_id"], self.policy.policy_id)
        self.assertEqual(len(payload["rules"]), 6)
        self.assertEqual(payload["rules"][0]["retain"], "12m")

    def test_hold_activity_window(self):
        hold = self.policy.holds[0]
        from purgeledger.timeutil import parse_ts

        self.assertTrue(hold.active(parse_ts("2026-12-21T00:00:00Z")))
        self.assertFalse(hold.active(parse_ts("2027-12-01T00:00:00Z")))

    def test_hold_matching(self):
        hold = self.policy.holds[0]
        self.assertTrue(hold.matches("db:candidates", {"candidate_id": "CAND-1042"}))
        self.assertFalse(hold.matches("db:candidates", {"candidate_id": "CAND-1043"}))
        self.assertFalse(hold.matches("db:employees", {"candidate_id": "CAND-1042"}))


class PolicyValidationTests(TempCase):
    def _payload(self):
        return shipped_policy_payload()

    def _load(self, payload):
        return load_policy(str(write_policy(self.tmp, payload)))

    def test_missing_file(self):
        with self.assertRaises(PolicyError):
            load_policy(str(self.tmp / "nope.json"))

    def test_invalid_json(self):
        path = self.tmp / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(PolicyError):
            load_policy(str(path))

    def test_not_an_object(self):
        path = self.tmp / "list.json"
        path.write_text("[]", encoding="utf-8")
        with self.assertRaises(PolicyError):
            load_policy(str(path))

    def test_missing_policy_id(self):
        payload = self._payload()
        del payload["policy_id"]
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_rule_missing_required_fields(self):
        for field in ("id", "dataset", "action", "age_basis", "retain", "basis"):
            with self.subTest(field=field):
                payload = self._payload()
                del payload["rules"][0][field]
                with self.assertRaises(PolicyError):
                    self._load(payload)

    def test_unknown_action(self):
        payload = self._payload()
        payload["rules"][0]["action"] = "archive"
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_duplicate_rule_id(self):
        payload = self._payload()
        payload["rules"][1]["id"] = payload["rules"][0]["id"]
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_two_rules_for_one_dataset(self):
        payload = self._payload()
        payload["rules"][1]["dataset"] = payload["rules"][0]["dataset"]
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_redact_without_columns(self):
        payload = self._payload()
        payload["rules"][2]["redact_columns"] = []
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_redact_on_a_file_dataset(self):
        payload = self._payload()
        payload["rules"][4]["action"] = "redact"
        payload["rules"][4]["redact_columns"] = ["content"]
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_bad_duration(self):
        payload = self._payload()
        payload["rules"][0]["retain"] = "12 months"
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_dataset_needs_a_prefix(self):
        payload = self._payload()
        payload["rules"][0]["dataset"] = "candidates"
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_protected_and_rule_on_one_dataset(self):
        payload = self._payload()
        payload["protected"].append({"dataset": "db:candidates", "basis": "conflict"})
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_hold_needs_a_selector(self):
        payload = self._payload()
        payload["holds"][0]["selector"] = {}
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_hold_without_a_reason(self):
        payload = self._payload()
        del payload["holds"][0]["reason"]
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_duplicate_hold_id(self):
        payload = self._payload()
        payload["holds"].append(json.loads(json.dumps(payload["holds"][0])))
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_hold_that_expires_before_it_opens(self):
        payload = self._payload()
        payload["holds"][0]["until"] = "2026-01-01"
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_unreadable_hold_date(self):
        payload = self._payload()
        payload["holds"][0]["opened"] = "sometime last year"
        with self.assertRaises(PolicyError):
            self._load(payload)

    def test_grace_period_is_optional(self):
        payload = self._payload()
        payload["rules"][0]["grace"] = "7d"
        policy = self._load(payload)
        self.assertEqual(policy.rule_for("db:candidates").grace.label, "7d")

    def test_keep_action_is_allowed(self):
        payload = self._payload()
        payload["rules"][0]["action"] = "keep"
        policy = self._load(payload)
        self.assertEqual(policy.rule_for("db:candidates").action, "keep")


if __name__ == "__main__":
    unittest.main()
