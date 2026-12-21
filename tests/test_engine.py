"""Tests for the decision engine and its safety rules."""

from __future__ import annotations

import json
import unittest

from purgeledger import engine
from purgeledger.engine import (
    DELETE,
    KEEP,
    REDACT,
    REASON_HOLD,
    REASON_NO_BASIS,
    REASON_ORPHAN,
    REASON_PROTECTED,
    REASON_UNVERIFIED,
    REASON_WITHIN,
    apply_plan,
    build_plan,
)
from purgeledger.policy import load_policy
from purgeledger.store import Store
from purgeledger.timeutil import parse_ts
from tests.helpers import (
    DemoStoreCase,
    TempCase,
    make_store,
    read_ledger,
    read_rows,
    write_policy,
)

NOW = parse_ts("2026-12-21T22:50:00Z")


def _mini_policy(tmp, dataset, action="delete", retain="12m", basis="closed_at",
                 redact_columns=None, extra_rules=None):
    payload = {
        "policy_id": "TEST",
        "version": "1",
        "jurisdiction": "test",
        "owner": "test",
        "rules": [
            {
                "id": "R1",
                "dataset": dataset,
                "age_basis": basis,
                "retain": retain,
                "action": action,
                "basis": "because the test says so",
            }
        ],
        "protected": [],
        "holds": [],
    }
    if redact_columns:
        payload["rules"][0]["redact_columns"] = redact_columns
    if extra_rules:
        payload["rules"].extend(extra_rules)
    return load_policy(str(write_policy(tmp, payload)))


class DemoPlanTests(DemoStoreCase):
    def setUp(self):
        super().setUp()
        with Store(self.root) as store:
            self.plan = build_plan(store, load_policy(str(self.policy_path)), NOW)

    def test_counts(self):
        counts = self.plan.counts()
        self.assertEqual(counts["scanned"], 39)
        self.assertEqual(counts["delete"], 12)
        self.assertEqual(counts["redact"], 3)
        self.assertEqual(counts["keep"], 24)
        self.assertEqual(counts["keep_hold"], 1)
        self.assertEqual(counts["keep_protected"], 6)
        self.assertEqual(counts["keep_within"], 6)
        self.assertEqual(counts["keep_unmanaged"], 2)
        self.assertEqual(counts["unverified"], 1)
        self.assertEqual(counts["orphan"], 1)
        self.assertEqual(counts["keep_no_basis"], 7)

    def test_counts_add_up(self):
        counts = self.plan.counts()
        self.assertEqual(
            counts["delete"] + counts["redact"] + counts["keep"], counts["scanned"]
        )

    def test_aged_candidates_are_deleted(self):
        deleted = {
            decision.key
            for decision in self.plan.decisions
            if decision.action == DELETE and decision.dataset == "db:candidates"
        }
        self.assertEqual(
            deleted, {"CAND-1043", "CAND-1044", "CAND-1045", "CAND-1046", "CAND-1047"}
        )

    def test_fresh_candidates_are_kept(self):
        kept = {
            decision.key
            for decision in self.plan.decisions
            if decision.reason == REASON_WITHIN and decision.dataset == "db:candidates"
        }
        self.assertEqual(kept, {"CAND-1048", "CAND-1049", "CAND-1050"})

    def test_hold_protects_an_aged_record(self):
        held = [d for d in self.plan.decisions if d.reason == REASON_HOLD]
        self.assertEqual(len(held), 1)
        self.assertEqual(held[0].key, "CAND-1042")
        self.assertEqual(held[0].hold_id, "H-2026-014")
        self.assertEqual(held[0].action, KEEP)

    def test_protected_dataset_is_left_alone(self):
        audit = [d for d in self.plan.decisions if d.dataset == "db:audit_log"]
        self.assertEqual(len(audit), 6)
        self.assertTrue(all(d.reason == REASON_PROTECTED for d in audit))

    def test_unreadable_date_is_unverified_and_kept(self):
        unverified = [d for d in self.plan.decisions if d.reason == REASON_UNVERIFIED]
        self.assertEqual(len(unverified), 1)
        self.assertEqual(unverified[0].key, "CAND-1052")
        self.assertEqual(unverified[0].action, KEEP)
        self.assertIn("cannot be read", unverified[0].detail)

    def test_missing_date_is_not_a_data_quality_finding(self):
        no_basis = [d for d in self.plan.decisions if d.reason == REASON_NO_BASIS]
        self.assertEqual({d.key for d in no_basis if d.dataset == "db:candidates"},
                         {"CAND-1051", "CAND-1053"})

    def test_orphan_copy_is_a_p1(self):
        findings = [f for f in self.plan.findings if f.code == "unmanaged-pii"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].dataset, "files:dev-copies")
        self.assertEqual(findings[0].severity, "P1")
        self.assertIn("health", findings[0].detail)

    def test_orphan_copy_is_never_deleted(self):
        orphans = [d for d in self.plan.decisions if d.reason == REASON_ORPHAN]
        self.assertEqual(len(orphans), 1)
        self.assertEqual(orphans[0].action, KEEP)
        self.assertEqual(orphans[0].key, "*")

    def test_dataset_without_personal_data_is_not_flagged(self):
        self.assertFalse(
            any(f.dataset == "files:reports" for f in self.plan.findings)
        )

    def test_redaction_targets_three_closed_cards(self):
        redacted = {d.key for d in self.plan.decisions if d.action == REDACT}
        self.assertEqual(redacted, {"CARD-3001", "CARD-3002", "CARD-3003"})

    def test_open_card_is_not_redacted(self):
        card = [d for d in self.plan.decisions if d.key == "CARD-3004"][0]
        self.assertEqual(card.action, KEEP)
        self.assertEqual(card.reason, REASON_NO_BASIS)

    def test_files_use_modification_time(self):
        deleted = {
            d.key for d in self.plan.decisions if d.action == DELETE and d.dataset.startswith("files:")
        }
        self.assertEqual(
            deleted,
            {
                "backups/hr_backup_2023-06.sql",
                "exports/candidates_export_2025-11.csv",
            },
        )

    def test_plan_has_blockers(self):
        self.assertTrue(self.plan.has_blockers())
        self.assertEqual(len(self.plan.findings_by_severity("P1")), 1)

    def test_inventory_digest_present(self):
        self.assertEqual(len(self.plan.inventory_digest), 64)

    def test_plan_json_shape(self):
        payload = self.plan.as_dict()
        self.assertEqual(payload["tool"], "purgeledger")
        self.assertIn("counts", payload)
        self.assertIn("findings", payload)
        self.assertIn("decisions", payload)
        self.assertEqual(payload["policy"]["policy_id"], "PURGE-DEMO-2026-12")

    def test_due_dates_are_recorded(self):
        decision = [d for d in self.plan.decisions if d.key == "CAND-1043"][0]
        self.assertEqual(decision.due, "2026-03-19T00:00:00Z")
        self.assertEqual(decision.rule_id, "R-CANDIDATES")
        self.assertGreater(decision.age_days, 600)


class BoundaryTests(TempCase):
    def _store(self, closed_at):
        return make_store(
            self.tmp,
            {
                "people": (
                    "id TEXT PRIMARY KEY, email TEXT, closed_at TEXT",
                    [("P-1", "a@example.com", closed_at)],
                )
            },
        )

    def _plan(self, closed_at, action="delete", retain="12m"):
        root = self._store(closed_at)
        policy = _mini_policy(self.tmp, "db:people", action=action, retain=retain)
        with Store(root) as store:
            return build_plan(store, policy, NOW)

    def test_exactly_due_is_deleted(self):
        plan = self._plan("2025-12-21T22:50:00Z")
        self.assertEqual(plan.decisions[0].action, DELETE)

    def test_one_second_early_is_kept(self):
        plan = self._plan("2025-12-21T22:50:01Z")
        self.assertEqual(plan.decisions[0].action, KEEP)
        self.assertEqual(plan.decisions[0].reason, REASON_WITHIN)

    def test_keep_action_never_deletes(self):
        plan = self._plan("2015-01-01", action="keep")
        self.assertEqual(plan.decisions[0].action, KEEP)
        self.assertEqual(plan.decisions[0].reason, engine.REASON_RULE)

    def test_missing_age_column_is_unverified(self):
        root = make_store(
            self.tmp,
            {"people": ("id TEXT PRIMARY KEY, email TEXT", [("P-1", "a@example.com")])},
        )
        policy = _mini_policy(self.tmp, "db:people", basis="closed_at")
        with Store(root) as store:
            plan = build_plan(store, policy, NOW)
        self.assertEqual(plan.decisions[0].reason, REASON_UNVERIFIED)
        self.assertIn("not in this dataset", plan.decisions[0].detail)

    def test_redact_without_its_columns_is_unverified(self):
        root = make_store(
            self.tmp,
            {
                "people": (
                    "id TEXT PRIMARY KEY, email TEXT, closed_at TEXT",
                    [("P-1", "a@example.com", "2020-01-01")],
                )
            },
        )
        policy = _mini_policy(
            self.tmp, "db:people", action="redact", redact_columns=["pan"]
        )
        with Store(root) as store:
            plan = build_plan(store, policy, NOW)
        self.assertEqual(plan.decisions[0].reason, REASON_UNVERIFIED)
        self.assertIn("redact_columns", plan.decisions[0].detail)

    def test_grace_period_delays_deletion(self):
        root = self._store("2025-12-20")
        payload = {
            "policy_id": "TEST",
            "rules": [
                {
                    "id": "R1",
                    "dataset": "db:people",
                    "age_basis": "closed_at",
                    "retain": "12m",
                    "grace": "30d",
                    "action": "delete",
                    "basis": "test",
                }
            ],
        }
        policy = load_policy(str(write_policy(self.tmp, payload)))
        with Store(root) as store:
            plan = build_plan(store, policy, NOW)
        self.assertEqual(plan.decisions[0].action, KEEP)
        self.assertEqual(plan.decisions[0].reason, REASON_WITHIN)


class OrphanSeverityTests(TempCase):
    def _plan(self, rows):
        root = make_store(
            self.tmp,
            {"leads": ("id TEXT PRIMARY KEY, email TEXT, note TEXT", rows)},
        )
        payload = {"policy_id": "TEST", "rules": [], "protected": [], "holds": []}
        policy = load_policy(str(write_policy(self.tmp, payload)))
        with Store(root) as store:
            return build_plan(store, policy, NOW)

    def test_ordinary_personal_data_is_p2(self):
        plan = self._plan([("L-1", "a@example.com", "call back")])
        findings = [f for f in plan.findings if f.code == "unmanaged-pii"]
        self.assertEqual(findings[0].severity, "P2")

    def test_special_personal_data_is_p1(self):
        root = make_store(
            self.tmp,
            {
                "patients": (
                    "id TEXT PRIMARY KEY, email TEXT, diagnosis TEXT",
                    [("P-1", "a@example.com", "flu")],
                )
            },
        )
        payload = {"policy_id": "TEST", "rules": [], "protected": [], "holds": []}
        policy = load_policy(str(write_policy(self.tmp, payload)))
        with Store(root) as store:
            plan = build_plan(store, policy, NOW)
        findings = [f for f in plan.findings if f.code == "unmanaged-pii"]
        self.assertEqual(findings[0].severity, "P1")

    def test_clean_dataset_raises_nothing(self):
        plan = self._plan([])
        self.assertEqual(plan.findings, [])


class PolicyDriftTests(TempCase):
    def test_missing_dataset_is_reported(self):
        root = make_store(
            self.tmp,
            {"people": ("id TEXT PRIMARY KEY, closed_at TEXT", [("P-1", "2020-01-01")])},
        )
        policy = _mini_policy(
            self.tmp,
            "db:people",
            extra_rules=[
                {
                    "id": "R2",
                    "dataset": "db:leads",
                    "age_basis": "created_at",
                    "retain": "30d",
                    "action": "delete",
                    "basis": "gone",
                }
            ],
        )
        with Store(root) as store:
            plan = build_plan(store, policy, NOW)
        drift = [f for f in plan.findings if f.code == "policy-drift"]
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0].dataset, "db:leads")
        self.assertEqual(drift[0].severity, "P2")


class RowDigestTests(TempCase):
    def test_digest_masks_personal_fields(self):
        root = make_store(
            self.tmp,
            {
                "people": (
                    "email TEXT, status TEXT, closed_at TEXT",
                    [
                        ("one@example.com", "closed", "2020-01-01"),
                        ("two@example.com", "closed", "2020-01-01"),
                        ("one@example.com", "open", "2020-01-01"),
                    ],
                )
            },
        )
        policy = _mini_policy(self.tmp, "db:people")
        with Store(root) as store:
            plan = build_plan(store, policy, NOW)
        digests = [d.digest for d in plan.decisions if d.action == DELETE]
        self.assertEqual(len(digests), 3)
        # rows 1 and 2 differ only in a personal field, so they hash the same
        self.assertEqual(digests[0], digests[1])
        # row 3 differs in a non-personal field, so it does not
        self.assertNotEqual(digests[0], digests[2])

    def test_digest_is_not_the_personal_value(self):
        root = make_store(
            self.tmp,
            {
                "people": (
                    "id TEXT PRIMARY KEY, email TEXT, closed_at TEXT",
                    [("P-1", "one@example.com", "2020-01-01")],
                )
            },
        )
        policy = _mini_policy(self.tmp, "db:people")
        with Store(root) as store:
            plan = build_plan(store, policy, NOW)
        digest = plan.decisions[0].digest
        self.assertNotIn("one@example.com", digest)


class ApplyTests(DemoStoreCase):
    def _plan(self, store):
        return build_plan(store, load_policy(str(self.policy_path)), NOW)

    def test_dry_run_changes_nothing(self):
        with Store(self.root) as store:
            plan = self._plan(store)
            result = apply_plan(store, plan, self.ledger_path, dry_run=True)
        self.assertEqual(len(read_rows(self.root, "candidates")), 12)
        self.assertEqual(result.applied, 0)
        entries = read_ledger(self.ledger_path)
        self.assertTrue(entries[0]["dry_run"])
        self.assertFalse(result.vacuumed)

    def test_apply_deletes_and_redacts(self):
        with Store(self.root) as store:
            plan = self._plan(store)
            result = apply_plan(store, plan, self.ledger_path)
        self.assertEqual(len(read_rows(self.root, "candidates")), 7)
        self.assertEqual(result.applied, 15)
        self.assertTrue(result.vacuumed)

    def test_ledger_records_hold_and_gaps(self):
        with Store(self.root) as store:
            plan = self._plan(store)
            apply_plan(store, plan, self.ledger_path)
        entries = read_ledger(self.ledger_path)
        self.assertTrue(any(e.get("reason") == "hold" for e in entries))
        self.assertTrue(any(e.get("reason") == "unverified" for e in entries))
        self.assertTrue(any(e.get("reason") == "orphan" for e in entries))

    def test_ledger_never_holds_a_deleted_email(self):
        with Store(self.root) as store:
            plan = self._plan(store)
            apply_plan(store, plan, self.ledger_path)
        raw = self.ledger_path.read_text(encoding="utf-8")
        self.assertNotIn("s.ndlovu@example.co.za", raw)
        self.assertNotIn("a.patel@example.co.za", raw)

    def test_second_run_deletes_nothing(self):
        with Store(self.root) as store:
            apply_plan(store, self._plan(store), self.ledger_path)
        with Store(self.root) as store:
            second = apply_plan(store, self._plan(store), self.ledger_path)
        self.assertEqual(second.counts["delete"], 0)
        self.assertEqual(second.counts["redact"], 0)

    def test_run_id_can_be_pinned(self):
        with Store(self.root) as store:
            plan = self._plan(store)
            result = apply_plan(store, plan, self.ledger_path, run_id="run-fixed")
        self.assertEqual(result.run_id, "run-fixed")
        self.assertEqual(read_ledger(self.ledger_path)[0]["run_id"], "run-fixed")

    def test_missing_record_at_apply_time_is_reported(self):
        with Store(self.root) as store:
            plan = self._plan(store)
        # a colleague deletes one row between the plan and the purge
        with Store(self.root) as store:
            record = next(
                r for r in store.records("db:candidates") if r.key == "CAND-1043"
            )
            store.delete(record)
        with Store(self.root) as store:
            result = apply_plan(store, plan, self.ledger_path)
        self.assertTrue(result.errors)
        self.assertIn("CAND-1043", result.errors[0])

    def test_summary_counts_match_the_ledger(self):
        from purgeledger.ledger import verify_ledger

        with Store(self.root) as store:
            plan = self._plan(store)
            apply_plan(store, plan, self.ledger_path)
        result = verify_ledger(self.ledger_path)
        self.assertTrue(result.ok, result.errors)


if __name__ == "__main__":
    unittest.main()
