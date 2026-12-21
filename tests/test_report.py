"""Tests for text, JSON and HTML output."""

from __future__ import annotations

import json
import unittest

from purgeledger import engine, ledger as ledger_mod, report
from purgeledger.ledger import LedgerWriter
from purgeledger.policy import load_policy
from purgeledger.store import Store
from purgeledger.timeutil import parse_ts
from tests.helpers import DemoStoreCase

NOW = parse_ts("2026-12-21T22:50:00Z")


class TextReportTests(DemoStoreCase):
    def setUp(self):
        super().setUp()
        with Store(self.root) as store:
            self.plan = engine.build_plan(
                store, load_policy(str(self.policy_path)), NOW
            )

    def test_plan_text_has_the_basics(self):
        text = report.render_plan_text(self.plan, self.root)
        self.assertIn("PurgeLedger", text)
        self.assertIn("db:candidates", text)
        self.assertIn("SUMMARY", text)
        self.assertIn("39 records scanned", text)

    def test_plan_text_lists_findings(self):
        text = report.render_plan_text(self.plan, self.root)
        self.assertIn("unmanaged-pii", text)
        self.assertIn("P1", text)

    def test_plan_text_counts_match_the_table(self):
        text = report.render_plan_text(self.plan, self.root)
        row = [line for line in text.splitlines() if line.startswith("db:candidates")][0]
        self.assertIn("12", row)
        self.assertIn("5", row)

    def test_scan_text_shows_coverage(self):
        text = report.render_scan_text(self.plan, self.root)
        self.assertIn("COVERAGE", text)
        self.assertIn("rule R-CANDIDATES", text)
        self.assertIn("protected", text)
        self.assertIn("NONE", text)

    def test_plan_json_is_valid(self):
        payload = json.loads(report.render_plan_json(self.plan))
        self.assertEqual(payload["tool"], "purgeledger")
        self.assertEqual(len(payload["decisions"]), 39)


class HtmlReportTests(DemoStoreCase):
    def _ledger(self):
        with Store(self.root) as store:
            plan = engine.build_plan(
                store, load_policy(str(self.policy_path)), NOW
            )
            engine.apply_plan(store, plan, self.ledger_path)
        entries = ledger_mod.read_ledger(self.ledger_path)
        verify = ledger_mod.verify_ledger(self.ledger_path)
        return entries, verify

    def test_html_contains_the_evidence(self):
        entries, verify = self._ledger()
        page = report.render_html(entries, verify)
        self.assertIn("<!DOCTYPE html>", page)
        self.assertIn(verify.root, page)
        self.assertIn("chain intact", page)
        self.assertIn("PURGE-DEMO-2026-12", page)
        self.assertIn("db:candidates", page)
        self.assertIn("unmanaged copies", page)

    def test_html_is_self_contained(self):
        entries, verify = self._ledger()
        page = report.render_html(entries, verify)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_html_escapes_content(self):
        writer = LedgerWriter(self.ledger_path, "run-x")
        writer.append(
            {
                "event": "run_start",
                "run_id": "run-x",
                "ts": "2026-12-21T22:50:00Z",
                "policy_id": "P",
                "policy_version": "1",
                "jurisdiction": "test",
                "policy_sha256": "0" * 64,
                "inventory_digest": "0" * 64,
                "store_root": "<script>alert(1)</script>",
                "dry_run": False,
            }
        )
        writer.append(
            {
                "event": "decision",
                "run_id": "run-x",
                "ts": "2026-12-21T22:50:00Z",
                "action": "delete",
                "reason": "rule",
                "dataset": "db:<img src=x onerror=alert(2)>",
                "key": "K",
                "basis": "<b>bold</b>",
            }
        )
        writer.append(
            {
                "event": "run_end",
                "run_id": "run-x",
                "ts": "2026-12-21T22:50:00Z",
                "counts": {"delete": 1, "redact": 0, "keep_hold": 0, "unverified": 0, "orphan": 0},
                "applied": 1,
                "vacuumed": True,
                "dry_run": False,
                "errors": [],
            }
        )
        writer.close()
        entries = ledger_mod.read_ledger(self.ledger_path)
        page = report.render_html(entries, ledger_mod.verify_ledger(self.ledger_path))
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;script&gt;", page)

    def test_html_shows_one_run_only(self):
        for _ in range(2):
            with Store(self.root) as store:
                plan = engine.build_plan(
                    store, load_policy(str(self.policy_path)), NOW
                )
                engine.apply_plan(store, plan, self.ledger_path, dry_run=True)
        entries = ledger_mod.read_ledger(self.ledger_path)
        verify = ledger_mod.verify_ledger(self.ledger_path)
        page = report.render_html(entries, verify)
        self.assertEqual(len(verify.runs), 2)
        self.assertEqual(page.count('class="pill p1">delete</span>'), 12)

    def test_html_can_show_an_earlier_run(self):
        for _ in range(2):
            with Store(self.root) as store:
                plan = engine.build_plan(
                    store, load_policy(str(self.policy_path)), NOW
                )
                engine.apply_plan(store, plan, self.ledger_path, dry_run=True)
        entries = ledger_mod.read_ledger(self.ledger_path)
        verify = ledger_mod.verify_ledger(self.ledger_path)
        first_run = list(verify.runs)[0]
        page = report.render_html(entries, verify, run_id=first_run)
        self.assertIn(first_run, page)
        self.assertIn("shown here", page)
        self.assertEqual(page.count('class="pill p1">delete</span>'), 12)

    def test_html_reports_a_broken_chain(self):
        entries, _ = self._ledger()
        entries[1]["basis"] = "edited after the fact"
        with open(self.ledger_path, "w", encoding="utf-8") as handle:
            for entry in entries:
                handle.write(ledger_mod.canonical(entry) + "\n")
        verify = ledger_mod.verify_ledger(self.ledger_path)
        page = report.render_html(entries, verify)
        self.assertIn("chain broken", page)
        self.assertIn("hash-mismatch", page)


if __name__ == "__main__":
    unittest.main()
