"""End-to-end tests through the command line."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from purgeledger import cli
from tests.helpers import DemoStoreCase, read_rows, shipped_policy_payload, write_policy


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli.main([str(arg) for arg in args])
        except SystemExit as exc:  # argparse exits for --version and bad usage
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue(), err.getvalue()


class CliCase(DemoStoreCase):
    def purge(self, *extra, ledger=None):
        return run(
            "purge",
            "--store",
            self.root,
            "--policy",
            self.policy_path,
            "--now",
            "2026-12-21T22:50:00Z",
            "--ledger",
            ledger or self.ledger_path,
            *extra,
        )


class VersionTests(unittest.TestCase):
    def test_version_prints_and_exits_zero(self):
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertIn("purgeledger 1.0.0", out)


class ScanTests(CliCase):
    def test_scan_exits_clean(self):
        code, out, _ = run(
            "scan",
            "--store",
            self.root,
            "--policy",
            self.policy_path,
            "--now",
            "2026-12-21T22:50:00Z",
        )
        self.assertEqual(code, 0)
        self.assertIn("db:candidates", out)

    def test_scan_json_to_file(self):
        target = self.tmp / "scan.json"
        code, _, _ = run(
            "scan",
            "--store",
            self.root,
            "--policy",
            self.policy_path,
            "--now",
            "2026-12-21T22:50:00Z",
            "--format",
            "json",
            "--out",
            target,
        )
        self.assertEqual(code, 0)
        payload = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(len(payload["datasets"]), 9)

    def test_scan_without_a_policy(self):
        code, out, _ = run(
            "scan", "--store", self.root, "--now", "2026-12-21T22:50:00Z"
        )
        self.assertEqual(code, 0)
        self.assertIn("(no policy)", out)


class PlanTests(CliCase):
    def test_plan_exits_zero_by_default(self):
        code, out, _ = run(
            "plan",
            "--store",
            self.root,
            "--policy",
            self.policy_path,
            "--now",
            "2026-12-21T22:50:00Z",
        )
        self.assertEqual(code, 0)
        self.assertIn("SUMMARY", out)

    def test_plan_fails_on_p1(self):
        code, _, _ = run(
            "plan",
            "--store",
            self.root,
            "--policy",
            self.policy_path,
            "--now",
            "2026-12-21T22:50:00Z",
            "--fail-on",
            "p1",
        )
        self.assertEqual(code, 1)

    def test_plan_json(self):
        target = self.tmp / "plan.json"
        code, _, _ = run(
            "plan",
            "--store",
            self.root,
            "--policy",
            self.policy_path,
            "--now",
            "2026-12-21T22:50:00Z",
            "--format",
            "json",
            "--out",
            target,
        )
        self.assertEqual(code, 0)
        payload = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(payload["counts"]["delete"], 12)


class PurgeTests(CliCase):
    def test_dry_run_changes_nothing(self):
        code, out, _ = self.purge("--fail-on", "none")
        self.assertEqual(code, 0)
        self.assertIn("dry run", out)
        self.assertEqual(len(read_rows(self.root, "candidates")), 12)
        self.assertTrue(self.ledger_path.exists())

    def test_apply_purges(self):
        code, out, _ = self.purge("--apply", "--fail-on", "none")
        self.assertEqual(code, 0)
        self.assertEqual(len(read_rows(self.root, "candidates")), 7)
        self.assertIn("root", out)

    def test_default_gate_fails_on_p1(self):
        code, _, _ = self.purge("--apply")
        self.assertEqual(code, 1)

    def test_drift_refuses_to_run(self):
        payload = shipped_policy_payload()
        payload["rules"].append(
            {
                "id": "R-GHOST",
                "dataset": "db:leads",
                "age_basis": "created_at",
                "retain": "30d",
                "action": "delete",
                "basis": "gone",
            }
        )
        policy = write_policy(self.tmp, payload)
        code, _, err = run(
            "purge",
            "--store",
            self.root,
            "--policy",
            policy,
            "--now",
            "2026-12-21T22:50:00Z",
            "--ledger",
            self.ledger_path,
            "--apply",
        )
        self.assertEqual(code, 2)
        self.assertIn("refused", err)
        self.assertEqual(len(read_rows(self.root, "candidates")), 12)
        self.assertFalse(self.ledger_path.exists())

    def test_drift_can_be_allowed(self):
        payload = shipped_policy_payload()
        payload["rules"].append(
            {
                "id": "R-GHOST",
                "dataset": "db:leads",
                "age_basis": "created_at",
                "retain": "30d",
                "action": "delete",
                "basis": "gone",
            }
        )
        policy = write_policy(self.tmp, payload)
        code, _, _ = run(
            "purge",
            "--store",
            self.root,
            "--policy",
            policy,
            "--now",
            "2026-12-21T22:50:00Z",
            "--ledger",
            self.ledger_path,
            "--apply",
            "--allow-drift",
            "--fail-on",
            "none",
        )
        self.assertEqual(code, 0)
        self.assertEqual(len(read_rows(self.root, "candidates")), 7)


class VerifyAndReportTests(CliCase):
    def test_verify_ok(self):
        self.purge("--apply", "--fail-on", "none")
        code, out, _ = run("verify", "--ledger", self.ledger_path)
        self.assertEqual(code, 0)
        self.assertIn("chain intact", out)

    def test_verify_wrong_root(self):
        self.purge("--apply", "--fail-on", "none")
        code, out, _ = run(
            "verify", "--ledger", self.ledger_path, "--expect-root", "0" * 64
        )
        self.assertEqual(code, 2)
        self.assertIn("chain broken", out)

    def test_verify_json(self):
        self.purge("--apply", "--fail-on", "none")
        code, out, _ = run("verify", "--ledger", self.ledger_path, "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])

    def test_report_html(self):
        self.purge("--apply", "--fail-on", "none")
        target = self.tmp / "report.html"
        code, _, _ = run(
            "report", "--ledger", self.ledger_path, "--format", "html", "--out", target
        )
        self.assertEqual(code, 0)
        page = target.read_text(encoding="utf-8")
        self.assertIn("chain intact", page)

    def test_report_on_a_missing_ledger(self):
        target = self.tmp / "report.html"
        code, _, err = run(
            "report",
            "--ledger",
            self.tmp / "nothing.jsonl",
            "--format",
            "html",
            "--out",
            target,
        )
        self.assertEqual(code, 2)
        self.assertIn("no ledger", err)


class ErrorTests(CliCase):
    def test_missing_policy(self):
        code, _, err = run(
            "plan",
            "--store",
            self.root,
            "--policy",
            self.tmp / "nope.json",
            "--now",
            "2026-12-21T22:50:00Z",
        )
        self.assertEqual(code, 2)
        self.assertIn("policy file not found", err)

    def test_bad_clock(self):
        code, _, err = run(
            "plan",
            "--store",
            self.root,
            "--policy",
            self.policy_path,
            "--now",
            "sometime",
        )
        self.assertEqual(code, 2)
        self.assertIn("unrecognised timestamp", err)

    def test_missing_store(self):
        code, _, err = run(
            "plan",
            "--store",
            self.tmp / "nowhere",
            "--policy",
            self.policy_path,
        )
        self.assertEqual(code, 2)
        self.assertIn("store not found", err)


class DemoTests(CliCase):
    def test_demo_refuses_to_overwrite(self):
        code, out, _ = run("demo", "--store", self.root)
        self.assertEqual(code, 2)

    def test_demo_writes_a_new_store(self):
        target = self.tmp / "fresh"
        code, out, _ = run("demo", "--store", target)
        self.assertEqual(code, 0)
        self.assertTrue((target / "store.db").exists())
        self.assertTrue((target / "files" / "exports").is_dir())


class HarnessCommandTests(CliCase):
    def test_one_scenario(self):
        code, out, _ = run("harness", "--scenario", "clean_purge")
        self.assertEqual(code, 0)
        self.assertIn("PASS", out)


if __name__ == "__main__":
    unittest.main()
