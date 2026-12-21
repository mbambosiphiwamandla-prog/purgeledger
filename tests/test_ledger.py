"""Tests for the hash-chained ledger and its verifier."""

from __future__ import annotations

import json
import unittest

from purgeledger.ledger import (
    GENESIS,
    HASH_PREFIX,
    LedgerWriter,
    canonical,
    entry_hash,
    read_ledger,
    verify_ledger,
)
from tests.helpers import TempCase

TS = "2026-12-21T22:50:00Z"


def write_run(path, run_id="run-1", deletes=2, counts=None, closed=True):
    writer = LedgerWriter(path, run_id)
    writer.append(
        {"event": "run_start", "run_id": run_id, "ts": TS, "dry_run": False}
    )
    for index in range(deletes):
        writer.append(
            {
                "event": "decision",
                "run_id": run_id,
                "ts": TS,
                "action": "delete",
                "reason": "rule",
                "dataset": "db:people",
                "key": f"P-{index}",
                "basis": "test basis",
                "digest": "abc",
                "columns": [],
            }
        )
    if closed:
        writer.append(
            {
                "event": "run_end",
                "run_id": run_id,
                "ts": TS,
                "counts": counts
                if counts is not None
                else {
                    "delete": deletes,
                    "redact": 0,
                    "keep_hold": 0,
                    "unverified": 0,
                    "orphan": 0,
                },
                "applied": deletes,
                "vacuumed": True,
                "dry_run": False,
                "errors": [],
            }
        )
    writer.close()
    return writer


def rewrite(path, entries):
    with open(path, "w", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(canonical(entry) + "\n")


class CanonicalTests(unittest.TestCase):
    def test_key_order_does_not_matter(self):
        self.assertEqual(canonical({"b": 1, "a": 2}), canonical({"a": 2, "b": 1}))

    def test_no_whitespace(self):
        self.assertEqual(canonical({"a": 1}), '{"a":1}')

    def test_hash_ignores_the_hash_field(self):
        entry = {"seq": 1, "event": "x", "hash": "one"}
        other = {"seq": 1, "event": "x", "hash": "two"}
        self.assertEqual(entry_hash(entry), entry_hash(other))

    def test_hash_changes_with_content(self):
        self.assertNotEqual(
            entry_hash({"seq": 1, "event": "x"}), entry_hash({"seq": 1, "event": "y"})
        )


class WriterTests(TempCase):
    def test_chain_starts_at_genesis(self):
        writer = LedgerWriter(self.ledger_path, "run-1")
        entry = writer.append({"event": "run_start", "run_id": "run-1", "ts": TS})
        writer.close()
        self.assertEqual(entry["seq"], 1)
        self.assertEqual(entry["prev"], HASH_PREFIX + GENESIS)
        self.assertEqual(entry["hash"], HASH_PREFIX + entry_hash(entry))

    def test_sequence_increases(self):
        writer = LedgerWriter(self.ledger_path, "run-1")
        first = writer.append({"event": "a"})
        second = writer.append({"event": "b"})
        writer.close()
        self.assertEqual(second["seq"], 2)
        self.assertEqual(second["prev"], first["hash"])

    def test_root_is_the_last_hash(self):
        writer = LedgerWriter(self.ledger_path, "run-1")
        writer.append({"event": "a"})
        last = writer.append({"event": "b"})
        writer.close()
        self.assertEqual(writer.root, last["hash"])

    def test_a_new_writer_continues_the_chain(self):
        first = LedgerWriter(self.ledger_path, "run-1")
        first.append({"event": "a"})
        root = first.root
        first.close()

        second = LedgerWriter(self.ledger_path, "run-2")
        entry = second.append({"event": "b"})
        second.close()
        self.assertEqual(entry["seq"], 2)
        self.assertEqual(entry["prev"], root)

    def test_writer_creates_missing_directories(self):
        nested = self.tmp / "runs" / "2026" / "ledger.jsonl"
        writer = LedgerWriter(nested, "run-1")
        writer.append({"event": "a"})
        writer.close()
        self.assertTrue(nested.exists())


class VerifyTests(TempCase):
    def test_a_clean_ledger_verifies(self):
        write_run(self.ledger_path)
        result = verify_ledger(self.ledger_path)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.entries, 4)
        self.assertEqual(len(result.runs), 1)

    def test_root_is_reported(self):
        write_run(self.ledger_path)
        result = verify_ledger(self.ledger_path)
        self.assertTrue(result.root.startswith(HASH_PREFIX))

    def test_expected_root_matches(self):
        write_run(self.ledger_path)
        root = verify_ledger(self.ledger_path).root
        self.assertTrue(verify_ledger(self.ledger_path, expect_root=root).ok)
        self.assertTrue(
            verify_ledger(self.ledger_path, expect_root=root[len(HASH_PREFIX):]).ok
        )

    def test_expected_root_mismatch(self):
        write_run(self.ledger_path)
        result = verify_ledger(self.ledger_path, expect_root="0" * 64)
        self.assertFalse(result.ok)
        self.assertEqual(result.errors[-1]["code"], "root-mismatch")

    def test_missing_ledger(self):
        result = verify_ledger(self.tmp / "nothing.jsonl")
        self.assertFalse(result.ok)
        self.assertEqual(result.errors[0]["code"], "missing-ledger")

    def test_empty_ledger(self):
        self.ledger_path.write_text("", encoding="utf-8")
        result = verify_ledger(self.ledger_path)
        self.assertFalse(result.ok)
        self.assertEqual(result.errors[0]["code"], "empty-ledger")

    def test_unreadable_line(self):
        self.ledger_path.write_text("{not json}\n", encoding="utf-8")
        result = verify_ledger(self.ledger_path)
        self.assertFalse(result.ok)
        self.assertEqual(result.errors[0]["code"], "unreadable-ledger")

    def test_edited_entry_is_caught(self):
        write_run(self.ledger_path)
        entries = read_ledger(self.ledger_path)
        entries[1]["basis"] = "a basis nobody wrote"
        rewrite(self.ledger_path, entries)
        result = verify_ledger(self.ledger_path)
        codes = {error["code"] for error in result.errors}
        self.assertFalse(result.ok)
        self.assertIn("hash-mismatch", codes)
        self.assertIn("broken-link", codes)

    def test_removed_entry_is_caught(self):
        write_run(self.ledger_path)
        entries = read_ledger(self.ledger_path)
        del entries[1]
        rewrite(self.ledger_path, entries)
        result = verify_ledger(self.ledger_path)
        codes = {error["code"] for error in result.errors}
        self.assertFalse(result.ok)
        self.assertIn("sequence-gap", codes)
        self.assertIn("broken-link", codes)

    def test_edited_summary_is_caught(self):
        write_run(self.ledger_path)
        entries = read_ledger(self.ledger_path)
        entries[-1]["counts"]["delete"] = 99
        rewrite(self.ledger_path, entries)
        result = verify_ledger(self.ledger_path)
        codes = {error["code"] for error in result.errors}
        self.assertIn("summary-count-mismatch", codes)

    def test_reordering_is_caught(self):
        write_run(self.ledger_path)
        entries = read_ledger(self.ledger_path)
        entries[1], entries[2] = entries[2], entries[1]
        rewrite(self.ledger_path, entries)
        result = verify_ledger(self.ledger_path)
        self.assertFalse(result.ok)

    def test_run_without_an_end(self):
        write_run(self.ledger_path, closed=False)
        result = verify_ledger(self.ledger_path)
        codes = {error["code"] for error in result.errors}
        self.assertIn("run-without-end", codes)

    def test_decisions_without_a_start(self):
        writer = LedgerWriter(self.ledger_path, "run-9")
        writer.append({"event": "decision", "run_id": "run-9", "action": "delete"})
        writer.close()
        result = verify_ledger(self.ledger_path)
        codes = {error["code"] for error in result.errors}
        self.assertIn("run-without-start", codes)

    def test_two_runs_both_verified(self):
        write_run(self.ledger_path, run_id="run-1")
        write_run(self.ledger_path, run_id="run-2")
        result = verify_ledger(self.ledger_path)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(len(result.runs), 2)

    def test_run_summary_reports_counts(self):
        write_run(self.ledger_path, deletes=3)
        result = verify_ledger(self.ledger_path)
        self.assertEqual(result.runs["run-1"]["counts"]["delete"], 3)
        self.assertEqual(result.runs["run-1"]["decisions"], 3)

    def test_result_serialises(self):
        write_run(self.ledger_path)
        payload = verify_ledger(self.ledger_path).as_dict()
        json.dumps(payload)
        self.assertIn("ok", payload)
        self.assertIn("root", payload)


if __name__ == "__main__":
    unittest.main()
