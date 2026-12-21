"""Tests for reading and changing a store."""

from __future__ import annotations

import hashlib
import unittest

from purgeledger import classify
from purgeledger.store import Store, StoreError
from tests.helpers import DemoStoreCase, TempCase, make_store, read_rows


class InventoryTests(DemoStoreCase):
    def test_datasets_are_listed(self):
        with Store(self.root) as store:
            names = store.dataset_names()
        self.assertIn("db:candidates", names)
        self.assertIn("db:audit_log", names)
        self.assertIn("files:exports", names)
        self.assertIn("files:dev-copies", names)
        self.assertEqual(len(names), 9)

    def test_record_counts(self):
        with Store(self.root) as store:
            counts = {dataset.name: dataset.records for dataset in store.datasets()}
        self.assertEqual(counts["db:candidates"], 12)
        self.assertEqual(counts["db:audit_log"], 6)
        self.assertEqual(counts["files:exports"], 2)

    def test_kinds(self):
        with Store(self.root) as store:
            kinds = {dataset.name: dataset.kind for dataset in store.datasets()}
        self.assertEqual(kinds["db:candidates"], "table")
        self.assertEqual(kinds["files:exports"], "directory")

    def test_missing_store(self):
        with self.assertRaises(StoreError):
            Store(self.tmp / "nowhere")

    def test_store_without_a_database(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        with Store(empty) as store:
            self.assertFalse(store.has_db)
            self.assertEqual(store.datasets(), [])


class RecordTests(DemoStoreCase):
    def test_rows_carry_their_primary_key(self):
        with Store(self.root) as store:
            keys = [record.key for record in store.records("db:candidates")]
        self.assertIn("CAND-1042", keys)
        self.assertEqual(len(keys), 12)

    def test_primary_key_detection(self):
        with Store(self.root) as store:
            self.assertEqual(store.primary_key("candidates"), "candidate_id")
            self.assertEqual(store.primary_key("audit_log"), "entry_id")

    def test_table_without_a_primary_key_uses_rowid(self):
        root = make_store(
            self.tmp,
            {"notes": ("body TEXT, tag TEXT", [("one", "a"), ("two", "b")])},
        )
        with Store(root) as store:
            keys = [record.key for record in store.records("db:notes")]
        self.assertEqual(keys, ["1", "2"])

    def test_file_records_carry_size_and_digest(self):
        with Store(self.root) as store:
            records = {record.key: record for record in store.records("files:exports")}
        record = records["exports/candidates_export_2026-12.csv"]
        self.assertIsNotNone(record.digest)
        self.assertEqual(len(record.digest), 64)
        self.assertGreater(record.size, 0)
        self.assertIsNotNone(record.mtime)

    def test_unknown_dataset(self):
        with Store(self.root) as store:
            with self.assertRaises(StoreError):
                list(store.records("db:nothing"))
            with self.assertRaises(StoreError):
                list(store.records("nonsense"))

    def test_digest_matches_file_bytes(self):
        with Store(self.root) as store:
            record = next(iter(store.records("files:reports")))
            with open(record.path, "rb") as handle:
                on_disk = hashlib.sha256(handle.read()).hexdigest()
        self.assertEqual(record.digest, on_disk)


class ChangeTests(DemoStoreCase):
    def test_delete_row(self):
        with Store(self.root) as store:
            record = next(
                record
                for record in store.records("db:candidates")
                if record.key == "CAND-1043"
            )
            self.assertTrue(store.delete(record))
        ids = [row["candidate_id"] for row in read_rows(self.root, "candidates")]
        self.assertNotIn("CAND-1043", ids)
        self.assertEqual(len(ids), 11)

    def test_delete_file(self):
        with Store(self.root) as store:
            record = next(
                record
                for record in store.records("files:backups")
            )
            self.assertTrue(store.delete(record))
        self.assertEqual(list((self.root / "files" / "backups").iterdir()), [])

    def test_delete_missing_file_returns_false(self):
        with Store(self.root) as store:
            record = next(iter(store.records("files:backups")))
            path = record.path
            store.delete(record)
            record.path = path
            self.assertFalse(store.delete(record))

    def test_redact_row(self):
        with Store(self.root) as store:
            record = next(
                record
                for record in store.records("db:payment_cards")
                if record.key == "CARD-3001"
            )
            changed = store.redact(record, ["pan", "cvv", "cardholder_name"])
        self.assertEqual(sorted(changed), ["cardholder_name", "cvv", "pan"])
        row = [r for r in read_rows(self.root, "payment_cards") if r["card_id"] == "CARD-3001"][0]
        self.assertEqual(row["pan"], "[REDACTED]")
        self.assertEqual(row["customer_ref"], "CUST-8801")

    def test_redact_with_no_matching_columns(self):
        with Store(self.root) as store:
            record = next(iter(store.records("db:payment_cards")))
            with self.assertRaises(StoreError):
                store.redact(record, ["not_a_column"])

    def test_vacuum(self):
        with Store(self.root) as store:
            self.assertTrue(store.vacuum())

    def test_vacuum_without_a_database(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        with Store(empty) as store:
            self.assertFalse(store.vacuum())


class ProfileTests(DemoStoreCase):
    def test_table_profile_finds_personal_columns(self):
        with Store(self.root) as store:
            profile = store.profile("db:candidates")
        self.assertTrue(profile.has_pii)
        for column in ("email", "phone", "id_number", "full_name"):
            self.assertIn(column, profile.pii_columns)

    def test_table_profile_leaves_counts_alone(self):
        with Store(self.root) as store:
            profile = store.profile("db:audit_log")
        self.assertNotIn("action", profile.pii_columns)

    def test_file_profile_reads_csv_columns(self):
        with Store(self.root) as store:
            profile = store.profile("files:dev-copies")
        self.assertIn("medical_condition", profile.pii_columns)
        self.assertTrue(profile.has_special)

    def test_file_profile_reads_free_text(self):
        with Store(self.root) as store:
            profile = store.profile("files:reports")
        self.assertFalse(profile.has_pii)


class DigestTests(DemoStoreCase):
    def test_inventory_digest_is_stable(self):
        with Store(self.root) as store:
            first = store.inventory_digest()
        with Store(self.root) as store:
            second = store.inventory_digest()
        self.assertEqual(first, second)

    def test_inventory_digest_changes_when_a_record_goes(self):
        with Store(self.root) as store:
            before = store.inventory_digest()
            record = next(
                record
                for record in store.records("db:candidates")
                if record.key == "CAND-1043"
            )
            store.delete(record)
            after = store.inventory_digest()
        self.assertNotEqual(before, after)


if __name__ == "__main__":
    unittest.main()
