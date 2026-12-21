"""Tests for the personal-data classifier."""

from __future__ import annotations

import unittest

from purgeledger import classify
from purgeledger.classify import (
    classify_column,
    classify_dataset,
    embedded_categories,
    luhn_ok,
    looks_like_card,
    looks_like_email,
    looks_like_phone,
    looks_like_sa_id,
    redact_value,
    rows_from_text,
)
from purgeledger.fixtures import card_number, sa_id


class LuhnTests(unittest.TestCase):
    def test_known_valid_number(self):
        self.assertTrue(luhn_ok("4111111111111111"))

    def test_known_invalid_number(self):
        self.assertFalse(luhn_ok("4111111111111112"))

    def test_too_short(self):
        self.assertFalse(luhn_ok("4"))


class SaIdTests(unittest.TestCase):
    def test_generated_id_is_accepted(self):
        for year, month, day, sequence in (
            (1994, 2, 11, 4021),
            (1985, 12, 31, 7777),
            (2000, 1, 1, 1),
        ):
            with self.subTest(year=year):
                self.assertTrue(looks_like_sa_id(sa_id(year, month, day, sequence)))

    def test_bad_checksum_is_rejected(self):
        value = sa_id(1994, 2, 11, 4021)
        broken = value[:-1] + str((int(value[-1]) + 1) % 10)
        self.assertFalse(looks_like_sa_id(broken))

    def test_impossible_month_is_rejected(self):
        self.assertFalse(looks_like_sa_id("9413114021082"))

    def test_impossible_day_is_rejected(self):
        self.assertFalse(looks_like_sa_id("9402314021082"))

    def test_wrong_citizenship_digit_is_rejected(self):
        value = list(sa_id(1994, 2, 11, 4021))
        value[10] = "5"
        self.assertFalse(looks_like_sa_id("".join(value)))

    def test_wrong_length_is_rejected(self):
        self.assertFalse(looks_like_sa_id("12345"))
        self.assertFalse(looks_like_sa_id("4111111111111111"))

    def test_spaces_and_dashes_are_tolerated(self):
        value = sa_id(1994, 2, 11, 4021)
        spaced = f"{value[0:6]} {value[6:10]} {value[10:]}"
        self.assertTrue(looks_like_sa_id(spaced))


class CardTests(unittest.TestCase):
    def test_generated_card_is_accepted(self):
        self.assertTrue(looks_like_card(card_number("411111111111", 101)))

    def test_spaces_are_tolerated(self):
        self.assertTrue(looks_like_card("4111 1111 1111 1111"))

    def test_bad_checksum_rejected(self):
        self.assertFalse(looks_like_card("4111111111111112"))

    def test_repeated_digit_rejected(self):
        self.assertFalse(looks_like_card("0000000000000000"))

    def test_too_short_rejected(self):
        self.assertFalse(looks_like_card("411111"))


class ContactTests(unittest.TestCase):
    def test_emails(self):
        for value in ("a@example.com", "first.last@sub.example.co.za"):
            self.assertTrue(looks_like_email(value))
        for value in ("a@", "a@b", "not an email", "a@b.c"):
            self.assertFalse(looks_like_email(value))

    def test_phone_numbers(self):
        for value in ("0821110001", "0115551234", "+27821110001", "+44 20 7946 0958"):
            self.assertTrue(looks_like_phone(value))
        for value in ("12345", "hello", "082111000"):
            self.assertFalse(looks_like_phone(value))


class ColumnTests(unittest.TestCase):
    def test_email_column_by_name(self):
        profile = classify_column("email_address", ["a@example.com"])
        self.assertIn(classify.CONTACT, profile.categories)
        self.assertTrue(profile.pii)

    def test_id_number_found_in_a_neutral_column(self):
        profile = classify_column("ref", [sa_id(1994, 2, 11, 4021)])
        self.assertIn(classify.IDENTIFIER, profile.categories)

    def test_health_column_is_special(self):
        profile = classify_column("medical_condition", ["hypertension"])
        self.assertIn(classify.HEALTH, profile.categories)
        self.assertTrue(profile.special)

    def test_plain_count_column_is_not_personal(self):
        profile = classify_column("headcount", [14, 5, 9])
        self.assertFalse(profile.pii)
        self.assertEqual(profile.evidence, [])

    def test_none_values_are_skipped(self):
        profile = classify_column("email", [None, "", "a@example.com"])
        self.assertEqual(profile.scanned, 1)

    def test_evidence_is_recorded(self):
        profile = classify_column("pan", [card_number("411111111111", 101)])
        self.assertTrue(any("column name" in item for item in profile.evidence))
        self.assertTrue(any("value" in item for item in profile.evidence))


class DatasetTests(unittest.TestCase):
    def test_dataset_profile_unions_columns(self):
        rows = [
            {"email": "a@example.com", "diagnosis": "flu", "count": 1},
            {"email": "b@example.com", "diagnosis": "cold", "count": 2},
        ]
        profile = classify_dataset(rows)
        self.assertTrue(profile.has_pii)
        self.assertTrue(profile.has_special)
        self.assertEqual(profile.pii_columns, ["diagnosis", "email"])
        self.assertIn(classify.HEALTH, profile.special_categories)

    def test_sample_limit_is_respected(self):
        rows = [{"email": f"user{index}@example.com"} for index in range(50)]
        profile = classify_dataset(rows, sample_limit=5)
        self.assertEqual(profile.columns["email"].scanned, 5)

    def test_empty_dataset(self):
        profile = classify_dataset([])
        self.assertFalse(profile.has_pii)


class TextRowTests(unittest.TestCase):
    def test_csv_with_header(self):
        rows = rows_from_text("email,id_number\na@example.com,123\n", "export.csv")
        self.assertEqual(rows[0]["email"], "a@example.com")
        self.assertEqual(rows[0]["path"], "export.csv")

    def test_plain_text_falls_back_to_lines(self):
        rows = rows_from_text("line one\nline two\n", "notes.txt")
        self.assertEqual([row["content"] for row in rows], ["line one", "line two"])

    def test_empty_file(self):
        rows = rows_from_text("", "empty.txt")
        self.assertEqual(rows, [{"path": "empty.txt", "content": ""}])

    def test_ragged_csv_falls_back(self):
        rows = rows_from_text("a,b\n1,2,3\n", "ragged.csv")
        self.assertEqual(rows[0]["content"], "a,b")


class EmbeddedTests(unittest.TestCase):
    def test_email_inside_a_sql_insert(self):
        line = "INSERT INTO t VALUES ('x','someone@example.co.za','0845550301');"
        self.assertIn(classify.CONTACT, embedded_categories(line))

    def test_id_number_inside_text(self):
        line = f"applicant id {sa_id(1990, 3, 3, 1211)} was rejected"
        self.assertIn(classify.IDENTIFIER, embedded_categories(line))

    def test_card_number_inside_text(self):
        line = f"charged to {card_number('411111111111', 101)} on file"
        self.assertIn(classify.FINANCIAL, embedded_categories(line))

    def test_plain_sentence_has_nothing(self):
        self.assertEqual(embedded_categories("Security Operations: 14"), set())

    def test_thirteen_digit_order_number_is_not_an_id(self):
        self.assertEqual(embedded_categories("order 1234567890123 shipped"), set())


class RedactionTests(unittest.TestCase):
    def test_redacted_value_replaces_everything(self):
        self.assertEqual(redact_value("4111111111111111"), "[REDACTED]")

    def test_none_stays_none(self):
        self.assertIsNone(redact_value(None))


if __name__ == "__main__":
    unittest.main()
