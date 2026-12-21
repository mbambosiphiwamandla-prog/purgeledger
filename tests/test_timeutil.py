"""Tests for time parsing and retention arithmetic."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from purgeledger.timeutil import (
    Duration,
    TimeError,
    days_between,
    days_to_ymd,
    format_ts,
    parse_duration,
    parse_ts,
)

UTC = timezone.utc


class ParseTimestampTests(unittest.TestCase):
    def test_iso_with_z(self):
        self.assertEqual(
            parse_ts("2026-12-21T22:50:00Z"), datetime(2026, 12, 21, 22, 50, tzinfo=UTC)
        )

    def test_iso_with_offset_is_converted_to_utc(self):
        parsed = parse_ts("2026-12-22T00:50:00+02:00")
        self.assertEqual(parsed, datetime(2026, 12, 21, 22, 50, tzinfo=UTC))

    def test_naive_timestamp_is_treated_as_utc(self):
        self.assertEqual(
            parse_ts("2026-12-21T22:50:00"), datetime(2026, 12, 21, 22, 50, tzinfo=UTC)
        )

    def test_date_only(self):
        self.assertEqual(parse_ts("2025-02-14"), datetime(2025, 2, 14, tzinfo=UTC))

    def test_epoch_seconds(self):
        self.assertEqual(parse_ts(0), datetime(1970, 1, 1, tzinfo=UTC))
        self.assertEqual(parse_ts(1797000000).year, 2026)

    def test_epoch_as_string(self):
        self.assertEqual(parse_ts("0"), datetime(1970, 1, 1, tzinfo=UTC))

    def test_plain_formats(self):
        self.assertEqual(parse_ts("2025/02/14"), datetime(2025, 2, 14, tzinfo=UTC))
        self.assertEqual(parse_ts("20250214"), datetime(2025, 2, 14, tzinfo=UTC))
        self.assertEqual(parse_ts("14 Feb 2025"), datetime(2025, 2, 14, tzinfo=UTC))

    def test_empty_returns_none(self):
        self.assertIsNone(parse_ts(None))
        self.assertIsNone(parse_ts(""))
        self.assertIsNone(parse_ts("   "))

    def test_junk_raises(self):
        with self.assertRaises(TimeError):
            parse_ts("pending")
        with self.assertRaises(TimeError):
            parse_ts("31/02/2025")
        with self.assertRaises(TimeError):
            parse_ts("2025-13-01")

    def test_boolean_raises(self):
        with self.assertRaises(TimeError):
            parse_ts(True)


class FormatTimestampTests(unittest.TestCase):
    def test_round_trip(self):
        moment = parse_ts("2026-12-21T22:50:00Z")
        self.assertEqual(format_ts(moment), "2026-12-21T22:50:00Z")

    def test_none(self):
        self.assertIsNone(format_ts(None))

    def test_naive_is_treated_as_utc(self):
        self.assertEqual(format_ts(datetime(2026, 1, 2, 3, 4, 5)), "2026-01-02T03:04:05Z")


class DurationTests(unittest.TestCase):
    def test_parse_units(self):
        self.assertEqual(parse_duration("90d"), Duration(90, "d"))
        self.assertEqual(parse_duration("2w"), Duration(2, "w"))
        self.assertEqual(parse_duration("12m"), Duration(12, "m"))
        self.assertEqual(parse_duration("7y"), Duration(7, "y"))
        self.assertEqual(parse_duration(" 30D "), Duration(30, "d"))

    def test_parse_integer_is_days(self):
        self.assertEqual(parse_duration(30), Duration(30, "d"))

    def test_parse_rejects_junk(self):
        for bad in ("90", "d90", "-1d", "1.5m", "", "90 days"):
            with self.subTest(bad=bad):
                with self.assertRaises(TimeError):
                    parse_duration(bad)

    def test_negative_integer_rejected(self):
        with self.assertRaises(TimeError):
            parse_duration(-5)

    def test_add_days_and_weeks(self):
        start = datetime(2026, 1, 1, tzinfo=UTC)
        self.assertEqual(parse_duration("10d").add_to(start), datetime(2026, 1, 11, tzinfo=UTC))
        self.assertEqual(parse_duration("2w").add_to(start), datetime(2026, 1, 15, tzinfo=UTC))

    def test_add_months_clamps_to_month_end(self):
        self.assertEqual(
            parse_duration("1m").add_to(datetime(2025, 1, 31, tzinfo=UTC)),
            datetime(2025, 2, 28, tzinfo=UTC),
        )

    def test_add_months_into_leap_year(self):
        self.assertEqual(
            parse_duration("1m").add_to(datetime(2024, 1, 31, tzinfo=UTC)),
            datetime(2024, 2, 29, tzinfo=UTC),
        )

    def test_add_years(self):
        self.assertEqual(
            parse_duration("5y").add_to(datetime(2019, 4, 30, tzinfo=UTC)),
            datetime(2024, 4, 30, tzinfo=UTC),
        )

    def test_add_years_from_leap_day(self):
        self.assertEqual(
            parse_duration("1y").add_to(datetime(2024, 2, 29, tzinfo=UTC)),
            datetime(2025, 2, 28, tzinfo=UTC),
        )

    def test_zero_duration(self):
        moment = datetime(2026, 5, 5, tzinfo=UTC)
        self.assertEqual(Duration(0, "d").add_to(moment), moment)

    def test_label(self):
        self.assertEqual(Duration(12, "m").label, "12m")


class DayArithmeticTests(unittest.TestCase):
    def test_days_between(self):
        start = datetime(2026, 1, 1, tzinfo=UTC)
        end = datetime(2026, 1, 31, tzinfo=UTC)
        self.assertEqual(days_between(start, end), 30)
        self.assertEqual(days_between(end, start), -30)

    def test_days_to_ymd(self):
        self.assertEqual(days_to_ymd(0), "0d")
        self.assertEqual(days_to_ymd(45), "1m 15d")
        self.assertEqual(days_to_ymd(400), "1y 1m 5d")
        self.assertEqual(days_to_ymd(-3), "-3d")


if __name__ == "__main__":
    unittest.main()
