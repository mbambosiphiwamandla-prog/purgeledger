"""Time parsing and retention arithmetic.

Every timestamp in PurgeLedger is UTC. Naive input is treated as UTC so a
run is reproducible on any machine, and every decision records the clock it
was made against.
"""

from __future__ import annotations

import calendar
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


class TimeError(ValueError):
    """Raised when a timestamp or duration cannot be understood."""


_DURATION_RE = re.compile(r"^\s*(\d+)\s*([dwmy])\s*$", re.IGNORECASE)
_NUMBER_RE = re.compile(r"^-?\d+(\.\d+)?$")

_FALLBACK_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y/%m/%d",
    "%d/%m/%Y",
    "%Y%m%d",
    "%d %b %Y",
    "%b %d %Y",
)


def _from_epoch(seconds):
    try:
        return datetime.fromtimestamp(float(seconds), tz=timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise TimeError(f"epoch out of range: {seconds!r}") from exc


def _from_formats(text):
    candidate = text.replace("Z", "+00:00") if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        parsed = None
        for fmt in _FALLBACK_FORMATS:
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        if parsed is None:
            raise TimeError(f"unrecognised timestamp: {text!r}")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_ts(value):
    """Parse a stored timestamp into an aware UTC datetime.

    Accepts ISO 8601 (with or without an offset), unix epoch seconds, and a
    few common plain formats. Returns None for empty input. Raises TimeError
    for anything else, so callers can record an unverified record instead of
    guessing at a date.

    An eight-digit number is read as a compact date (20250214) before it is
    read as epoch seconds, because 20250214 seconds is 1970 and nobody stores
    a 1970 timestamp that way.
    """

    if value is None:
        return None
    if isinstance(value, bool):
        raise TimeError("boolean is not a timestamp")
    if isinstance(value, (int, float)):
        return _from_epoch(value)

    text = str(value).strip()
    if not text:
        return None

    if _NUMBER_RE.match(text):
        if len(text) == 8:
            try:
                return _from_formats(text)
            except TimeError:
                return _from_epoch(text)
        if len(text) == 13 and "." not in text:
            return _from_epoch(float(text) / 1000.0)
        return _from_epoch(text)

    return _from_formats(text)


def format_ts(moment):
    """Render a datetime as ISO 8601 in UTC with a trailing Z."""

    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Duration:
    """A retention period: a count of days, weeks, months or years."""

    amount: int
    unit: str

    @property
    def label(self):
        return f"{self.amount}{self.unit}"

    def add_to(self, moment):
        """Return moment + this duration, calendar-aware for months and years."""

        if self.unit == "d":
            return moment + timedelta(days=self.amount)
        if self.unit == "w":
            return moment + timedelta(weeks=self.amount)

        months = self.amount * (12 if self.unit == "y" else 1)
        total = (moment.year * 12 + (moment.month - 1)) + months
        year, month_index = divmod(total, 12)
        month = month_index + 1
        day = min(moment.day, calendar.monthrange(year, month)[1])
        return moment.replace(year=year, month=month, day=day)


def parse_duration(spec):
    """Parse '90d', '12m', '7y' or '2w' into a Duration."""

    if isinstance(spec, int) and not isinstance(spec, bool):
        if spec < 0:
            raise TimeError(f"negative duration: {spec}")
        return Duration(spec, "d")
    if not isinstance(spec, str):
        raise TimeError(f"duration must be a string like '90d', got {spec!r}")
    match = _DURATION_RE.match(spec)
    if not match:
        raise TimeError(f"unrecognised duration: {spec!r} (use d, w, m or y)")
    return Duration(int(match.group(1)), match.group(2).lower())


def days_between(start, end):
    """Whole days from start to end, negative if end is earlier."""

    return (end - start).days


def days_to_ymd(days):
    """Render a day count the way a person reads it: '1y 24d'."""

    negative = days < 0
    days = abs(int(days))
    years, days = divmod(days, 365)
    months, days = divmod(days, 30)
    parts = []
    if years:
        parts.append(f"{years}y")
    if months:
        parts.append(f"{months}m")
    if days or not parts:
        parts.append(f"{days}d")
    rendered = " ".join(parts)
    return f"-{rendered}" if negative else rendered
