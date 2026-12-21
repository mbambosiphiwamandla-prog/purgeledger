"""Work out which columns hold personal information, and how sensitive it is.

Column names are the first signal, but names lie: a column called ``ref`` can
hold ID numbers. So every non-numeric-looking value is also run through
detectors for South African ID numbers, payment card numbers, email addresses
and phone numbers.

Categories are mapped to the POPIA vocabulary. Health, biometric and criminal
record data are "special personal information" under section 26, so a copy of
a table containing them is treated as a higher-severity finding than an
ordinary name-and-email copy.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

IDENTIFIER = "identifier"
CONTACT = "contact"
FINANCIAL = "financial"
HEALTH = "health"
BIOMETRIC = "biometric"
CRIMINAL = "criminal"
LOCATION = "location"
NAME = "name"
DOB = "date_of_birth"

CATEGORIES = (
    IDENTIFIER,
    CONTACT,
    FINANCIAL,
    HEALTH,
    BIOMETRIC,
    CRIMINAL,
    LOCATION,
    NAME,
    DOB,
)

SPECIAL_CATEGORIES = frozenset({HEALTH, BIOMETRIC, CRIMINAL})

_NAME_HINTS = {
    IDENTIFIER: (
        r"id_?number", r"national_?id", r"id_?no", r"passport", r"ssn",
        r"social_insurance", r"\bsin\b", r"driver_?licen[cs]e", r"employee_?number",
        r"member_?number", r"policy_?number", r"customer_?number", r"account_?id",
        r"tax_?number", r"nino",
    ),
    CONTACT: (
        r"e_?mail", r"phone", r"mobile", r"cell", r"contact_?number", r"telephone",
        r"whatsapp", r"fax",
    ),
    FINANCIAL: (
        r"\bpan\b", r"card_?number", r"\bcvv\b", r"\bcvc\b", r"iban", r"bank_?account",
        r"account_?number", r"salary", r"remuneration", r"credit_?score", r"debit_?order",
    ),
    HEALTH: (
        r"diagnos", r"\bicd", r"medical", r"health", r"hiv", r"treatment", r"medication",
        r"disabilit", r"allerg", r"blood_?type", r"patient",
    ),
    BIOMETRIC: (r"biometric", r"fingerprint", r"face_?id", r"iris", r"voice_?print"),
    CRIMINAL: (r"criminal", r"conviction", r"offence", r"offense", r"case_?number"),
    LOCATION: (r"address", r"street", r"suburb", r"postal_?code", r"zip", r"city",
               r"gps", r"latitude", r"longitude", r"coordinates"),
    NAME: (r"first_?name", r"last_?name", r"surname", r"full_?name", r"given_?name",
           r"^name$", r"name_?$"),
    DOB: (r"date_?of_?birth", r"\bdob\b", r"birth_?date", r"birthdate"),
}

_HINT_RE = {
    category: tuple(re.compile(pattern) for pattern in patterns)
    for category, patterns in _NAME_HINTS.items()
}

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
_DIGITS_RE = re.compile(r"\d")
_NON_DIGIT_RE = re.compile(r"[^0-9]")


def luhn_ok(number):
    """Standard Luhn (mod 10) checksum over a string of digits."""

    digits = [int(ch) for ch in number if ch.isdigit()]
    if len(digits) < 2:
        return False
    total = 0
    for position, digit in enumerate(reversed(digits)):
        if position % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def looks_like_sa_id(value):
    """13 digits, a real date of birth, citizenship digit 0 or 1, Luhn valid.

    The date and citizenship checks matter: without them any 13-digit order
    number would be flagged as an ID number.
    """

    text = _NON_DIGIT_RE.sub("", str(value))
    if len(text) != 13 or not _DIGITS_RE.search(text):
        return False
    year, month, day = int(text[0:2]), int(text[2:4]), int(text[4:6])
    if not 1 <= month <= 12 or not 1 <= day <= 31:
        return False
    if text[10] not in ("0", "1"):
        return False
    full_year = 1900 + year if year > 26 else 2000 + year
    try:
        import datetime as _dt

        _dt.date(full_year, month, day)
    except ValueError:
        return False
    return luhn_ok(text)


def looks_like_card(value):
    """13 to 19 digits that pass Luhn. Spaces and dashes are tolerated."""

    text = _NON_DIGIT_RE.sub("", str(value))
    if not 13 <= len(text) <= 19:
        return False
    if len(set(text)) == 1:
        return False
    return luhn_ok(text)


def looks_like_phone(value):
    """South African mobile or landline, or a plausible international number."""

    raw = str(value).strip()
    text = _NON_DIGIT_RE.sub("", raw)
    if raw.startswith("+"):
        return 9 <= len(text) <= 15
    if re.fullmatch(r"0[6-8]\d{8}", text):
        return True
    if re.fullmatch(r"0\d{9}", text):
        return True
    return False


def looks_like_email(value):
    text = str(value).strip()
    return bool(_EMAIL_RE.match(text)) and len(text) <= 254


_EMBEDDED_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_EMBEDDED_DIGITS = re.compile(r"(?<!\d)(\d{13,19})(?!\d)")
_EMBEDDED_PHONE = re.compile(r"(?<!\d)(0[6-8]\d{8})(?!\d)")


def embedded_categories(text):
    """Personal data buried inside a longer value.

    A SQL dump or a log line is one long string, so matching the whole value
    against an email pattern never fires. This looks inside it instead, which
    is how personal data in a backup file gets noticed at all.
    """

    found = set()
    if _EMBEDDED_EMAIL.search(text):
        found.add(CONTACT)
    if _EMBEDDED_PHONE.search(text):
        found.add(CONTACT)
    for match in _EMBEDDED_DIGITS.finditer(text):
        digits = match.group(1)
        if looks_like_sa_id(digits):
            found.add(IDENTIFIER)
            break
        if looks_like_card(digits):
            found.add(FINANCIAL)
            break
    return found


_VALUE_DETECTORS = (
    (IDENTIFIER, looks_like_sa_id),
    (FINANCIAL, looks_like_card),
    (CONTACT, looks_like_email),
    (CONTACT, looks_like_phone),
)


@dataclass
class ColumnProfile:
    """What one column appears to hold."""

    name: str
    categories: set = field(default_factory=set)
    evidence: list = field(default_factory=list)
    scanned: int = 0
    matched: int = 0

    @property
    def pii(self):
        return bool(self.categories)

    @property
    def special(self):
        return bool(self.categories & SPECIAL_CATEGORIES)

    @property
    def ordered_categories(self):
        return sorted(self.categories)


@dataclass
class DatasetProfile:
    """The union of its columns' findings."""

    columns: dict = field(default_factory=dict)

    @property
    def pii_columns(self):
        return sorted(name for name, profile in self.columns.items() if profile.pii)

    @property
    def categories(self):
        found = set()
        for profile in self.columns.values():
            found |= profile.categories
        return found

    @property
    def special_categories(self):
        return self.categories & SPECIAL_CATEGORIES

    @property
    def has_pii(self):
        return bool(self.pii_columns)

    @property
    def has_special(self):
        return bool(self.special_categories)


def classify_column(name, values):
    """Classify one column from its name and up to a few hundred sample values."""

    profile = ColumnProfile(name=str(name))
    lowered = str(name).strip().lower()

    for category, patterns in _HINT_RE.items():
        for pattern in patterns:
            if pattern.search(lowered):
                profile.categories.add(category)
                profile.evidence.append(f"column name matches {pattern.pattern}")
                break

    for value in values:
        if value is None:
            continue
        if isinstance(value, (bytes, bytearray)):
            continue
        text = str(value).strip()
        if not text or len(text) > 120:
            continue
        profile.scanned += 1
        exact = False
        for category, detector in _VALUE_DETECTORS:
            try:
                hit = detector(text)
            except Exception:  # a detector must never break a scan
                hit = False
            if hit:
                profile.categories.add(category)
                profile.matched += 1
                profile.evidence.append(f"value pattern: {category}")
                exact = True
                break
        if not exact:
            for category in sorted(embedded_categories(text)):
                profile.categories.add(category)
                profile.evidence.append(f"value contains: {category}")

    profile.evidence = sorted(set(profile.evidence))
    return profile


def classify_dataset(rows, sample_limit=200):
    """Classify every column across a sample of rows.

    ``rows`` is an iterable of dicts. Only the first ``sample_limit`` rows are
    inspected, which keeps a large table cheap while still catching a column
    whose values are mostly null.
    """

    columns = {}
    seen = 0
    for row in rows:
        for key, value in row.items():
            columns.setdefault(key, []).append(value)
        seen += 1
        if seen >= sample_limit:
            break

    profile = DatasetProfile()
    for name, values in columns.items():
        profile.columns[name] = classify_column(name, values)
    return profile


def rows_from_text(text, path="", max_rows=50):
    """Turn a text file into rows the classifier can read.

    A CSV with a header row is read column by column, which is what catches a
    health column sitting in a test copy. Anything else is read line by line
    under a single ``content`` column.
    """

    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return [{"path": path, "content": ""}]

    header = lines[0]
    if "," in header and len(lines) > 1:
        fields = [field.strip() for field in header.split(",")]
        rows = []
        for line in lines[1 : max_rows + 1]:
            values = [value.strip() for value in line.split(",")]
            if len(values) != len(fields):
                continue
            row = {name: value for name, value in zip(fields, values)}
            row["path"] = path
            rows.append(row)
        if rows:
            return rows

    return [{"path": path, "content": line} for line in lines[:max_rows]]


def redact_value(value):
    """What a redacted cell becomes. The original is never stored or hashed.

    Hashing a replaced value would look tidier, but an ID number or a phone
    number has so little entropy that the hash is a lookup table anyone can
    rebuild. The ledger records which columns were redacted, not a fingerprint
    of what they held.
    """

    if value is None:
        return None
    return "[REDACTED]"
