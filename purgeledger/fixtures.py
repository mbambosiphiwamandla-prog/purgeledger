"""Synthetic data for the demo store and the harness.

Everything here is invented. The ID numbers and card numbers are generated to
pass the same checksum rules as the real thing, because that is what makes them
useful for testing the classifier, and none of them belong to a person.

The store is dated on purpose: some records are comfortably inside their
retention period, some are years past it, one is on legal hold, one has no
closure date at all, and one has a closure date that is not a date. A retention
tool that only works on tidy data is not a retention tool.
"""

from __future__ import annotations

import csv
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .store import Store, StoreError

DEMO_CLOCK = "2026-12-21T22:50:00Z"


def luhn_digit(prefix):
    """The check digit that makes prefix + digit pass the Luhn test."""

    total = 0
    for position, char in enumerate(reversed(prefix)):
        digit = int(char)
        if position % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return str((10 - total % 10) % 10)


def sa_id(year, month, day, sequence, citizen="0"):
    body = f"{year % 100:02d}{month:02d}{day:02d}{sequence:04d}{citizen}8"
    return body + luhn_digit(body)


def card_number(bin_prefix, sequence):
    body = f"{bin_prefix}{sequence:03d}"
    return body + luhn_digit(body)


CANDIDATES = [
    # id, name, email, phone, id number, role, stage, created, closed
    ("CAND-1042", "Thandiwe Mokoena", "t.mokoena@example.co.za", "0821110001",
     sa_id(1994, 2, 11, 4021), "SOC Analyst", "rejected", "2025-01-08", "2025-02-14"),
    ("CAND-1043", "Sibusiso Ndlovu", "s.ndlovu@example.co.za", "0821110002",
     sa_id(1991, 7, 3, 3187), "SOC Analyst", "rejected", "2025-02-02", "2025-03-19"),
    ("CAND-1044", "Ayesha Patel", "a.patel@example.co.za", "0821110003",
     sa_id(1996, 11, 22, 5502), "GRC Analyst", "withdrawn", "2025-03-11", "2025-04-02"),
    ("CAND-1045", "Johan van Wyk", "j.vanwyk@example.co.za", "0821110004",
     sa_id(1988, 4, 9, 2276), "GRC Analyst", "rejected", "2025-05-20", "2025-06-30"),
    ("CAND-1046", "Lerato Dlamini", "l.dlamini@example.co.za", "0821110005",
     sa_id(1999, 9, 14, 6103), "Incident Response", "hired", "2025-08-01", "2025-09-12"),
    ("CAND-1047", "Kabelo Mahlangu", "k.mahlangu@example.co.za", "0821110006",
     sa_id(1993, 1, 30, 4419), "Incident Response", "rejected", "2025-10-06", "2025-11-21"),
    ("CAND-1048", "Naledi Khumalo", "n.khumalo@example.co.za", "0821110007",
     sa_id(1997, 6, 18, 5090), "SOC Analyst", "rejected", "2026-09-14", "2026-10-28"),
    ("CAND-1049", "Ryan Botha", "r.botha@example.co.za", "0821110008",
     sa_id(1990, 12, 2, 3344), "SOC Analyst", "rejected", "2026-10-19", "2026-11-30"),
    ("CAND-1050", "Zanele Ngcobo", "z.ngcobo@example.co.za", "0821110009",
     sa_id(1995, 3, 27, 4811), "GRC Analyst", "withdrawn", "2026-11-02", "2026-12-10"),
    ("CAND-1051", "Pieter Marais", "p.marais@example.co.za", "0821110010",
     sa_id(1992, 8, 5, 2907), "Incident Response", "interview", "2026-12-01", None),
    ("CAND-1052", "Nomvula Sithole", "n.sithole@example.co.za", "0821110011",
     sa_id(1998, 5, 16, 6730), "SOC Analyst", "interview", "2026-12-08", "pending"),
    ("CAND-1053", "Ebrahim Cassim", "e.cassim@example.co.za", "0821110012",
     sa_id(1989, 10, 21, 1854), "SOC Analyst", "screening", "2026-12-15", None),
]

EMPLOYEES = [
    ("EMP-0011", "Refilwe Mahlangu", "r.mahlangu@example.co.za", "Security Operations",
     "2014-02-03", "2019-04-30"),
    ("EMP-0012", "Danie Pretorius", "d.pretorius@example.co.za", "Network",
     "2016-06-01", "2021-08-31"),
    ("EMP-0013", "Precious Mabaso", "p.mabaso@example.co.za", "Security Operations",
     "2019-09-16", "2024-06-30"),
    ("EMP-0014", "Farhan Ismail", "f.ismail@example.co.za", "GRC",
     "2021-01-11", "2025-11-28"),
    ("EMP-0015", "Lindiwe Zulu", "l.zulu@example.co.za", "Security Operations",
     "2022-03-07", None),
    ("EMP-0016", "Tiaan Coetzee", "t.coetzee@example.co.za", "Network",
     "2023-07-17", None),
]

PAYMENT_CARDS = [
    ("CARD-3001", "CUST-8801", card_number("411111111111", 101), "441",
     "T Mokoena", "2024-03-12"),
    ("CARD-3002", "CUST-8802", card_number("411111111111", 102), "552",
     "S Ndlovu", "2025-01-30"),
    ("CARD-3003", "CUST-8803", card_number("550000555555", 103), "871",
     "A Patel", "2026-06-04"),
    ("CARD-3004", "CUST-8804", card_number("550000555555", 104), "903",
     "J van Wyk", None),
]

SUBSCRIBERS = [
    ("SUB-501", "reader1@example.co.za", "2023-05-02", "2025-06-14"),
    ("SUB-502", "reader2@example.co.za", "2024-01-19", "2026-10-02"),
    ("SUB-503", "reader3@example.co.za", "2024-08-08", "2026-11-20"),
    ("SUB-504", "reader4@example.co.za", "2025-02-27", None),
    ("SUB-505", "reader5@example.co.za", "2026-04-15", None),
]

AUDIT_LOG = [
    ("AUD-9001", "2026-12-01T08:12:00Z", "policy.read", "analyst@example.co.za"),
    ("AUD-9002", "2026-12-02T09:40:00Z", "purge.plan", "analyst@example.co.za"),
    ("AUD-9003", "2026-12-03T11:05:00Z", "export.download", "analyst@example.co.za"),
    ("AUD-9004", "2026-12-04T14:22:00Z", "policy.read", "auditor@example.co.za"),
    ("AUD-9005", "2026-12-05T07:31:00Z", "login.failure", "unknown"),
    ("AUD-9006", "2026-12-06T16:58:00Z", "purge.apply", "analyst@example.co.za"),
]

EXPORT_OLD = """candidate_id,full_name,email,phone,id_number,stage
CAND-1031,Kagiso Molefe,k.molefe@example.co.za,0835550101,{id1},rejected
CAND-1032,Annelie du Toit,a.dutoit@example.co.za,0835550102,{id2},rejected
CAND-1033,Mpho Radebe,m.radebe@example.co.za,0835550103,{id3},withdrawn
"""

EXPORT_NEW = """candidate_id,full_name,email,phone,id_number,stage
CAND-1054,Onkgopotse Motaung,o.motaung@example.co.za,0835550201,{id1},interview
CAND-1055,Hannah Nel,h.nel@example.co.za,0835550202,{id2},screening
"""

UAT_SNAPSHOT = """employee_id,full_name,email,id_number,medical_condition,notes
EMP-0041,Basetsana Kekana,b.kekana@example.co.za,{id1},hypertension,test fixture
EMP-0042,Andre Fourie,a.fourie@example.co.za,{id2},chronic migraine,test fixture
EMP-0043,Shaheen Adams,s.adams@example.co.za,{id3},none declared,test fixture
"""

BACKUP_SQL = """-- synthetic backup taken before the retention policy existed
INSERT INTO candidates VALUES ('CAND-0901','Old Applicant','old1@example.co.za','0845550301','{id1}');
INSERT INTO candidates VALUES ('CAND-0902','Older Applicant','old2@example.co.za','0845550302','{id2}');
"""

HEADCOUNT = """Q3 headcount by department
Security Operations: 14
GRC: 5
Network: 9
No personal data in this file.
"""


def _write_text(path, text, mtime_iso):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    moment = datetime.strptime(mtime_iso, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    os.utime(path, (moment.timestamp(), moment.timestamp()))


def _build_database(db_path):
    if db_path.exists():
        db_path.unlink()
    connection = sqlite3.connect(str(db_path))
    try:
        connection.execute(
            """CREATE TABLE candidates (
                candidate_id TEXT PRIMARY KEY,
                full_name TEXT,
                email TEXT,
                phone TEXT,
                id_number TEXT,
                role_applied TEXT,
                stage TEXT,
                created_at TEXT,
                closed_at TEXT
            )"""
        )
        connection.executemany(
            "INSERT INTO candidates VALUES (?,?,?,?,?,?,?,?,?)", CANDIDATES
        )
        connection.execute(
            """CREATE TABLE employees (
                employee_id TEXT PRIMARY KEY,
                full_name TEXT,
                email TEXT,
                department TEXT,
                start_date TEXT,
                end_date TEXT
            )"""
        )
        connection.executemany(
            "INSERT INTO employees VALUES (?,?,?,?,?,?)", EMPLOYEES
        )
        connection.execute(
            """CREATE TABLE payment_cards (
                card_id TEXT PRIMARY KEY,
                customer_ref TEXT,
                pan TEXT,
                cvv TEXT,
                cardholder_name TEXT,
                account_closed_at TEXT
            )"""
        )
        connection.executemany(
            "INSERT INTO payment_cards VALUES (?,?,?,?,?,?)", PAYMENT_CARDS
        )
        connection.execute(
            """CREATE TABLE newsletter_subscribers (
                subscriber_id TEXT PRIMARY KEY,
                email TEXT,
                consent_at TEXT,
                withdrawn_at TEXT
            )"""
        )
        connection.executemany(
            "INSERT INTO newsletter_subscribers VALUES (?,?,?,?)", SUBSCRIBERS
        )
        connection.execute(
            """CREATE TABLE audit_log (
                entry_id TEXT PRIMARY KEY,
                happened_at TEXT,
                action TEXT,
                actor TEXT
            )"""
        )
        connection.executemany(
            "INSERT INTO audit_log VALUES (?,?,?,?)", AUDIT_LOG
        )
        connection.commit()
    finally:
        connection.close()


def build_demo_store(target, force=False):
    """Create the demo store at ``target``. Returns the number of files written."""

    root = Path(target)
    if root.exists() and any(root.iterdir()) and not force:
        raise StoreError(
            f"{root} already exists and is not empty; pass --force to replace it"
        )
    root.mkdir(parents=True, exist_ok=True)
    files_root = root / Store.FILES_NAME
    if files_root.exists() and force:
        for path in sorted(files_root.rglob("*"), reverse=True):
            if path.is_file():
                path.unlink()
            elif path.is_dir():
                path.rmdir()

    _build_database(root / Store.DB_NAME)

    written = 1
    _write_text(
        files_root / "exports" / "candidates_export_2025-11.csv",
        EXPORT_OLD.format(id1=sa_id(1990, 3, 3, 1211), id2=sa_id(1992, 6, 6, 1212),
                          id3=sa_id(1994, 9, 9, 1213)),
        "2025-11-05T09:00:00Z",
    )
    _write_text(
        files_root / "exports" / "candidates_export_2026-12.csv",
        EXPORT_NEW.format(id1=sa_id(1995, 1, 15, 1311), id2=sa_id(1996, 2, 16, 1312)),
        "2026-12-15T09:00:00Z",
    )
    _write_text(
        files_root / "dev-copies" / "uat_hr_snapshot_2024-03.csv",
        UAT_SNAPSHOT.format(id1=sa_id(1985, 5, 5, 1411), id2=sa_id(1987, 7, 7, 1412),
                            id3=sa_id(1989, 9, 9, 1413)),
        "2024-03-11T15:30:00Z",
    )
    _write_text(
        files_root / "backups" / "hr_backup_2023-06.sql",
        BACKUP_SQL.format(id1=sa_id(1980, 1, 1, 1511), id2=sa_id(1981, 2, 2, 1512)),
        "2023-06-01T02:00:00Z",
    )
    _write_text(
        files_root / "reports" / "q3-headcount.txt", HEADCOUNT, "2026-10-01T12:00:00Z"
    )
    written += 5

    return written
