"""Shared helpers for the test suite."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from purgeledger import fixtures, ledger
from purgeledger.store import Store

REPO_ROOT = Path(__file__).resolve().parents[1]
SHIPPED_POLICY = REPO_ROOT / "policies" / "demo-policy.json"


def shipped_policy_payload():
    return json.loads(SHIPPED_POLICY.read_text(encoding="utf-8"))


def write_policy(directory, payload=None):
    path = Path(directory) / "policy.json"
    path.write_text(
        json.dumps(payload if payload is not None else shipped_policy_payload(), indent=2),
        encoding="utf-8",
    )
    return path


def build_demo_store(directory):
    root = Path(directory) / "store"
    fixtures.build_demo_store(root, force=True)
    return root


def make_store(directory, tables, files=None):
    """Build a small store from {table: (schema, rows)} plus optional files."""

    root = Path(directory) / "mini"
    root.mkdir(parents=True, exist_ok=True)
    db_path = root / Store.DB_NAME
    if db_path.exists():
        db_path.unlink()
    connection = sqlite3.connect(str(db_path))
    try:
        for name, (schema, rows) in tables.items():
            connection.execute(f"CREATE TABLE {name} ({schema})")
            if rows:
                placeholders = ",".join("?" for _ in rows[0])
                connection.executemany(
                    f"INSERT INTO {name} VALUES ({placeholders})", rows
                )
        connection.commit()
    finally:
        connection.close()
    for relative, content in (files or {}).items():
        path = root / Store.FILES_NAME / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


def read_rows(root, table):
    connection = sqlite3.connect(str(Path(root) / Store.DB_NAME))
    connection.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in connection.execute(f"SELECT * FROM {table}")]
    finally:
        connection.close()


def read_ledger(path):
    return ledger.read_ledger(path)


class TempCase(unittest.TestCase):
    """A test case with its own temporary directory."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)

    def tearDown(self):
        self._tmpdir.cleanup()

    @property
    def ledger_path(self):
        return self.tmp / "ledger.jsonl"


class DemoStoreCase(TempCase):
    """A test case with the demo store and the shipped policy already built."""

    def setUp(self):
        super().setUp()
        self.root = build_demo_store(self.tmp)
        self.policy_path = write_policy(self.tmp)
