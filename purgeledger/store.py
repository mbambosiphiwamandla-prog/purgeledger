"""Read and change a data store made of one SQLite database plus a file tree.

A store is a directory containing ``store.db`` (optional) and ``files/``
(optional). Every SQLite table is a dataset called ``db:<table>``. Every
directory under ``files/`` is a dataset called ``files:<relative path>``, so a
policy can cover the exports folder without knowing individual file names.

Nothing here guesses: a dataset that cannot be read is an error, not an empty
result.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from . import classify
from .classify import redact_value


class StoreError(RuntimeError):
    """The store cannot be read or changed as asked."""


@dataclass
class Dataset:
    name: str
    kind: str  # "table" or "directory"
    location: str
    records: int


@dataclass
class Record:
    dataset: str
    key: str
    values: dict = field(default_factory=dict)
    path: str | None = None
    size: int | None = None
    mtime: int | None = None
    digest: str | None = None
    rowid: int | None = None


def _quote(identifier):
    return '"' + str(identifier).replace('"', '""') + '"'


def _plain(value):
    """Make a SQLite value safe to serialise to JSON."""

    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    if isinstance(value, memoryview):
        return "0x" + value.tobytes().hex()
    return value


class Store:
    """A data store rooted at a directory."""

    DB_NAME = "store.db"
    FILES_NAME = "files"

    def __init__(self, root, db_name=DB_NAME):
        self.root = Path(root)
        if not self.root.is_dir():
            raise StoreError(f"store not found: {self.root}")
        self.db_path = self.root / db_name
        self.files_root = self.root / self.FILES_NAME
        self._connection = None

    # -- connection -----------------------------------------------------
    @property
    def has_db(self):
        return self.db_path.is_file()

    def connect(self):
        if not self.has_db:
            raise StoreError(f"no database at {self.db_path}")
        if self._connection is None:
            self._connection = sqlite3.connect(str(self.db_path))
            self._connection.row_factory = sqlite3.Row
        return self._connection

    def close(self):
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False

    # -- inventory ------------------------------------------------------
    def tables(self):
        if not self.has_db:
            return []
        cursor = self.connect().execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
        return [row["name"] for row in cursor.fetchall()]

    def directories(self):
        if not self.files_root.is_dir():
            return []
        found = set()
        for dirpath, _dirnames, filenames in os.walk(self.files_root):
            if not filenames:
                continue
            relative = os.path.relpath(dirpath, self.files_root)
            found.add("." if relative == "." else Path(relative).as_posix())
        return sorted(found)

    def dataset_name_for_table(self, table):
        return f"db:{table}"

    def dataset_name_for_directory(self, relative):
        return f"files:{relative}"

    def datasets(self):
        found = []
        for table in self.tables():
            found.append(
                Dataset(
                    name=self.dataset_name_for_table(table),
                    kind="table",
                    location=str(self.db_path.name),
                    records=self.count_table(table),
                )
            )
        for relative in self.directories():
            path = self.files_root if relative == "." else self.files_root / relative
            count = sum(1 for _ in self._iter_files(path))
            found.append(
                Dataset(
                    name=self.dataset_name_for_directory(relative),
                    kind="directory",
                    location=str(Path(self.FILES_NAME) / relative),
                    records=count,
                )
            )
        return found

    def dataset_names(self):
        return [dataset.name for dataset in self.datasets()]

    def count_table(self, table):
        cursor = self.connect().execute(f"SELECT COUNT(*) AS n FROM {_quote(table)}")
        return int(cursor.fetchone()["n"])

    # -- records --------------------------------------------------------
    def primary_key(self, table):
        cursor = self.connect().execute(f"PRAGMA table_info({_quote(table)})")
        columns = cursor.fetchall()
        keys = [row for row in columns if row["pk"]]
        if len(keys) == 1:
            return keys[0]["name"]
        return None

    def columns(self, table):
        cursor = self.connect().execute(f"PRAGMA table_info({_quote(table)})")
        return [row["name"] for row in cursor.fetchall()]

    def iter_table(self, table):
        connection = self.connect()
        pk = self.primary_key(table)
        cursor = connection.execute(f"SELECT rowid AS __rowid, * FROM {_quote(table)}")
        for row in cursor:
            values = {key: _plain(row[key]) for key in row.keys() if key != "__rowid"}
            key = str(values[pk]) if pk and pk in values else str(row["__rowid"])
            yield Record(
                dataset=self.dataset_name_for_table(table),
                key=key,
                values=values,
                rowid=int(row["__rowid"]),
            )

    def _iter_files(self, directory):
        for dirpath, _dirnames, filenames in os.walk(directory):
            for filename in sorted(filenames):
                yield Path(dirpath) / filename

    def iter_directory(self, relative):
        directory = self.files_root if relative == "." else self.files_root / relative
        for path in self._iter_files(directory):
            stat = path.stat()
            yield Record(
                dataset=self.dataset_name_for_directory(relative),
                key=path.relative_to(self.files_root).as_posix(),
                path=str(path),
                size=stat.st_size,
                mtime=int(stat.st_mtime),
                digest=hashlib.sha256(path.read_bytes()).hexdigest(),
            )

    def records(self, dataset_name):
        """Yield every record in a dataset, in a stable order."""

        if dataset_name.startswith("db:"):
            table = dataset_name[3:]
            if table not in self.tables():
                raise StoreError(f"no such table: {table}")
            yield from self.iter_table(table)
            return
        if dataset_name.startswith("files:"):
            relative = dataset_name[len("files:") :] or "."
            if relative not in self.directories():
                raise StoreError(f"no such file directory: {relative}")
            yield from self.iter_directory(relative)
            return
        raise StoreError(f"unknown dataset: {dataset_name}")

    # -- classification --------------------------------------------------
    def profile(self, dataset_name, sample_limit=200):
        if dataset_name.startswith("db:"):
            table = dataset_name[3:]
            rows = []
            for index, record in enumerate(self.iter_table(table)):
                rows.append(record.values)
                if index + 1 >= sample_limit:
                    break
            return classify.classify_dataset(rows, sample_limit=sample_limit)
        rows = []
        for record in self.records(dataset_name):
            rows.extend(
                classify.rows_from_text(self._file_sample(record.path), record.key)
            )
            if len(rows) >= sample_limit:
                break
        return classify.classify_dataset(rows, sample_limit=sample_limit)

    @staticmethod
    def _file_sample(path, limit=4000):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read(limit)
        except OSError:
            return ""

    # -- changes --------------------------------------------------------
    def delete(self, record):
        if record.path:
            try:
                os.unlink(record.path)
            except FileNotFoundError:
                return False
            return True
        table = record.dataset[3:]
        pk = self.primary_key(table)
        connection = self.connect()
        if pk:
            cursor = connection.execute(
                f"DELETE FROM {_quote(table)} WHERE {_quote(pk)} = ?",
                (record.values.get(pk),),
            )
        else:
            cursor = connection.execute(
                f"DELETE FROM {_quote(table)} WHERE rowid = ?", (record.rowid,)
            )
        connection.commit()
        return cursor.rowcount > 0

    def redact(self, record, columns):
        table = record.dataset[3:]
        pk = self.primary_key(table)
        present = [column for column in columns if column in record.values]
        if not present:
            raise StoreError(
                f"cannot redact {record.dataset}: none of {columns} exist"
            )
        connection = self.connect()
        assignments = ", ".join(f"{_quote(column)} = ?" for column in present)
        params = [redact_value(record.values[column]) for column in present]
        if pk:
            params.append(record.values.get(pk))
            connection.execute(
                f"UPDATE {_quote(table)} SET {assignments} WHERE {_quote(pk)} = ?",
                params,
            )
        else:
            params.append(record.rowid)
            connection.execute(
                f"UPDATE {_quote(table)} SET {assignments} WHERE rowid = ?", params
            )
        connection.commit()
        return present

    def vacuum(self):
        """Rebuild the database file so deleted rows are not left in free pages.

        POPIA s14(5) requires destruction that prevents reconstruction. A
        SQLite DELETE only marks pages free; the bytes stay until VACUUM.
        """

        if not self.has_db:
            return False
        self.connect().execute("VACUUM")
        return True

    def inventory_digest(self):
        """A digest over every dataset and record key the store currently holds."""

        entries = []
        for dataset in self.datasets():
            for record in self.records(dataset.name):
                entries.append([dataset.name, record.key])
        entries.sort()
        payload = repr(entries).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()
