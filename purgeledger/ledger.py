"""An append-only, hash-chained record of every retention decision.

Each line is one JSON object. Its hash covers the line's own content plus the
hash of the line before it, so editing, reordering or removing a line breaks
the chain at that point and every line after it.

The chain alone cannot stop someone deleting the tail of a ledger, because a
shorter chain is still a valid chain. That is why every run prints its root
hash: publish it somewhere else (a ticket, a change record, an email to the
auditor) and ``verify --expect-root`` then proves the whole ledger is intact.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field

GENESIS = "0" * 64
HASH_PREFIX = "sha256:"


def canonical(payload):
    """One canonical byte form for hashing: sorted keys, no whitespace."""

    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def entry_hash(entry):
    body = {key: value for key, value in entry.items() if key != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def _sealed(entry):
    return HASH_PREFIX + entry_hash(entry)


class LedgerWriter:
    """Append entries to a ledger, continuing the chain if one already exists."""

    def __init__(self, path, run_id):
        self.path = str(path)
        self.run_id = run_id
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._seq, self._prev = self._resume()
        self._handle = open(self.path, "a", encoding="utf-8")
        self.count = self._seq

    def _resume(self):
        if not os.path.exists(self.path) or os.path.getsize(self.path) == 0:
            return 0, HASH_PREFIX + GENESIS
        last = None
        with open(self.path, "r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last = line
        if last is None:
            return 0, HASH_PREFIX + GENESIS
        try:
            parsed = json.loads(last)
        except json.JSONDecodeError as exc:
            raise ValueError(f"existing ledger ends with a corrupt line: {exc}") from exc
        return int(parsed.get("seq", 0)), str(parsed.get("hash", HASH_PREFIX + GENESIS))

    @property
    def root(self):
        return self._prev

    def append(self, entry):
        self._seq += 1
        record = dict(entry)
        record["seq"] = self._seq
        record["prev"] = self._prev
        record["hash"] = _sealed(record)
        self._handle.write(canonical(record) + "\n")
        self._handle.flush()
        os.fsync(self._handle.fileno())
        self._prev = record["hash"]
        self.count = self._seq
        return record

    def close(self):
        if self._handle and not self._handle.closed:
            self._handle.close()


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    root: str
    errors: list = field(default_factory=list)
    runs: dict = field(default_factory=dict)

    def as_dict(self):
        return {
            "ok": self.ok,
            "entries": self.entries,
            "root": self.root,
            "errors": list(self.errors),
            "runs": self.runs,
        }


def read_ledger(path):
    """Read every entry, or raise ValueError naming the line that is unreadable."""

    entries = []
    with open(path, "r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            text = line.strip()
            if not text:
                continue
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"line {number} is not valid JSON: {exc}") from exc
            if not isinstance(parsed, dict):
                raise ValueError(f"line {number} is not a JSON object")
            entries.append(parsed)
    return entries


def _tally(entries):
    tally = {"delete": 0, "redact": 0, "keep_hold": 0, "unverified": 0, "orphan": 0}
    for entry in entries:
        if entry.get("event") != "decision":
            continue
        action = entry.get("action")
        reason = entry.get("reason")
        if action == "delete":
            tally["delete"] += 1
        elif action == "redact":
            tally["redact"] += 1
        elif action == "keep":
            if reason == "hold":
                tally["keep_hold"] += 1
            elif reason == "unverified":
                tally["unverified"] += 1
            elif reason == "orphan":
                tally["orphan"] += 1
    return tally


def verify_ledger(path, expect_root=None):
    """Check structure, chain integrity and that each run's summary adds up."""

    result = VerifyResult(ok=True, entries=0, root="")
    if not os.path.exists(path):
        result.ok = False
        result.errors.append(
            {"code": "missing-ledger", "seq": 0, "message": f"no ledger at {path}"}
        )
        return result

    try:
        entries = read_ledger(path)
    except ValueError as exc:
        result.ok = False
        result.errors.append({"code": "unreadable-ledger", "seq": 0, "message": str(exc)})
        return result

    result.entries = len(entries)
    if not entries:
        result.ok = False
        result.errors.append(
            {"code": "empty-ledger", "seq": 0, "message": "the ledger has no entries"}
        )
        return result

    expected_prev = HASH_PREFIX + GENESIS
    for index, entry in enumerate(entries, start=1):
        seq = entry.get("seq")
        if seq != index:
            result.errors.append(
                {
                    "code": "sequence-gap",
                    "seq": index,
                    "message": f"entry {index} carries seq {seq!r}; expected {index}",
                }
            )
        if entry.get("prev") != expected_prev:
            result.errors.append(
                {
                    "code": "broken-link",
                    "seq": index,
                    "message": (
                        f"entry {index} points at {str(entry.get('prev'))[:23]}..., "
                        f"but the previous entry hashes to {expected_prev[:23]}..."
                    ),
                }
            )
        computed = _sealed(entry)
        if entry.get("hash") != computed:
            result.errors.append(
                {
                    "code": "hash-mismatch",
                    "seq": index,
                    "message": (
                        f"entry {index} claims {str(entry.get('hash'))[:23]}... "
                        f"but its content hashes to {computed[:23]}..."
                    ),
                }
            )
        expected_prev = computed

    result.root = entries[-1].get("hash", "")

    runs = {}
    for entry in entries:
        run_id = entry.get("run_id")
        if not run_id:
            continue
        bucket = runs.setdefault(
            run_id, {"start": None, "end": None, "decisions": [], "dry_run": None}
        )
        event = entry.get("event")
        if event == "run_start":
            if bucket["start"] is not None:
                result.errors.append(
                    {
                        "code": "duplicate-run-start",
                        "seq": entry.get("seq"),
                        "message": f"run {run_id} has more than one start entry",
                    }
                )
            bucket["start"] = entry
            bucket["dry_run"] = entry.get("dry_run")
        elif event == "run_end":
            if bucket["end"] is not None:
                result.errors.append(
                    {
                        "code": "duplicate-run-end",
                        "seq": entry.get("seq"),
                        "message": f"run {run_id} has more than one end entry",
                    }
                )
            bucket["end"] = entry
        elif event == "decision":
            bucket["decisions"].append(entry)

    for run_id, bucket in runs.items():
        if bucket["start"] is None:
            result.errors.append(
                {
                    "code": "run-without-start",
                    "seq": 0,
                    "message": f"run {run_id} has decisions but no start entry",
                }
            )
            continue
        if bucket["end"] is None:
            result.errors.append(
                {
                    "code": "run-without-end",
                    "seq": 0,
                    "message": f"run {run_id} never closed with a run_end entry",
                }
            )
            continue
        counted = _tally(bucket["decisions"])
        declared = bucket["end"].get("counts") or {}
        for key, value in counted.items():
            if int(declared.get(key, 0)) != value:
                result.errors.append(
                    {
                        "code": "summary-count-mismatch",
                        "seq": bucket["end"].get("seq"),
                        "message": (
                            f"run {run_id} declares {key}={declared.get(key)!r} "
                            f"but the ledger holds {value} such decisions"
                        ),
                    }
                )
        result.runs[run_id] = {
            "started_at": bucket["start"].get("ts"),
            "policy_id": bucket["start"].get("policy_id"),
            "dry_run": bucket["dry_run"],
            "decisions": len(bucket["decisions"]),
            "counts": declared,
            "root": bucket["end"].get("hash"),
        }

    if expect_root:
        wanted = expect_root if expect_root.startswith(HASH_PREFIX) else HASH_PREFIX + expect_root
        if wanted != result.root:
            result.errors.append(
                {
                    "code": "root-mismatch",
                    "seq": result.entries,
                    "message": (
                        f"the published root is {wanted[:23]}... but this ledger "
                        f"ends at {result.root[:23]}..."
                    ),
                }
            )

    result.ok = not result.errors
    return result
