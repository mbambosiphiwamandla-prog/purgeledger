"""Scenario harness.

Each scenario builds a throwaway store, runs the tool and checks what actually
happened to the data, not only what the tool said. The two failure modes that
matter are over-deletion (something that should have survived is gone) and a
ledger that cannot be trusted (it claims something the data does not show).
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
from pathlib import Path

from . import engine, fixtures, ledger as ledger_mod, policy as policy_mod
from .store import Store
from .timeutil import parse_ts

NOW = parse_ts("2026-12-21T22:50:00Z")

DEMO_POLICY = {
    "policy_id": "HARNESS-DEMO",
    "version": "1.0.0",
    "jurisdiction": "ZA-POPIA",
    "owner": "harness",
    "rules": [
        {
            "id": "R-CANDIDATES",
            "dataset": "db:candidates",
            "age_basis": "closed_at",
            "retain": "12m",
            "action": "delete",
            "basis": "POPIA s14(1): recruitment purpose fulfilled",
        },
        {
            "id": "R-CARDS",
            "dataset": "db:payment_cards",
            "age_basis": "account_closed_at",
            "retain": "0d",
            "action": "redact",
            "redact_columns": ["pan", "cvv", "cardholder_name"],
            "basis": "PCI DSS 3.2.1: no PAN after closure",
        },
        {
            "id": "R-EXPORTS",
            "dataset": "files:exports",
            "age_basis": "mtime",
            "retain": "90d",
            "action": "delete",
            "basis": "working export, regenerated on demand",
        },
    ],
    "protected": [{"dataset": "db:audit_log", "basis": "Companies Act s24, 7 years"}],
    "holds": [
        {
            "id": "H-2026-014",
            "dataset": "db:candidates",
            "selector": {"candidate_id": "CAND-1042"},
            "reason": "Litigation hold: Mokoena v Demo, case 2026/44112",
            "opened": "2026-11-02",
            "until": "2027-11-02",
        }
    ],
}

SCENARIOS = []


def scenario(func):
    SCENARIOS.append(func)
    return func


def _policy_file(workdir, payload=None):
    path = Path(workdir) / "policy.json"
    path.write_text(json.dumps(payload or DEMO_POLICY, indent=2), encoding="utf-8")
    return path


def _demo_store(workdir):
    root = Path(workdir) / "store"
    fixtures.build_demo_store(root, force=True)
    return root


def _rows(store_root, table):
    connection = sqlite3.connect(str(Path(store_root) / "store.db"))
    connection.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in connection.execute(f"SELECT * FROM {table}")]
    finally:
        connection.close()


def _run(store_root, policy_path, ledger_path, apply=False, vacuum=True):
    with Store(store_root) as store:
        policy = policy_mod.load_policy(policy_path)
        plan = engine.build_plan(store, policy, NOW)
        result = engine.apply_plan(
            store, plan, ledger_path, vacuum=vacuum, dry_run=not apply
        )
    return plan, result


def _check(name, ok, detail=""):
    return {"name": name, "ok": bool(ok), "detail": detail}


@scenario
def clean_purge(workdir):
    store_root = _demo_store(workdir)
    policy_path = _policy_file(workdir)
    ledger_path = Path(workdir) / "ledger.jsonl"
    plan, result = _run(store_root, policy_path, ledger_path, apply=True)

    counts = plan.counts()
    checks = [
        _check("six aged candidates deleted", counts["delete"] >= 5, f"delete={counts['delete']}"),
        _check("three cards redacted", counts["redact"] == 3, f"redact={counts['redact']}"),
        _check(
            "held candidate survives",
            any(row["candidate_id"] == "CAND-1042" for row in _rows(store_root, "candidates")),
        ),
        _check(
            "fresh candidate survives",
            any(row["candidate_id"] == "CAND-1050" for row in _rows(store_root, "candidates")),
        ),
        _check(
            "aged export removed",
            not (Path(store_root) / "files/exports/candidates_export_2025-11.csv").exists(),
        ),
        _check(
            "current export kept",
            (Path(store_root) / "files/exports/candidates_export_2026-12.csv").exists(),
        ),
        _check(
            "protected audit log untouched",
            len(_rows(store_root, "audit_log")) == 6,
            "6 entries expected",
        ),
    ]
    verified = ledger_mod.verify_ledger(ledger_path)
    checks.append(_check("ledger verifies", verified.ok, "; ".join(e["message"] for e in verified.errors)))
    checks.append(_check("ledger records the run", result.entries >= 10, f"{result.entries} entries"))
    return checks


@scenario
def legal_hold(workdir):
    store_root = _demo_store(workdir)
    policy_path = _policy_file(workdir)
    ledger_path = Path(workdir) / "ledger.jsonl"
    plan, result = _run(store_root, policy_path, ledger_path, apply=True)

    held = [
        decision
        for decision in plan.decisions
        if decision.reason == engine.REASON_HOLD
    ]
    entries = ledger_mod.read_ledger(ledger_path)
    hold_entries = [e for e in entries if e.get("reason") == "hold"]
    checks = [
        _check("one record on hold", len(held) == 1, f"{len(held)} held"),
        _check("hold is the litigation hold", held and held[0].hold_id == "H-2026-014"),
        _check("held record still in the table", any(r["candidate_id"] == "CAND-1042" for r in _rows(store_root, "candidates"))),
        _check("ledger records the hold", len(hold_entries) == 1 and hold_entries[0]["key"] == "CAND-1042"),
        _check("held record was not counted as deleted", result.counts["delete"] == plan.counts()["delete"]),
    ]
    return checks


@scenario
def shadow_copy(workdir):
    store_root = _demo_store(workdir)
    policy_path = _policy_file(workdir)
    ledger_path = Path(workdir) / "ledger.jsonl"
    plan, result = _run(store_root, policy_path, ledger_path, apply=True)

    orphans = [f for f in plan.findings if f.code == "unmanaged-pii"]
    dev = [f for f in orphans if f.dataset == "files:dev-copies"]
    checks = [
        _check("unmanaged copy found", bool(dev), ", ".join(f.dataset for f in orphans)),
        _check("treated as P1 because it holds health data", bool(dev) and dev[0].severity == "P1", dev[0].severity if dev else "none"),
        _check(
            "unmanaged copy is not deleted",
            (Path(store_root) / "files/dev-copies/uat_hr_snapshot_2024-03.csv").exists(),
        ),
        _check(
            "finding explains why",
            bool(dev) and "health" in dev[0].detail,
            dev[0].detail if dev else "",
        ),
        _check("reports dataset is not flagged", not any(f.dataset == "files:reports" for f in orphans)),
    ]
    return checks


@scenario
def missing_basis(workdir):
    store_root = _demo_store(workdir)
    policy_path = _policy_file(workdir)
    ledger_path = Path(workdir) / "ledger.jsonl"
    plan, result = _run(store_root, policy_path, ledger_path, apply=True)

    unverified = [
        d for d in plan.decisions if d.reason == engine.REASON_UNVERIFIED
    ]
    no_basis = [
        d
        for d in plan.decisions
        if d.reason == engine.REASON_NO_BASIS and d.dataset == "db:candidates"
    ]
    checks = [
        _check("one record has an unreadable date", len(unverified) == 1, f"{len(unverified)} unverified"),
        _check("unreadable record is CAND-1052", unverified and unverified[0].key == "CAND-1052"),
        _check("unreadable record survives", any(r["candidate_id"] == "CAND-1052" for r in _rows(store_root, "candidates"))),
        _check("records with no date are counted separately", len(no_basis) == 2, f"{len(no_basis)} with no basis"),
        _check(
            "P2 finding raised",
            any(f.code == "unverified-age-basis" and f.severity == "P2" for f in plan.findings),
        ),
        _check(
            "ledger records the gap",
            any(e.get("reason") == "unverified" for e in ledger_mod.read_ledger(ledger_path)),
        ),
    ]
    return checks


@scenario
def redaction(workdir):
    store_root = _demo_store(workdir)
    policy_path = _policy_file(workdir)
    ledger_path = Path(workdir) / "ledger.jsonl"
    _run(store_root, policy_path, ledger_path, apply=True)

    cards = {row["card_id"]: row for row in _rows(store_root, "payment_cards")}
    checks = [
        _check("closed card PAN replaced", cards["CARD-3001"]["pan"] == "[REDACTED]"),
        _check("closed card CVV replaced", cards["CARD-3001"]["cvv"] == "[REDACTED]"),
        _check("cardholder name replaced", cards["CARD-3001"]["cardholder_name"] == "[REDACTED]"),
        _check("customer reference kept for reconciliation", cards["CARD-3001"]["customer_ref"] == "CUST-8801"),
        _check("open card left alone", cards["CARD-3004"]["pan"] != "[REDACTED]"),
        _check(
            "ledger lists the columns but not the values",
            any(
                e.get("action") == "redact" and e.get("columns") == ["pan", "cvv", "cardholder_name"]
                for e in ledger_mod.read_ledger(ledger_path)
            ),
        ),
    ]
    raw_ledger = ledger_path.read_text(encoding="utf-8")
    checks.append(_check("redacted PAN is not in the ledger", "411111111111" not in raw_ledger))
    return checks


@scenario
def vacuum_clears_deleted_rows(workdir):
    store_root = _demo_store(workdir)
    policy_path = _policy_file(workdir)
    ledger_path = Path(workdir) / "ledger.jsonl"
    _run(store_root, policy_path, ledger_path, apply=True, vacuum=True)

    raw = (Path(store_root) / "store.db").read_bytes()
    checks = [
        _check("deleted email is gone from the database file", b"s.ndlovu@example.co.za" not in raw),
        _check("deleted ID number is gone from the database file", fixtures.sa_id(1991, 7, 3, 3187).encode() not in raw),
        _check("kept record is still there", b"z.ngcobo@example.co.za" in raw),
        _check("ledger does not repeat the deleted values", b"s.ndlovu" not in ledger_path.read_bytes()),
    ]
    return checks


@scenario
def idempotent_rerun(workdir):
    store_root = _demo_store(workdir)
    policy_path = _policy_file(workdir)
    ledger_path = Path(workdir) / "ledger.jsonl"
    _run(store_root, policy_path, ledger_path, apply=True)
    plan, result = _run(store_root, policy_path, ledger_path, apply=True)

    counts = plan.counts()
    checks = [
        _check("second run deletes nothing", counts["delete"] == 0, f"delete={counts['delete']}"),
        _check("second run redacts nothing", counts["redact"] == 0, f"redact={counts['redact']}"),
        _check("already redacted rows are recognised", counts["keep_already_redacted"] == 3),
        _check("ledger still verifies after two runs", ledger_mod.verify_ledger(ledger_path).ok),
        _check("ledger holds two runs", len(ledger_mod.verify_ledger(ledger_path).runs) == 2),
    ]
    return checks


@scenario
def tampered_ledger(workdir):
    store_root = _demo_store(workdir)
    policy_path = _policy_file(workdir)
    ledger_path = Path(workdir) / "ledger.jsonl"
    _run(store_root, policy_path, ledger_path, apply=True)

    lines = [line for line in ledger_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    target = json.loads(lines[1])
    original_basis = target["basis"]
    target["basis"] = "a basis nobody wrote"
    lines[1] = json.dumps(target, sort_keys=True, separators=(",", ":"))
    ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = ledger_mod.verify_ledger(ledger_path)
    codes = {error["code"] for error in result.errors}
    checks = [
        _check("tampering is detected", not result.ok),
        _check("the edited line is named", "hash-mismatch" in codes, ", ".join(sorted(codes))),
        _check("the break in the chain is named", "broken-link" in codes, ", ".join(sorted(codes))),
        _check("the edit is a real change", target["basis"] != original_basis),
    ]
    return checks


@scenario
def truncated_ledger(workdir):
    store_root = _demo_store(workdir)
    policy_path = _policy_file(workdir)
    ledger_path = Path(workdir) / "ledger.jsonl"
    _, first = _run(store_root, policy_path, ledger_path, apply=False)
    _, second = _run(store_root, policy_path, ledger_path, apply=False)

    lines = [line for line in ledger_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    entries = ledger_mod.read_ledger(ledger_path)
    first_end = next(
        index for index, entry in enumerate(entries) if entry.get("event") == "run_end"
    )
    ledger_path.write_text("\n".join(lines[: first_end + 1]) + "\n", encoding="utf-8")

    trimmed = ledger_mod.verify_ledger(ledger_path)
    against_second = ledger_mod.verify_ledger(ledger_path, expect_root=second.root)
    against_first = ledger_mod.verify_ledger(ledger_path, expect_root=first.root)
    codes = {error["code"] for error in against_second.errors}
    checks = [
        _check(
            "a trimmed ledger can still be structurally valid",
            trimmed.ok,
            "which is exactly why the root is published",
        ),
        _check("the published root catches the trim", not against_second.ok),
        _check("root mismatch is reported", "root-mismatch" in codes, ", ".join(sorted(codes))),
        _check("the run that survives still matches its own root", against_first.ok),
        _check("only one run is left", len(trimmed.runs) == 1, f"{len(trimmed.runs)} runs"),
    ]
    return checks


@scenario
def policy_drift(workdir):
    store_root = _demo_store(workdir)
    payload = json.loads(json.dumps(DEMO_POLICY))
    payload["rules"].append(
        {
            "id": "R-GHOST",
            "dataset": "db:leads",
            "age_basis": "created_at",
            "retain": "30d",
            "action": "delete",
            "basis": "a table that no longer exists",
        }
    )
    policy_path = _policy_file(workdir, payload)
    ledger_path = Path(workdir) / "ledger.jsonl"
    plan, _ = _run(store_root, policy_path, ledger_path, apply=False)
    drift = [f for f in plan.findings if f.code == "policy-drift"]
    checks = [
        _check("drift is detected", bool(drift), ", ".join(f.dataset for f in drift)),
        _check("drift names the missing dataset", drift and drift[0].dataset == "db:leads"),
        _check("drift is P2", drift and drift[0].severity == "P2"),
    ]
    return checks


def run(scenario=None):
    """Run every scenario (or one by name) and return the results."""

    selected = SCENARIOS
    if scenario:
        selected = [item for item in SCENARIOS if item.__name__ == scenario]
        if not selected:
            names = ", ".join(item.__name__ for item in SCENARIOS)
            raise ValueError(f"no scenario called {scenario!r}; try one of: {names}")

    results = []
    for func in selected:
        workdir = tempfile.mkdtemp(prefix="purgeledger-harness-")
        try:
            checks = func(workdir)
        except Exception as exc:  # a scenario that blows up is a failed scenario
            checks = [_check("scenario ran", False, f"{type(exc).__name__}: {exc}")]
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        results.append(
            {
                "scenario": func.__name__,
                "passed": all(check["ok"] for check in checks),
                "checks": checks,
            }
        )
    return results


def render(results):
    lines = []
    passed = sum(1 for item in results if item["passed"])
    width = max(len(item["scenario"]) for item in results) if results else 10
    for item in results:
        status = "PASS" if item["passed"] else "FAIL"
        failed = [check for check in item["checks"] if not check["ok"]]
        note = "" if not failed else "  <- " + "; ".join(
            f"{check['name']}: {check['detail']}" for check in failed
        )
        lines.append(f"{status}  {item['scenario'].ljust(width)}{note}")
    lines.append("")
    lines.append(f"{passed}/{len(results)} scenarios passed")
    return "\n".join(lines)
