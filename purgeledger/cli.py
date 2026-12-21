"""Command line interface for PurgeLedger."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

from . import __version__, engine, ledger as ledger_mod, report
from .policy import Policy, PolicyError, load_policy
from .store import Store, StoreError
from .timeutil import TimeError, parse_ts

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_REFUSED = 2

FAIL_ON_RANK = {"none": 0, "p1": 1, "p2": 2}
SEVERITY_RANK = {"P1": 1, "P2": 2, "P3": 3}


def _empty_policy():
    return Policy(
        policy_id="(no policy)",
        version="0",
        jurisdiction="unspecified",
        owner="unspecified",
        rules=[],
        protected=[],
        holds=[],
        source_path="",
        sha256="0" * 64,
    )


def _load_policy(path):
    return load_policy(path) if path else _empty_policy()


def _clock(text):
    if not text:
        return datetime.now(timezone.utc)
    return parse_ts(text)


def _fail_on_exit(findings, threshold):
    if threshold == "none":
        return EXIT_OK
    limit = FAIL_ON_RANK[threshold]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 9) <= limit:
            return EXIT_FINDINGS
    return EXIT_OK


def _write(text, path):
    if path:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text if text.endswith("\n") else text + "\n")
    else:
        print(text)


def _scan_dict(plan, store):
    datasets = []
    for dataset in sorted(plan.datasets, key=lambda item: item.name):
        profile = plan.profiles.get(dataset.name)
        rule = plan.policy.rule_for(dataset.name)
        protection = plan.policy.protected_for(dataset.name)
        datasets.append(
            {
                "name": dataset.name,
                "kind": dataset.kind,
                "location": dataset.location,
                "records": dataset.records,
                "pii_columns": profile.pii_columns if profile else [],
                "categories": sorted(profile.categories) if profile else [],
                "special_categories": sorted(profile.special_categories) if profile else [],
                "coverage": (
                    f"rule:{rule.id}" if rule else "protected" if protection else "none"
                ),
            }
        )
    return {
        "tool": "purgeledger",
        "version": __version__,
        "store": str(store.root),
        "policy_id": plan.policy.policy_id,
        "generated_at": plan.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "datasets": datasets,
        "findings": [finding.as_dict() for finding in plan.findings],
    }


def cmd_scan(args):
    with Store(args.store, db_name=args.db) as store:
        plan = engine.build_plan(store, _load_policy(args.policy), _clock(args.now))
        if args.format == "json":
            _write(json.dumps(_scan_dict(plan, store), indent=2), args.out)
        else:
            _write(report.render_scan_text(plan, store.root), args.out)
    return EXIT_OK


def cmd_plan(args):
    with Store(args.store, db_name=args.db) as store:
        plan = engine.build_plan(store, _load_policy(args.policy), _clock(args.now))
        if args.format == "json":
            _write(report.render_plan_json(plan), args.out)
        else:
            _write(report.render_plan_text(plan, store.root), args.out)
    return _fail_on_exit(plan.findings, args.fail_on)


def cmd_purge(args):
    with Store(args.store, db_name=args.db) as store:
        policy = _load_policy(args.policy)
        plan = engine.build_plan(store, policy, _clock(args.now))

        drift = [finding for finding in plan.findings if finding.code == "policy-drift"]
        if drift and not args.allow_drift:
            for finding in drift:
                print(
                    f"refused: {finding.dataset} is named in the policy but is not in the store",
                    file=sys.stderr,
                )
            print(
                "nothing was changed. Re-run with --allow-drift once the policy matches the store.",
                file=sys.stderr,
            )
            return EXIT_REFUSED

        dry_run = not args.apply
        result = engine.apply_plan(
            store,
            plan,
            args.ledger,
            vacuum=not args.no_vacuum,
            dry_run=dry_run,
        )

        title = "purge (dry run, nothing changed)" if dry_run else "purge"
        text = report.render_plan_text(plan, store.root, title=title)
        text += "\n\nLEDGER\n"
        text += f"run      : {result.run_id}\n"
        text += f"entries  : {result.entries}\n"
        text += f"applied  : {result.applied}\n"
        text += f"vacuumed : {'yes' if result.vacuumed else 'no'}\n"
        text += f"root     : {result.root}\n"
        text += f"file     : {result.ledger_path}"
        if dry_run:
            text += "\n\nnothing was deleted or redacted; re-run with --apply to carry this out"
        if result.errors:
            text += "\n\nWARNINGS\n" + "\n".join(result.errors)

        if args.format == "json":
            payload = plan.as_dict()
            payload["ledger"] = {
                "run_id": result.run_id,
                "entries": result.entries,
                "applied": result.applied,
                "vacuumed": result.vacuumed,
                "root": result.root,
                "path": result.ledger_path,
                "dry_run": dry_run,
                "errors": result.errors,
            }
            _write(json.dumps(payload, indent=2), args.out)
        else:
            _write(text, args.out)

    return _fail_on_exit(plan.findings, args.fail_on)


def cmd_verify(args):
    result = ledger_mod.verify_ledger(args.ledger, expect_root=args.expect_root)
    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        if result.ok:
            print(
                f"chain intact: {result.entries} entries across {len(result.runs)} run(s)"
            )
        else:
            print(f"chain broken: {len(result.errors)} problem(s) in {args.ledger}")
            for error in result.errors:
                print(f"  {error['code']} (entry {error['seq']}): {error['message']}")
        print(f"root: {result.root}")
        for run_id, run in result.runs.items():
            counts = run.get("counts") or {}
            print(
                f"  {run_id}: {run.get('decisions', 0)} decisions, "
                f"delete={counts.get('delete', 0)} redact={counts.get('redact', 0)} "
                f"hold={counts.get('keep_hold', 0)} unverified={counts.get('unverified', 0)}"
            )
    return EXIT_OK if result.ok else EXIT_REFUSED


def cmd_report(args):
    if not os.path.exists(args.ledger):
        print(f"error: no ledger at {args.ledger}", file=sys.stderr)
        return EXIT_REFUSED
    try:
        entries = ledger_mod.read_ledger(args.ledger)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    result = ledger_mod.verify_ledger(args.ledger)
    if args.run_id and args.run_id not in result.runs:
        print(f"error: no run {args.run_id} in {args.ledger}", file=sys.stderr)
        return EXIT_REFUSED
    if args.format == "json":
        payload = {"verify": result.as_dict(), "entries": entries}
        _write(json.dumps(payload, indent=2), args.out)
    else:
        _write(report.render_html(entries, result, run_id=args.run_id), args.out)
    if not result.ok:
        print(
            f"warning: the ledger does not verify ({len(result.errors)} problems); "
            "the report says so",
            file=sys.stderr,
        )
        return EXIT_REFUSED
    return EXIT_OK


def cmd_demo(args):
    from . import fixtures

    written = fixtures.build_demo_store(args.store, force=args.force)
    print(f"demo store written to {args.store}: {written} files")
    print("policy: policies/demo-policy.json")
    return EXIT_OK


def cmd_harness(args):
    from . import harness

    results = harness.run(scenario=args.scenario)
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(harness.render(results))
    return EXIT_OK if all(item["passed"] for item in results) else EXIT_FINDINGS


def build_parser():
    parser = argparse.ArgumentParser(
        prog="purgeledger",
        description=(
            "Retention purging with a hash-chained evidence ledger: decide what is "
            "past its retention period, prove what was deleted, and prove what was kept."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"purgeledger {__version__}"
    )
    subs = parser.add_subparsers(dest="command", required=True)

    def add_store_args(sub, policy_required=True):
        sub.add_argument("--store", required=True, help="store directory")
        sub.add_argument(
            "--policy",
            required=policy_required,
            help="retention policy JSON (omit for scan to see uncovered data only)",
        )
        sub.add_argument("--now", help="clock to use, ISO 8601 (default: now)")
        sub.add_argument(
            "--db", default="store.db", help="SQLite file name inside the store"
        )

    scan = subs.add_parser("scan", help="inventory datasets and check policy coverage")
    add_store_args(scan, policy_required=False)
    scan.add_argument("--format", choices=["table", "json"], default="table")
    scan.add_argument("--out", help="write the report to this file")
    scan.set_defaults(func=cmd_scan)

    plan = subs.add_parser("plan", help="show every decision without changing anything")
    add_store_args(plan)
    plan.add_argument("--format", choices=["table", "json"], default="table")
    plan.add_argument("--out", help="write the plan to this file")
    plan.add_argument("--fail-on", choices=["none", "p1", "p2"], default="none")
    plan.set_defaults(func=cmd_plan)

    purge = subs.add_parser("purge", help="write the ledger and, with --apply, purge")
    add_store_args(purge)
    purge.add_argument("--ledger", required=True, help="ledger file (JSON lines, appended)")
    purge.add_argument(
        "--apply",
        action="store_true",
        help="actually delete and redact; without this the run is a dry run",
    )
    purge.add_argument(
        "--no-vacuum",
        action="store_true",
        help="skip the SQLite VACUUM that clears deleted rows from free pages",
    )
    purge.add_argument(
        "--allow-drift",
        action="store_true",
        help="continue even if the policy names a dataset the store does not have",
    )
    purge.add_argument("--fail-on", choices=["none", "p1", "p2"], default="p1")
    purge.add_argument("--format", choices=["table", "json"], default="table")
    purge.add_argument("--out", help="write the run summary to this file")
    purge.set_defaults(func=cmd_purge)

    verify = subs.add_parser("verify", help="check a ledger's hash chain and totals")
    verify.add_argument("--ledger", required=True)
    verify.add_argument(
        "--expect-root",
        help="fail unless the ledger ends at this root hash (the one you published)",
    )
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(func=cmd_verify)

    rep = subs.add_parser("report", help="render an evidence report from a ledger")
    rep.add_argument("--ledger", required=True)
    rep.add_argument("--format", choices=["html", "json"], default="html")
    rep.add_argument("--out", required=True, help="where to write the report")
    rep.add_argument(
        "--run-id", help="show this run only (default: the most recent run)"
    )
    rep.set_defaults(func=cmd_report)

    demo = subs.add_parser("demo", help="generate the synthetic demo store")
    demo.add_argument("--store", required=True)
    demo.add_argument("--force", action="store_true", help="overwrite an existing store")
    demo.set_defaults(func=cmd_demo)

    harness = subs.add_parser("harness", help="run the scenario harness")
    harness.add_argument("--scenario", help="run one scenario by name")
    harness.add_argument("--json", action="store_true")
    harness.set_defaults(func=cmd_harness)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (PolicyError, StoreError, TimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_REFUSED
