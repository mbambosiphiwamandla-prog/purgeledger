"""Decide what to delete, redact or keep, and carry it out.

The rule that shapes everything here: a record is only deleted when the policy
covers its dataset, the policy names an age basis that the record actually
has, and that basis plus the retention period has passed. Anything else is
kept and reported. Over-deletion cannot be undone, so every uncertain case
falls on the side of keeping the record and raising a finding.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import classify
from .ledger import LedgerWriter
from .timeutil import TimeError, days_between, format_ts, parse_ts

TOOL_VERSION = "1.0.0"

DELETE = "delete"
REDACT = "redact"
KEEP = "keep"

REASON_RULE = "rule"
REASON_HOLD = "hold"
REASON_PROTECTED = "protected"
REASON_WITHIN = "within-retention"
REASON_UNVERIFIED = "unverified"
REASON_ORPHAN = "orphan"
REASON_UNMANAGED = "unmanaged"
REASON_ALREADY = "already-redacted"
REASON_NO_BASIS = "no-basis"


@dataclass
class Decision:
    dataset: str
    key: str
    action: str
    reason: str
    rule_id: str | None = None
    basis: str | None = None
    age_days: int | None = None
    due: str | None = None
    detail: str | None = None
    digest: str | None = None
    columns: list = field(default_factory=list)
    hold_id: str | None = None

    def as_dict(self):
        return {
            "dataset": self.dataset,
            "key": self.key,
            "action": self.action,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "basis": self.basis,
            "age_days": self.age_days,
            "due": self.due,
            "detail": self.detail,
            "digest": self.digest,
            "columns": list(self.columns),
            "hold_id": self.hold_id,
        }


@dataclass
class Finding:
    code: str
    severity: str
    dataset: str
    message: str
    detail: str = ""

    def as_dict(self):
        return {
            "code": self.code,
            "severity": self.severity,
            "dataset": self.dataset,
            "message": self.message,
            "detail": self.detail,
        }


@dataclass
class Plan:
    policy: object
    now: datetime
    decisions: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    datasets: list = field(default_factory=list)
    profiles: dict = field(default_factory=dict)
    inventory_digest: str = ""

    def counts(self):
        tally = {
            "scanned": 0,
            "delete": 0,
            "redact": 0,
            "keep": 0,
            "keep_hold": 0,
            "keep_protected": 0,
            "keep_within": 0,
            "keep_unmanaged": 0,
            "keep_already_redacted": 0,
            "keep_no_basis": 0,
            "unverified": 0,
            "orphan": 0,
        }
        for decision in self.decisions:
            tally["scanned"] += 1
            if decision.action == DELETE:
                tally["delete"] += 1
            elif decision.action == REDACT:
                tally["redact"] += 1
            else:
                tally["keep"] += 1
                if decision.reason == REASON_HOLD:
                    tally["keep_hold"] += 1
                elif decision.reason == REASON_PROTECTED:
                    tally["keep_protected"] += 1
                elif decision.reason == REASON_WITHIN:
                    tally["keep_within"] += 1
                elif decision.reason == REASON_UNMANAGED:
                    tally["keep_unmanaged"] += 1
                elif decision.reason == REASON_ALREADY:
                    tally["keep_already_redacted"] += 1
                elif decision.reason == REASON_NO_BASIS:
                    tally["keep_no_basis"] += 1
            if decision.reason == REASON_UNVERIFIED:
                tally["unverified"] += 1
            if decision.reason == REASON_ORPHAN:
                tally["orphan"] += 1
        return tally

    def findings_by_severity(self, severity):
        return [finding for finding in self.findings if finding.severity == severity]

    def has_blockers(self):
        return any(finding.severity == "P1" for finding in self.findings)

    def as_dict(self):
        return {
            "tool": "purgeledger",
            "version": TOOL_VERSION,
            "generated_at": format_ts(self.now),
            "policy": {
                "policy_id": self.policy.policy_id,
                "version": self.policy.version,
                "jurisdiction": self.policy.jurisdiction,
                "sha256": self.policy.sha256,
            },
            "counts": self.counts(),
            "inventory_digest": self.inventory_digest,
            "findings": [finding.as_dict() for finding in self.findings],
            "decisions": [decision.as_dict() for decision in self.decisions],
        }


def _plural(count, singular, plural=None):
    word = singular if count == 1 else (plural or singular + "s")
    return f"{count} {word}"


def _row_digest(values, pii_columns):
    """A digest of a row with its personal fields masked.

    The point is to let an auditor match a ledger line against a backup copy
    without the ledger becoming a store of the personal data whose deletion it
    records. Fields classified as personal are replaced before hashing, so the
    digest proves shape and timing, not identity.
    """

    masked = {}
    for column in sorted(values):
        value = values[column]
        masked[column] = "[MASKED]" if column in pii_columns else value
    payload = json.dumps(masked, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_plan(store, policy, now=None, sample_limit=200):
    """Work out every decision for every record, without changing anything."""

    now = now or datetime.now(timezone.utc)
    plan = Plan(policy=policy, now=now)

    plan.datasets = store.datasets()
    present = {dataset.name for dataset in plan.datasets}

    for name in sorted(policy.referenced_datasets()):
        if name not in present:
            plan.findings.append(
                Finding(
                    code="policy-drift",
                    severity="P2",
                    dataset=name,
                    message="policy names a dataset that is not in the store",
                    detail="the policy and the store disagree; nothing is changed for this entry",
                )
            )

    for dataset in plan.datasets:
        profile = store.profile(dataset.name, sample_limit=sample_limit)
        plan.profiles[dataset.name] = profile
        rule = policy.rule_for(dataset.name)
        protection = policy.protected_for(dataset.name)
        active_holds = [hold for hold in policy.holds_for(dataset.name) if hold.active(now)]

        for hold in policy.holds_for(dataset.name):
            if not hold.active(now):
                plan.findings.append(
                    Finding(
                        code="hold-expired",
                        severity="P2",
                        dataset=dataset.name,
                        message=f"legal hold {hold.id} has expired and no longer protects records",
                        detail=hold.reason,
                    )
                )

        for record in store.records(dataset.name):
            plan.decisions.append(
                _decide(
                    record=record,
                    dataset=dataset,
                    profile=profile,
                    rule=rule,
                    protection=protection,
                    active_holds=active_holds,
                    now=now,
                )
            )

        if rule is None and protection is None:
            decision, finding = _orphan(dataset, profile)
            if finding:
                plan.decisions.append(decision)
                plan.findings.append(finding)
        elif rule is not None:
            _add_coverage_findings(plan, dataset.name, rule)

    plan.inventory_digest = store.inventory_digest()
    return plan


def _decide(record, dataset, profile, rule, protection, active_holds, now):
    if protection is not None:
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=KEEP,
            reason=REASON_PROTECTED,
            basis=protection.basis,
            digest=record.digest,
        )

    for hold in active_holds:
        if hold.matches(dataset.name, record.values):
            return Decision(
                dataset=dataset.name,
                key=record.key,
                action=KEEP,
                reason=REASON_HOLD,
                basis=hold.reason,
                hold_id=hold.id,
                digest=record.digest,
            )

    if rule is None:
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=KEEP,
            reason=REASON_UNMANAGED,
            detail="no policy rule covers this dataset",
            digest=record.digest,
        )

    if rule.age_basis == "mtime":
        return _decide_file(record, dataset, rule, now)

    if rule.action != KEEP and rule.age_basis not in record.values:
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=KEEP,
            reason=REASON_UNVERIFIED,
            rule_id=rule.id,
            basis=rule.basis,
            detail=f"age basis column '{rule.age_basis}' is not in this dataset",
            digest=record.digest,
        )

    raw = record.values.get(rule.age_basis)
    try:
        basis_at = parse_ts(raw)
    except TimeError as exc:
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=KEEP,
            reason=REASON_UNVERIFIED,
            rule_id=rule.id,
            basis=rule.basis,
            detail=f"age basis '{rule.age_basis}' cannot be read: {exc}",
            digest=record.digest,
        )

    if basis_at is None:
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=KEEP,
            reason=REASON_NO_BASIS,
            rule_id=rule.id,
            basis=rule.basis,
            detail=f"no {rule.age_basis} value, so the retention clock has not started",
            digest=record.digest,
        )

    due = rule.grace.add_to(rule.retain.add_to(basis_at))
    age = days_between(basis_at, now)

    if rule.action == KEEP:
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=KEEP,
            reason=REASON_RULE,
            rule_id=rule.id,
            basis=rule.basis,
            age_days=age,
            due=format_ts(due),
            digest=record.digest,
        )

    if now < due:
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=KEEP,
            reason=REASON_WITHIN,
            rule_id=rule.id,
            basis=rule.basis,
            age_days=age,
            due=format_ts(due),
            detail=f"{(due - now).days} days left",
            digest=record.digest,
        )

    if rule.action == REDACT:
        targets = [column for column in rule.redact_columns if column in record.values]
        if not targets:
            return Decision(
                dataset=dataset.name,
                key=record.key,
                action=KEEP,
                reason=REASON_UNVERIFIED,
                rule_id=rule.id,
                basis=rule.basis,
                age_days=age,
                due=format_ts(due),
                detail="none of the redact_columns exist in this dataset",
                digest=record.digest,
            )
        if all(
            str(record.values.get(column)) == classify.redact_value("x")
            for column in targets
        ):
            return Decision(
                dataset=dataset.name,
                key=record.key,
                action=KEEP,
                reason=REASON_ALREADY,
                rule_id=rule.id,
                basis=rule.basis,
                age_days=age,
                due=format_ts(due),
                columns=targets,
                digest=record.digest,
            )
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=REDACT,
            reason=REASON_RULE,
            rule_id=rule.id,
            basis=rule.basis,
            age_days=age,
            due=format_ts(due),
            columns=targets,
            digest=_row_digest(record.values, set(profile.pii_columns)),
        )

    return Decision(
        dataset=dataset.name,
        key=record.key,
        action=DELETE,
        reason=REASON_RULE,
        rule_id=rule.id,
        basis=rule.basis,
        age_days=age,
        due=format_ts(due),
        digest=record.digest or _row_digest(record.values, set(profile.pii_columns)),
    )


def _decide_file(record, dataset, rule, now):
    """Decide one file, using its modification time as the age basis."""

    if record.mtime is None:
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=KEEP,
            reason=REASON_UNVERIFIED,
            rule_id=rule.id,
            basis=rule.basis,
            detail="age basis 'mtime' needs a file record",
            digest=record.digest,
        )

    basis_at = parse_ts(record.mtime)
    due = rule.grace.add_to(rule.retain.add_to(basis_at))
    age = days_between(basis_at, now)

    if rule.action == KEEP:
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=KEEP,
            reason=REASON_RULE,
            rule_id=rule.id,
            basis=rule.basis,
            age_days=age,
            due=format_ts(due),
            digest=record.digest,
        )

    if now < due:
        return Decision(
            dataset=dataset.name,
            key=record.key,
            action=KEEP,
            reason=REASON_WITHIN,
            rule_id=rule.id,
            basis=rule.basis,
            age_days=age,
            due=format_ts(due),
            detail=f"{(due - now).days} days left",
            digest=record.digest,
        )

    return Decision(
        dataset=dataset.name,
        key=record.key,
        action=DELETE,
        reason=REASON_RULE,
        rule_id=rule.id,
        basis=rule.basis,
        age_days=age,
        due=format_ts(due),
        digest=record.digest,
    )


def _add_coverage_findings(plan, dataset_name, rule):
    """Summarise, per dataset, the records the rule could not act on."""

    unverified = 0
    no_basis = 0
    for decision in plan.decisions:
        if decision.dataset != dataset_name:
            continue
        if decision.reason == REASON_UNVERIFIED:
            unverified += 1
        elif decision.reason == REASON_NO_BASIS:
            no_basis += 1

    if unverified:
        plan.findings.append(
            Finding(
                code="unverified-age-basis",
                severity="P2",
                dataset=dataset_name,
                message=f"{_plural(unverified, 'record')} could not be aged",
                detail=(
                    f"rule {rule.id} uses '{rule.age_basis}'. These records are kept, "
                    "never deleted, until the data is fixed"
                ),
            )
        )
    if no_basis:
        plan.findings.append(
            Finding(
                code="no-age-basis",
                severity="P3",
                dataset=dataset_name,
                message=f"{_plural(no_basis, 'record')} with no {rule.age_basis} yet",
                detail="the retention clock has not started; nothing to do",
            )
        )


def _orphan(dataset, profile):
    if profile.has_pii:
        severity = "P1" if profile.has_special else "P2"
        categories = ", ".join(sorted(profile.categories))
        decision = Decision(
            dataset=dataset.name,
            key="*",
            action=KEEP,
            reason=REASON_ORPHAN,
            detail=f"{_plural(dataset.records, 'record')}, personal data categories: {categories}",
        )
        finding = Finding(
            code="unmanaged-pii",
            severity=severity,
            dataset=dataset.name,
            message=(
                f"unmanaged copy of personal data: {_plural(dataset.records, 'record')}, "
                f"{_plural(len(profile.pii_columns), 'personal column')}"
            ),
            detail=(
                f"categories: {categories}; columns: {', '.join(profile.pii_columns)}. "
                "No rule covers this dataset, so nothing here is ever deleted."
            ),
        )
        return decision, finding

    decision = Decision(
        dataset=dataset.name,
        key="*",
        action=KEEP,
        reason=REASON_UNMANAGED,
        detail=f"{dataset.records} records, no personal data found",
    )
    return decision, None


@dataclass
class RunResult:
    run_id: str
    ledger_path: str
    counts: dict
    root: str
    entries: int
    applied: bool
    vacuumed: bool
    errors: list = field(default_factory=list)


def apply_plan(store, plan, ledger_path, run_id=None, vacuum=True, dry_run=False):
    """Write the ledger and, unless this is a dry run, carry out the decisions."""

    run_id = run_id or f"run-{plan.now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    writer = LedgerWriter(ledger_path, run_id)
    counts = plan.counts()

    writer.append(
        {
            "event": "run_start",
            "run_id": run_id,
            "ts": format_ts(plan.now),
            "tool": "purgeledger",
            "version": TOOL_VERSION,
            "policy_id": plan.policy.policy_id,
            "policy_version": plan.policy.version,
            "policy_sha256": plan.policy.sha256,
            "jurisdiction": plan.policy.jurisdiction,
            "store_root": str(store.root),
            "inventory_digest": plan.inventory_digest,
            "dry_run": bool(dry_run),
        }
    )

    applied = 0
    changed_db = False
    errors = []

    for decision in plan.decisions:
        if decision.action not in (DELETE, REDACT) and decision.reason not in (
            REASON_HOLD,
            REASON_UNVERIFIED,
            REASON_ORPHAN,
        ):
            continue

        entry = {
            "event": "decision",
            "run_id": run_id,
            "ts": format_ts(plan.now),
            "action": decision.action,
            "reason": decision.reason,
            "dataset": decision.dataset,
            "key": decision.key,
            "rule_id": decision.rule_id,
            "basis": decision.basis,
            "age_days": decision.age_days,
            "due": decision.due,
            "detail": decision.detail,
            "digest": decision.digest,
            "columns": list(decision.columns),
            "hold_id": decision.hold_id,
        }

        if not dry_run and decision.action in (DELETE, REDACT):
            record = _locate(store, decision)
            if record is None:
                entry["applied"] = False
                entry["detail"] = (entry["detail"] or "") + " (record already absent)"
                errors.append(f"{decision.dataset}/{decision.key} was absent at apply time")
            else:
                if decision.action == DELETE:
                    ok = store.delete(record)
                    changed_db = changed_db or not record.path
                else:
                    store.redact(record, decision.columns)
                    ok = True
                    changed_db = True
                entry["applied"] = bool(ok)
                applied += 1
        else:
            entry["applied"] = False

        writer.append(entry)

    vacuumed = False
    if not dry_run and vacuum and changed_db:
        vacuumed = store.vacuum()

    writer.append(
        {
            "event": "run_end",
            "run_id": run_id,
            "ts": format_ts(plan.now),
            "counts": counts,
            "applied": applied,
            "vacuumed": vacuumed,
            "dry_run": bool(dry_run),
            "errors": errors,
            "findings": [finding.as_dict() for finding in plan.findings],
        }
    )
    writer.close()

    return RunResult(
        run_id=run_id,
        ledger_path=str(ledger_path),
        counts=counts,
        root=writer.root,
        entries=writer.count,
        applied=applied,
        vacuumed=vacuumed,
        errors=errors,
    )


def _locate(store, decision):
    for record in store.records(decision.dataset):
        if record.key == decision.key:
            return record
    return None
