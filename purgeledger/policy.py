"""Load and validate a retention policy.

A policy is one JSON document. It names a rule for each dataset you are
allowed to change, a list of datasets that must be preserved, and any legal
holds. Anything a rule does not name is left alone and reported, which is the
point: an unmanaged copy of personal data is a finding, not a licence to
delete.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field

from .timeutil import Duration, TimeError, parse_duration, parse_ts

ACTIONS = ("delete", "redact", "keep")
DB_PREFIX = "db:"
FILES_PREFIX = "files:"


class PolicyError(ValueError):
    """The policy cannot be used as written."""


@dataclass
class Rule:
    id: str
    dataset: str
    age_basis: str
    retain: Duration
    action: str
    basis: str
    redact_columns: list = field(default_factory=list)
    grace: Duration = field(default_factory=lambda: Duration(0, "d"))

    @property
    def retain_label(self):
        return self.retain.label

    def as_dict(self):
        return {
            "id": self.id,
            "dataset": self.dataset,
            "age_basis": self.age_basis,
            "retain": self.retain.label,
            "action": self.action,
            "basis": self.basis,
            "redact_columns": list(self.redact_columns),
            "grace": self.grace.label,
        }


@dataclass
class Protected:
    dataset: str
    basis: str
    retain: Duration | None = None

    def as_dict(self):
        return {
            "dataset": self.dataset,
            "basis": self.basis,
            "retain": self.retain.label if self.retain else None,
        }


@dataclass
class Hold:
    id: str
    dataset: str
    selector: dict
    reason: str
    opened: object = None
    until: object = None

    def active(self, now):
        return self.until is None or now < self.until

    def matches(self, dataset, values):
        if dataset != self.dataset:
            return False
        for column, expected in self.selector.items():
            if str(values.get(column)) != str(expected):
                return False
        return True

    def as_dict(self):
        return {
            "id": self.id,
            "dataset": self.dataset,
            "selector": dict(self.selector),
            "reason": self.reason,
            "opened": self.opened.isoformat() if self.opened else None,
            "until": self.until.isoformat() if self.until else None,
        }


@dataclass
class Policy:
    policy_id: str
    version: str
    jurisdiction: str
    owner: str
    rules: list
    protected: list
    holds: list
    source_path: str = ""
    sha256: str = ""

    def rule_for(self, dataset):
        for rule in self.rules:
            if rule.dataset == dataset:
                return rule
        return None

    def protected_for(self, dataset):
        for entry in self.protected:
            if entry.dataset == dataset:
                return entry
        return None

    def holds_for(self, dataset):
        return [hold for hold in self.holds if hold.dataset == dataset]

    def referenced_datasets(self):
        names = {rule.dataset for rule in self.rules}
        names |= {entry.dataset for entry in self.protected}
        names |= {hold.dataset for hold in self.holds}
        return names

    def as_dict(self):
        return {
            "policy_id": self.policy_id,
            "version": self.version,
            "jurisdiction": self.jurisdiction,
            "owner": self.owner,
            "rules": [rule.as_dict() for rule in self.rules],
            "protected": [entry.as_dict() for entry in self.protected],
            "holds": [hold.as_dict() for hold in self.holds],
        }


def policy_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _require(mapping, key, where):
    if key not in mapping:
        raise PolicyError(f"{where}: missing required field '{key}'")
    return mapping[key]


def _parse_dataset(name, where):
    if not isinstance(name, str) or not name:
        raise PolicyError(f"{where}: dataset must be a non-empty string")
    if name.startswith(DB_PREFIX) and len(name) > len(DB_PREFIX):
        return name
    if name.startswith(FILES_PREFIX) and len(name) >= len(FILES_PREFIX):
        return name
    raise PolicyError(
        f"{where}: dataset '{name}' must start with '{DB_PREFIX}' or '{FILES_PREFIX}'"
    )


def _parse_duration(value, where, default=None):
    if value is None:
        if default is not None:
            return default
        raise PolicyError(f"{where}: missing duration")
    try:
        return parse_duration(value)
    except TimeError as exc:
        raise PolicyError(f"{where}: {exc}") from exc


def _parse_ts_field(value, where):
    if value in (None, ""):
        return None
    try:
        return parse_ts(value)
    except TimeError as exc:
        raise PolicyError(f"{where}: {exc}") from exc


def load_policy(path):
    """Read, validate and return a Policy. Raises PolicyError on any problem."""

    if not os.path.exists(path):
        raise PolicyError(f"policy file not found: {path}")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"policy is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a JSON object")

    policy_id = _require(raw, "policy_id", "policy")
    version = str(raw.get("version", "1.0.0"))
    jurisdiction = str(raw.get("jurisdiction", "unspecified"))
    owner = str(raw.get("owner", "unspecified"))

    rules = []
    seen_rules = set()
    for index, entry in enumerate(raw.get("rules") or []):
        where = f"rules[{index}]"
        if not isinstance(entry, dict):
            raise PolicyError(f"{where}: must be an object")
        rule_id = str(_require(entry, "id", where))
        if rule_id in seen_rules:
            raise PolicyError(f"{where}: duplicate rule id '{rule_id}'")
        seen_rules.add(rule_id)
        dataset = _parse_dataset(_require(entry, "dataset", where), where)
        if any(existing.dataset == dataset for existing in rules):
            raise PolicyError(
                f"{where}: dataset '{dataset}' already has a rule; one rule per dataset"
            )
        action = str(_require(entry, "action", where)).lower()
        if action not in ACTIONS:
            raise PolicyError(f"{where}: action must be one of {', '.join(ACTIONS)}")
        age_basis = str(_require(entry, "age_basis", where))
        retain = _parse_duration(_require(entry, "retain", where), where)
        basis = str(_require(entry, "basis", where))
        grace = _parse_duration(entry.get("grace"), where, default=Duration(0, "d"))

        redact_columns = entry.get("redact_columns") or []
        if not isinstance(redact_columns, list):
            raise PolicyError(f"{where}: redact_columns must be a list")
        if action == "redact":
            if not redact_columns:
                raise PolicyError(f"{where}: action 'redact' needs redact_columns")
            if not dataset.startswith(DB_PREFIX):
                raise PolicyError(
                    f"{where}: redaction is only supported for database datasets"
                )

        rules.append(
            Rule(
                id=rule_id,
                dataset=dataset,
                age_basis=age_basis,
                retain=retain,
                action=action,
                basis=basis,
                redact_columns=[str(column) for column in redact_columns],
                grace=grace,
            )
        )

    protected = []
    for index, entry in enumerate(raw.get("protected") or []):
        where = f"protected[{index}]"
        if not isinstance(entry, dict):
            raise PolicyError(f"{where}: must be an object")
        dataset = _parse_dataset(_require(entry, "dataset", where), where)
        basis = str(_require(entry, "basis", where))
        retain = None
        if entry.get("retain"):
            retain = _parse_duration(entry["retain"], where)
        protected.append(Protected(dataset=dataset, basis=basis, retain=retain))

    holds = []
    seen_holds = set()
    for index, entry in enumerate(raw.get("holds") or []):
        where = f"holds[{index}]"
        if not isinstance(entry, dict):
            raise PolicyError(f"{where}: must be an object")
        hold_id = str(_require(entry, "id", where))
        if hold_id in seen_holds:
            raise PolicyError(f"{where}: duplicate hold id '{hold_id}'")
        seen_holds.add(hold_id)
        dataset = _parse_dataset(_require(entry, "dataset", where), where)
        selector = _require(entry, "selector", where)
        if not isinstance(selector, dict) or not selector:
            raise PolicyError(f"{where}: selector must be a non-empty object")
        reason = str(_require(entry, "reason", where))
        opened = _parse_ts_field(entry.get("opened"), where)
        until = _parse_ts_field(entry.get("until"), where)
        if opened and until and until <= opened:
            raise PolicyError(f"{where}: hold expires before it opens")
        holds.append(
            Hold(
                id=hold_id,
                dataset=dataset,
                selector={str(k): v for k, v in selector.items()},
                reason=reason,
                opened=opened,
                until=until,
            )
        )

    for entry in protected:
        if any(rule.dataset == entry.dataset for rule in rules):
            raise PolicyError(
                f"dataset '{entry.dataset}' is both protected and given a rule"
            )

    policy = Policy(
        policy_id=str(policy_id),
        version=version,
        jurisdiction=jurisdiction,
        owner=owner,
        rules=rules,
        protected=protected,
        holds=holds,
        source_path=os.path.abspath(path),
        sha256=policy_sha256(path),
    )
    return policy
