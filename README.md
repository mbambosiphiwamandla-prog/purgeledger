# PurgeLedger

Prove what you deleted, and why.

Inspired by the Alberta government breach of December 2026, where personal data
including health care and social insurance numbers sat in development and
testing systems that still held real records. A retention rule on the
production database would not have helped, because nobody had looked at the
copies. POPIA section 14(1) says records of personal information must not be
kept longer than the purpose needs, and section 14(5) says destruction must
prevent the record being reconstructed. Those two sentences are the whole
design brief.

PurgeLedger takes a data store and a retention policy, works out which records
are past their retention period, deletes or redacts them, and writes a
hash-chained ledger that proves what went, when, under which policy clause, and
what was kept and why.

It is a defensive tool. It reads files, it never scans a network, and it will
not delete anything it cannot justify with a policy rule and a date it can read.

## What it does

- **Decides before it acts.** `plan` shows every decision and changes nothing.
  `purge` without `--apply` is a dry run that still writes the ledger, so the
  decision record exists even if the change is deferred.
- **Legal holds and protected datasets win.** A record under an active hold is
  kept and recorded as held, even when it is years past its retention date.
- **Unmanaged copies are findings, not licences.** A dataset holding personal
  data with no rule covering it is reported as an unmanaged copy. It is never
  deleted, because nobody wrote a rule saying it could be.
- **Tamper-evident evidence.** Every decision is appended to a hash-chained
  ledger. Each line hashes its own content and the line before it, so an edit,
  a deletion or a reordering breaks the chain at that point.
- **Published root.** Every run prints a root hash. Publish it somewhere else
  and `verify --expect-root` then proves the whole ledger, including the tail
  somebody might have trimmed.
- **Deletion that is actually deletion.** After removing rows it rebuilds the
  SQLite file, because a `DELETE` only marks pages free and the bytes stay
  until `VACUUM`.
- **Redaction without a fingerprint.** Replaced values are not hashed, because
  a hash of an ID number or a phone number is a lookup table anyone can
  rebuild.

## Requirements

Python 3.9 or newer. No third party packages, no network access, no database
server. Everything is the standard library.

## Quick start

```bash
# 1. build the synthetic demo store (5 tables, 5 files, dated on purpose)
python -m purgeledger demo --store samples/store --force

# 2. what do we hold, and what covers it?
python -m purgeledger scan --store samples/store --policy policies/demo-policy.json \
    --now 2026-12-21T22:50:00Z

# 3. every decision, with nothing changed
python -m purgeledger plan --store samples/store --policy policies/demo-policy.json \
    --now 2026-12-21T22:50:00Z

# 4. a dry run that writes the ledger
python -m purgeledger purge --store samples/store --policy policies/demo-policy.json \
    --now 2026-12-21T22:50:00Z --ledger out/ledger.jsonl --fail-on none

# 5. do it
python -m purgeledger purge --store samples/store --policy policies/demo-policy.json \
    --now 2026-12-21T22:50:00Z --ledger out/ledger.jsonl --apply --fail-on none

# 6. check the evidence chain, then render it
python -m purgeledger verify --ledger out/ledger.jsonl
python -m purgeledger report --ledger out/ledger.jsonl --format html --out out/report.html

# 7. the scenario harness and the test suite
python -m purgeledger harness
python -m unittest discover -s tests
```

`--now` pins the clock. Without it the tool uses the real time, which is right
for production and wrong for a demo you want to reproduce.

`purge` exits 1 when a finding at or above `--fail-on` (default `P1`) is
present, which is what a scheduler should alert on. The demo store contains an
unmanaged copy of personal data on purpose, so the walk-through above passes
`--fail-on none` to run to the end. Drop it and steps 4 and 5 exit 1, having
done their work: the exit code is a gate, not a failure.

## Commands

| Command | What it does |
| --- | --- |
| `scan` | Inventory every dataset, classify the personal data, and show which policy rule covers it. Changes nothing, always exits 0. |
| `plan` | Show every decision: delete, redact or keep, with the reason. `--fail-on p1\|p2` turns findings into an exit code. |
| `purge` | Write the ledger. With `--apply`, carry the decisions out. Refuses to run if the policy names a dataset the store does not have, unless `--allow-drift`. |
| `verify` | Recompute the hash chain and check each run's summary against the decisions actually in the ledger. |
| `report` | Render an HTML or JSON evidence report from a ledger. |
| `demo` | Build the synthetic demo store. |
| `harness` | Run the ten scenarios. |

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` refused or
invalid input. Nothing is changed on a `2`.

## The policy file

One JSON document. The shipped example is `policies/demo-policy.json`.

```json
{
  "policy_id": "PURGE-DEMO-2026-12",
  "version": "1.0.0",
  "jurisdiction": "ZA-POPIA",
  "rules": [
    {
      "id": "R-CANDIDATES",
      "dataset": "db:candidates",
      "age_basis": "closed_at",
      "retain": "12m",
      "action": "delete",
      "basis": "POPIA s14(1): recruitment purpose fulfilled"
    }
  ],
  "protected": [
    { "dataset": "db:audit_log", "basis": "Companies Act 71 of 2008 s24", "retain": "7y" }
  ],
  "holds": [
    {
      "id": "H-2026-014",
      "dataset": "db:candidates",
      "selector": { "candidate_id": "CAND-1042" },
      "reason": "Litigation hold: Mokoena v Demo (Pty) Ltd, case 2026/44112",
      "opened": "2026-11-02",
      "until": "2027-11-02"
    }
  ]
}
```

A dataset is `db:<table>` for a SQLite table, or `files:<directory>` for a
directory under `files/`. A rule covers one dataset, and one dataset has at
most one rule, so there is never a question about which rule won.

| Field | Meaning |
| --- | --- |
| `age_basis` | The column holding the date the retention clock starts from. Use `mtime` for files. |
| `retain` | `90d`, `2w`, `12m`, `7y`. Months and years are calendar months, so 31 January plus one month is 28 February, not 3 March. |
| `grace` | Optional extra days before deletion, for a cooling-off window. |
| `action` | `delete`, `redact` (database only, needs `redact_columns`) or `keep` (an explicit decision to retain). |
| `basis` | The sentence that goes into the ledger. Write the clause, not "policy". |

`protected` means the dataset is never touched and the reason is recorded.
`holds` match records by column value and apply until `until` passes; a hold
with no `until` is open ended. A policy that names a dataset as both protected
and ruled is rejected at load time, as is a hold that expires before it opens.

## How a decision is made

In this order. The first match wins, and every step is recorded:

1. The dataset is protected: keep, reason `protected`.
2. The record matches an active legal hold: keep, reason `hold`, with the hold ID.
3. No rule covers the dataset: keep, and if the dataset holds personal data,
   raise an unmanaged copy finding (`P1` if it holds special personal
   information such as health or biometric data, `P2` otherwise).
4. The rule's `age_basis` column is not in the dataset: keep, reason
   `unverified`, `P2` finding. The policy and the data disagree.
5. The date cannot be read: keep, reason `unverified`, `P2` finding.
6. The date is empty: keep, reason `no-basis`, `P3` finding. The clock has not
   started, which is normal for an open requisition or a live subscription.
7. `now` is before the due date: keep, reason `within-retention`, with the days
   left.
8. Otherwise carry out the rule: delete, or redact the listed columns.

Over-deletion cannot be undone, so every uncertain case keeps the record and
raises a finding instead.

## The ledger

One JSON object per line, appended, never rewritten. A run writes a `run_start`
entry, one entry per decision worth evidencing (delete, redact, hold,
unverified, unmanaged copy), and a `run_end` entry carrying the summary counts,
the findings and the root hash.

```json
{"action":"delete","age_days":642,"applied":true,"basis":"POPIA s14(1): recruitment purpose fulfilled; unsuccessful applicants removed 12 months after the requisition closes","columns":[],"dataset":"db:candidates","detail":null,"digest":"45f52cc7...","due":"2026-03-19T00:00:00Z","event":"decision","hash":"sha256:...","hold_id":null,"key":"CAND-1043","prev":"sha256:...","reason":"rule","rule_id":"R-CANDIDATES","run_id":"run-20261221T225000Z-195c5b61","seq":2,"ts":"2026-12-21T22:50:00Z"}
```

`verify` checks five things:

- every line is valid JSON with the required fields;
- `seq` runs 1, 2, 3 with no gaps;
- each `prev` equals the hash the previous entry's content produces;
- each `hash` equals the hash its own content produces;
- each run's declared counts equal the decisions actually present.

The chain alone cannot stop somebody removing the last few lines, because a
shorter chain is still a valid chain. That is why every run prints its root
hash: write it into a change ticket or an email to the auditor, and
`verify --expect-root` then catches a trimmed tail as well as an edited line.

## Design decisions worth arguing about

**The ledger does not store the personal data it records the deletion of.** A
row digest is computed with the fields classified as personal replaced by
`[MASKED]`, so it proves the shape and timing of what went without becoming a
copy of it. File digests cover the whole file, because a backup's hash is the
point: it matches the copy you think you deleted.

**Redacted values are not hashed.** A SHA-256 of an ID number or a phone number
has so little entropy that the hash is a lookup table. The ledger records which
columns were redacted, not a fingerprint of what they held.

**An empty date is not an error.** A record with no closure date has not
started its retention clock. It is counted and reported (`P3`) but it is not a
data quality problem, and treating it as one would bury the real problems.

**The database is rebuilt after a delete.** A SQLite `DELETE` marks pages free
and leaves the bytes in place. POPIA s14(5) asks for destruction that prevents
reconstruction, so `VACUUM` runs after any database change. The harness checks
that a deleted email address is not in the file afterwards.

**A drifted policy refuses to run.** If the policy names a table that is not in
the store, the run stops with exit code 2 instead of quietly purging the
datasets that do exist under a policy written for a different schema.

**Personal data inside free text is still personal data.** A SQL dump or a log
line is one long string, so whole-value matching never fires on it. The
classifier looks inside long values for email addresses, ID numbers, card
numbers and phone numbers, which is how the demo backup file gets noticed.

## Quality check

Run on 21 December 2026, on Python 3.10.12, from a clean copy of this
repository:

- `python -m unittest discover -s tests` gives **220 tests, all passing**.
- `python -m purgeledger harness` gives **10 of 10 scenarios passing**.
- Every command in this README was run as written, against the demo store, and
  the numbers quoted here come from those runs.

The harness scenarios are: clean purge, legal hold, unmanaged copy, unreadable
date, redaction, vacuum after delete, idempotent second run, tampered ledger,
trimmed ledger, and policy drift. Each one checks the data after the run, not
only what the tool printed.

## Limits

- One store at a time, and one SQLite database per store. It is not a cluster
  tool and it does not talk to a database server.
- File age comes from the modification time. Copy a store between machines and
  those dates change; the demo store is generated with fixed dates for that
  reason.
- Redaction replaces values with `[REDACTED]`. It does not preserve analytics,
  because a reversible token would be pseudonymised personal data, not a
  deletion.
- No key management. The ledger is tamper-evident, not tamper-proof: somebody
  with write access can rewrite the whole chain and recompute every hash. The
  published root is what makes that detectable.
- Holds match on exact column values. There is no query language, on purpose.

## Prior art

The pieces exist separately: `pg_partman` and MongoDB TTL indexes expire rows,
S3 lifecycle rules expire objects, and NIST SP 800-53 SI-12 and AU-11 describe
what retention and record keeping should achieve. What they do not give a small
team is a decision record that names the clause behind each deletion, proves
legal holds were respected, and flags the copies nobody wrote a policy for.
That gap is what this tool fills. None of the above is vendored or wrapped
here; the point of the project is the decision layer, not another cron job.

## Built with AI assistance

I designed this project and built it with AI help. The policy model, the
decision order and the ledger design are the parts I can explain line by line,
and the test suite exists so the claims in this README are checked rather than
asserted. All data in the repository is synthetic: the ID numbers and card
numbers are generated to pass the same checksums as real ones so the classifier
can be tested, and none of them belong to a person.

Part of my #100ProjectsOfCybersecurity series. I hold ISC2 CC.

## License

MIT. See `LICENSE`.
