# Ledger format

The ledger is a JSON Lines file: one JSON object per line, appended, never
rewritten. Keep one ledger per store and let it grow; the chain continues
across runs, which is what makes a sequence of runs one piece of evidence
instead of a pile of files.

## Entry types

### `run_start`

Written first. Records what was run, against what, and with which clock.

| Field | Meaning |
| --- | --- |
| `run_id` | `run-<clock>-<8 hex>`, or whatever you passed to `--run-id` in code |
| `ts` | The clock the decisions were made against |
| `tool`, `version` | `purgeledger` and its version |
| `policy_id`, `policy_version`, `policy_sha256` | The policy, and the exact bytes of it |
| `jurisdiction` | From the policy |
| `store_root` | Where the store was |
| `inventory_digest` | A digest over every dataset and record key the run saw |
| `dry_run` | Whether anything was allowed to change |

### `decision`

Written for each decision worth evidencing: every delete and redact, and every
record kept because of a hold, an unreadable date, or an unmanaged copy.
Records kept inside their retention period are counted in the summary rather
than listed one by one, which keeps the ledger readable at scale.

| Field | Meaning |
| --- | --- |
| `action` | `delete`, `redact` or `keep` |
| `reason` | `rule`, `hold`, `unverified`, `orphan` |
| `dataset`, `key` | What the decision was about |
| `rule_id`, `basis` | The policy clause behind it |
| `age_days`, `due` | How old the record was, and when it became due |
| `digest` | Content digest, with personal fields masked |
| `columns` | For a redaction, which columns were replaced |
| `hold_id` | For a held record, which hold protected it |
| `applied` | Whether the change was carried out in this run |

### `run_end`

Written last. Carries `counts`, `applied`, `vacuumed`, `errors` and the
`findings` raised during the run. The verifier reconciles the counts against
the decision entries, so a summary that has been edited or a decision that has
been removed is caught twice.

## Hashing

Each entry hashes `json.dumps(entry_without_hash, sort_keys=True,
separators=(",", ":"))` with SHA-256, and stores the result as `sha256:<hex>`.
The `prev` field holds the previous entry's hash, and the first entry in a
ledger points at `sha256:` followed by 64 zeros.

Because the hash covers the previous hash, editing line 5 changes line 5's hash
and breaks line 6's link. Recomputing every hash from that point onward is
possible for somebody with write access, which is why the root is published
separately.

## Verifying

```bash
python -m purgeledger verify --ledger out/ledger.jsonl
python -m purgeledger verify --ledger out/ledger.jsonl --expect-root sha256:9b1f...
```

Checks, in order:

1. the file exists and every line parses as a JSON object;
2. `seq` runs 1, 2, 3 with no gaps and no repeats;
3. each `prev` equals the hash the previous entry's content produces;
4. each `hash` equals the hash its own content produces;
5. each run has one start and one end, and its declared counts equal the
   decisions present;
6. if `--expect-root` was given, the final hash equals it.

An edited line produces `hash-mismatch` at that line and `broken-link` at the
next. A removed line produces `sequence-gap` and `broken-link`. An edited
summary produces `summary-count-mismatch`. A trimmed tail produces
`run-without-end` if it cuts into a run, and `root-mismatch` if the published
root is checked.

## Publishing the root

The root is the last line's `hash`, printed by `purge` and by `verify`. Put it
somewhere the person who runs the tool does not control:

- the change ticket that authorised the purge;
- an email to the information officer or the auditor;
- a line in the incident or project log.

The harness scenario `truncated_ledger` demonstrates the point: a ledger cut
back to a clean earlier run still verifies on its own, and only the published
root shows that a run is missing.

## If verification fails

Do not delete the ledger, and do not "fix" the line. Copy it, record who
verified it and when, and treat every decision after the break as unproven.
That is what the finding is for.
