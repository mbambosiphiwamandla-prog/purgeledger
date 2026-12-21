# Policy reference

A policy is one JSON file. It answers three questions: what may be deleted,
what must be kept, and what must be kept right now because of a legal hold.

Everything the policy does not name is left alone. That is deliberate: silence
is not permission.

## Top level

| Field | Required | Meaning |
| --- | --- | --- |
| `policy_id` | yes | Stable identifier. Goes into every ledger entry for the run. |
| `version` | no | Your version string. Bump it when the meaning changes. |
| `jurisdiction` | no | `ZA-POPIA`, `EU-GDPR`, `CA-PIPA-AB`, or your own label. |
| `owner` | no | Who signs off on this policy. |
| `rules` | yes (may be empty) | One entry per dataset that may change. |
| `protected` | no | Datasets that must be preserved. |
| `holds` | no | Legal holds that override retention. |

## A rule

```json
{
  "id": "R-CARDS",
  "dataset": "db:payment_cards",
  "age_basis": "account_closed_at",
  "retain": "0d",
  "action": "redact",
  "redact_columns": ["pan", "cvv", "cardholder_name"],
  "basis": "PCI DSS v4.0 3.2.1: no PAN retained after the account closes",
  "grace": "0d"
}
```

| Field | Required | Notes |
| --- | --- | --- |
| `id` | yes | Unique. Appears in the ledger. |
| `dataset` | yes | `db:<table>` or `files:<directory relative to files/>`. |
| `age_basis` | yes | A column name, or `mtime` for a file dataset. |
| `retain` | yes | `d`, `w`, `m` or `y`. `m` and `y` are calendar units. |
| `action` | yes | `delete`, `redact` or `keep`. |
| `basis` | yes | The clause or reason. This is what an auditor reads. |
| `redact_columns` | for `redact` | Database datasets only. |
| `grace` | no | Extra time before the record is due. |

One rule per dataset, and a dataset may not be both ruled and protected. Both
are rejected when the policy loads, so a contradiction can never reach a run.

### Choosing `age_basis`

Use the date that starts the clock, not the date the record was created unless
those are the same thing:

- a job applicant: `closed_at`, the day the requisition closed
- a former employee: `end_date`, the last day of employment
- a payment card: `account_closed_at`
- a mailing list: `withdrawn_at`
- a file export: `mtime`

If a record has no value in that column, the clock has not started and the
record is kept with a `P3` note. If the column does not exist, or the value is
not a date, the record is kept with a `P2` finding, because the policy and the
data disagree and a person needs to look.

### Writing the `basis` line

Write the clause and the reason, in one sentence. Not "policy" and not "GDPR".
The line ends up in a report somebody may have to defend:

- `POPIA s14(1): recruitment purpose fulfilled; unsuccessful applicants removed 12 months after the requisition closes`
- `Employment Equity Act s10: personnel records kept 5 years after the person leaves`
- `PCI DSS v4.0 3.2.1: no PAN retained after the account closes`

## Protected datasets

```json
{ "dataset": "db:audit_log", "basis": "Companies Act 71 of 2008 s24: records kept for 7 years", "retain": "7y" }
```

Nothing in a protected dataset is ever changed. The `retain` field is
documentation for the reader; the tool does not act on it.

## Holds

```json
{
  "id": "H-2026-014",
  "dataset": "db:candidates",
  "selector": { "candidate_id": "CAND-1042" },
  "reason": "Litigation hold: Mokoena v Demo (Pty) Ltd, case 2026/44112",
  "opened": "2026-11-02",
  "until": "2027-11-02"
}
```

A hold matches records whose columns equal the selector values exactly. It
applies while `until` has not passed; leave `until` out for an open ended hold.
An expired hold is reported (`P2`) because its records are now over-retained
and nobody is protecting them any more.

Holds are the reason the tool exists in the shape it does. A deletion tool that
cannot see a litigation hold is a liability, so a hold beats every rule and the
ledger records the hold ID next to the record that was kept.

## Validating a policy without touching data

```bash
python -m purgeledger scan --store samples/store --policy my-policy.json
```

`scan` loads the policy, classifies the store and shows the coverage. A policy
that fails validation exits with code 2 and prints the exact field at fault,
for example:

```
error: rules[2]: action 'redact' needs redact_columns
```
