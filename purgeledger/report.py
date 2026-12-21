"""Text, JSON and HTML output.

The HTML page is built from the ledger, not from the plan, so the report a
regulator reads is a rendering of the same evidence that was chained and
signed off at run time. It carries the root hash and the chain status.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .engine import TOOL_VERSION

ACTION_ORDER = {"delete": 0, "redact": 1, "keep": 2}


def _table(rows, headers):
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))
    lines = []
    header = "  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(headers))
    lines.append(header.rstrip())
    lines.append("  ".join("-" * width for width in widths))
    for row in rows:
        lines.append(
            "  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)).rstrip()
        )
    return "\n".join(lines)


def _short(digest, length=12):
    if not digest:
        return "-"
    cleaned = digest.replace("sha256:", "")
    return cleaned[:length]


def summary_line(counts):
    kept = counts["keep"]
    detail = []
    if counts["keep_hold"]:
        detail.append(f"{counts['keep_hold']} on legal hold")
    if counts["keep_protected"]:
        detail.append(f"{counts['keep_protected']} preserved by policy")
    if counts["keep_within"]:
        detail.append(f"{counts['keep_within']} within retention")
    if counts["keep_unmanaged"]:
        detail.append(f"{counts['keep_unmanaged']} unmanaged")
    if counts["keep_already_redacted"]:
        detail.append(f"{counts['keep_already_redacted']} already redacted")
    if counts["unverified"]:
        detail.append(f"{counts['unverified']} unverified")
    if counts["orphan"]:
        detail.append(f"{counts['orphan']} unmanaged cop{'y' if counts['orphan'] == 1 else 'ies'}")
    if counts.get("keep_no_basis"):
        detail.append(f"{counts['keep_no_basis']} with no age basis")
    tail = f" ({', '.join(detail)})" if detail else ""
    return (
        f"{counts['scanned']} records scanned: {counts['delete']} to delete, "
        f"{counts['redact']} to redact, {kept} kept{tail}"
    )


def render_plan_text(plan, store_root, title="retention plan"):
    lines = []
    lines.append(f"PurgeLedger {TOOL_VERSION} - {title}")
    lines.append(f"store    : {store_root}")
    lines.append(
        f"policy   : {plan.policy.policy_id} v{plan.policy.version} "
        f"({plan.policy.jurisdiction}) sha256:{_short(plan.policy.sha256, 16)}"
    )
    lines.append(f"clock    : {plan.now.strftime('%Y-%m-%dT%H:%M:%SZ')}")
    lines.append(f"inventory: sha256:{_short(plan.inventory_digest, 16)}")
    lines.append("")

    by_dataset = {}
    for decision in plan.decisions:
        if decision.key == "*":
            continue
        bucket = by_dataset.setdefault(
            decision.dataset, {"delete": 0, "redact": 0, "keep": 0, "total": 0}
        )
        bucket["total"] += 1
        bucket[decision.action] = bucket.get(decision.action, 0) + 1

    rows = []
    kinds = {dataset.name: dataset.kind for dataset in plan.datasets}
    sizes = {dataset.name: dataset.records for dataset in plan.datasets}
    for name in sorted(sizes):
        bucket = by_dataset.get(name, {"delete": 0, "redact": 0, "keep": 0})
        rows.append(
            [
                name,
                kinds.get(name, "?"),
                sizes.get(name, 0),
                bucket["delete"],
                bucket["redact"],
                bucket["keep"],
            ]
        )
    lines.append(_table(rows, ["DATASET", "KIND", "RECORDS", "DELETE", "REDACT", "KEEP"]))
    lines.append("")

    if plan.findings:
        lines.append("FINDINGS")
        finding_rows = [
            [finding.severity, finding.code, finding.dataset, finding.message]
            for finding in sorted(
                plan.findings, key=lambda item: (item.severity, item.dataset)
            )
        ]
        lines.append(_table(finding_rows, ["SEV", "CODE", "DATASET", "MESSAGE"]))
        lines.append("")
    else:
        lines.append("FINDINGS")
        lines.append("none")
        lines.append("")

    counts = plan.counts()
    lines.append("SUMMARY")
    lines.append(summary_line(counts))
    return "\n".join(lines)


def render_scan_text(plan, store_root):
    lines = []
    lines.append(f"PurgeLedger {TOOL_VERSION} - data inventory")
    lines.append(f"store    : {store_root}")
    lines.append(
        f"policy   : {plan.policy.policy_id} v{plan.policy.version} "
        f"({plan.policy.jurisdiction})"
    )
    lines.append(f"clock    : {plan.now.strftime('%Y-%m-%dT%H:%M:%SZ')}")
    lines.append("")

    rows = []
    for dataset in sorted(plan.datasets, key=lambda item: item.name):
        profile = plan.profiles.get(dataset.name)
        covered = plan.policy.rule_for(dataset.name)
        protected = plan.policy.protected_for(dataset.name)
        if covered:
            coverage = f"rule {covered.id}"
        elif protected:
            coverage = "protected"
        else:
            coverage = "NONE"
        rows.append(
            [
                dataset.name,
                dataset.kind,
                dataset.records,
                len(profile.pii_columns) if profile else 0,
                ", ".join(sorted(profile.categories)) if profile else "",
                coverage,
            ]
        )
    lines.append(
        _table(rows, ["DATASET", "KIND", "RECORDS", "PII COLS", "CATEGORIES", "COVERAGE"])
    )
    lines.append("")
    if plan.findings:
        lines.append("FINDINGS")
        lines.append(
            _table(
                [
                    [f.severity, f.code, f.dataset, f.message]
                    for f in sorted(plan.findings, key=lambda i: (i.severity, i.dataset))
                ],
                ["SEV", "CODE", "DATASET", "MESSAGE"],
            )
        )
    else:
        lines.append("FINDINGS")
        lines.append("none")
    return "\n".join(lines)


def render_plan_json(plan):
    return json.dumps(plan.as_dict(), indent=2, sort_keys=False)


_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
       color: #16181d; background: #f4f5f7; }
header { background: #101521; color: #f7f8fa; padding: 28px 36px 24px; }
header h1 { margin: 0 0 4px; font-size: 22px; letter-spacing: .2px; }
header p { margin: 0; color: #a9b2c3; font-size: 13px; }
main { padding: 24px 36px 48px; max-width: 1180px; }
.cards { display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 22px; }
.card { background: #fff; border: 1px solid #e2e5ea; border-radius: 8px; padding: 14px 18px;
        min-width: 132px; }
.card .n { font-size: 26px; font-weight: 650; line-height: 1.1; }
.card .l { font-size: 12px; color: #5c6573; text-transform: uppercase; letter-spacing: .6px; }
.card.del .n { color: #b3261e; }
.card.red .n { color: #8a5a00; }
.card.keep .n { color: #1b5e20; }
.card.warn .n { color: #7a4bd0; }
h2 { font-size: 15px; margin: 26px 0 10px; letter-spacing: .2px; }
table { width: 100%; border-collapse: collapse; background: #fff; font-size: 12.5px;
        border: 1px solid #e2e5ea; border-radius: 8px; overflow: hidden; }
th { text-align: left; background: #eef0f4; font-weight: 600; padding: 8px 10px;
     font-size: 11px; text-transform: uppercase; letter-spacing: .5px; color: #3d4653; }
td { padding: 8px 10px; border-top: 1px solid #eceef2; vertical-align: top; }
code { font-family: "SF Mono", Menlo, Consolas, monospace; font-size: 11.5px; }
.pill { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 11px;
        font-weight: 600; }
.p1 { background: #fde7e6; color: #b3261e; }
.p2 { background: #fff3d6; color: #7a5200; }
.p3 { background: #e8eaef; color: #414a5a; }
.ok { background: #e3f3e4; color: #1b5e20; }
.bad { background: #fde7e6; color: #b3261e; }
footer { padding: 18px 36px 40px; color: #5c6573; font-size: 11.5px; }
"""


def _esc(value):
    return html.escape("" if value is None else str(value))


def render_html(entries, verify_result, title="Retention purge evidence", run_id=None):
    runs = verify_result.runs or {}
    chosen = run_id or (list(runs)[-1] if runs else None)
    latest = runs.get(chosen) if chosen else None
    counts = (latest or {}).get("counts") or {}

    def _in_run(entry):
        return chosen is None or entry.get("run_id") == chosen

    start = next(
        (e for e in entries if e.get("event") == "run_start" and _in_run(e)), {}
    )
    decisions = [
        e for e in entries if e.get("event") == "decision" and _in_run(e)
    ]
    decisions.sort(key=lambda e: (ACTION_ORDER.get(e.get("action"), 9), e.get("dataset", ""), e.get("key", "")))
    orphans = [e for e in decisions if e.get("reason") == "orphan"]
    holds = [e for e in decisions if e.get("reason") == "hold"]
    unverified = [e for e in decisions if e.get("reason") == "unverified"]

    chain_class = "ok" if verify_result.ok else "bad"
    chain_text = "chain intact" if verify_result.ok else "chain broken"

    parts = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en"><head><meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append(f"<title>{_esc(title)}</title><style>{_CSS}</style></head><body>")
    parts.append("<header>")
    parts.append(f"<h1>{_esc(title)}</h1>")
    parts.append(
        f"<p>Policy {_esc(start.get('policy_id'))} v{_esc(start.get('policy_version'))} "
        f"&middot; {_esc(start.get('jurisdiction'))} &middot; run {_esc(start.get('run_id'))} "
        f"&middot; clock {_esc(start.get('ts'))}</p>"
    )
    parts.append("</header><main>")

    parts.append('<div class="cards">')
    for label, value, css in (
        ("deleted", counts.get("delete", 0), "del"),
        ("redacted", counts.get("redact", 0), "red"),
        ("on legal hold", counts.get("keep_hold", 0), "keep"),
        ("unverified", counts.get("unverified", 0), "warn"),
        ("unmanaged copies", counts.get("orphan", 0), "warn"),
        ("scanned", counts.get("scanned", 0), ""),
    ):
        parts.append(
            f'<div class="card {css}"><div class="n">{_esc(value)}</div>'
            f'<div class="l">{_esc(label)}</div></div>'
        )
    parts.append("</div>")

    parts.append("<h2>Evidence chain</h2>")
    parts.append("<table><tbody>")
    parts.append(
        f'<tr><th style="width:220px">chain status</th><td>'
        f'<span class="pill {chain_class}">{_esc(chain_text)}</span> '
        f'{len(entries)} entries, {len(runs)} run(s)</td></tr>'
    )
    parts.append(
        f'<tr><th>root hash</th><td><code>{_esc(verify_result.root)}</code></td></tr>'
    )
    parts.append(
        f'<tr><th>policy sha256</th><td><code>{_esc(start.get("policy_sha256"))}</code></td></tr>'
    )
    parts.append(
        f'<tr><th>inventory digest</th><td><code>{_esc(start.get("inventory_digest"))}</code></td></tr>'
    )
    parts.append(
        f'<tr><th>store</th><td><code>{_esc(start.get("store_root"))}</code></td></tr>'
    )
    ends = [e for e in entries if e.get("event") == "run_end" and _in_run(e)]
    last_end = ends[-1] if ends else {}
    if last_end.get("dry_run"):
        vacuum_note = "not applicable (dry run)"
    else:
        vacuum_note = "yes" if last_end.get("vacuumed") else "no"
    parts.append(f"<tr><th>database rebuilt after delete</th><td>{_esc(vacuum_note)}</td></tr>")
    parts.append("</tbody></table>")

    if runs:
        parts.append("<h2>Runs in this ledger</h2>")
        parts.append(
            "<table><thead><tr><th>run</th><th>clock</th><th>policy</th>"
            "<th>dry run</th><th>decisions</th><th>root</th></tr></thead><tbody>"
        )
        for run_key, run in runs.items():
            marker = (
                ' <span class="pill p3">shown here</span>' if run_key == chosen else ""
            )
            parts.append("<tr>")
            parts.append(f'<td><code>{_esc(run_key)}</code>{marker}</td>')
            parts.append(f'<td>{_esc(run.get("started_at"))}</td>')
            parts.append(f'<td>{_esc(run.get("policy_id"))}</td>')
            parts.append(f'<td>{"yes" if run.get("dry_run") else "no"}</td>')
            parts.append(f'<td>{_esc(run.get("decisions"))}</td>')
            parts.append(f'<td><code>{_esc(_short(run.get("root"), 16))}</code></td>')
            parts.append("</tr>")
        parts.append("</tbody></table>")

    if not verify_result.ok:
        parts.append("<h2>Chain errors</h2><table><tbody>")
        for error in verify_result.errors:
            parts.append(
                f'<tr><th>{_esc(error.get("code"))}</th><td>'
                f'<span class="pill p1">entry {_esc(error.get("seq"))}</span> '
                f'{_esc(error.get("message"))}</td></tr>'
            )
        parts.append("</tbody></table>")

    if orphans:
        parts.append("<h2>Unmanaged copies of personal data</h2><table><tbody>")
        for entry in orphans:
            parts.append(
                f'<tr><th>{_esc(entry.get("dataset"))}</th><td>{_esc(entry.get("detail"))}</td></tr>'
            )
        parts.append("</tbody></table>")

    parts.append("<h2>Decisions</h2>")
    parts.append("<table><thead><tr>")
    for column in ("action", "dataset", "record", "rule", "age", "due", "basis", "digest"):
        parts.append(f"<th>{_esc(column)}</th>")
    parts.append("</tr></thead><tbody>")
    for entry in decisions:
        action = entry.get("action")
        css = {"delete": "p1", "redact": "p2"}.get(action, "p3")
        parts.append("<tr>")
        parts.append(f'<td><span class="pill {css}">{_esc(action)}</span></td>')
        parts.append(f'<td><code>{_esc(entry.get("dataset"))}</code></td>')
        parts.append(f'<td><code>{_esc(entry.get("key"))}</code></td>')
        parts.append(f'<td>{_esc(entry.get("rule_id") or "-")}</td>')
        age = entry.get("age_days")
        parts.append(f'<td>{_esc("-" if age is None else f"{age}d")}</td>')
        parts.append(f'<td>{_esc(entry.get("due") or "-")}</td>')
        parts.append(f'<td>{_esc(entry.get("basis") or entry.get("detail") or "-")}</td>')
        parts.append(f'<td><code>{_esc(_short(entry.get("digest"), 16))}</code></td>')
        parts.append("</tr>")
    parts.append("</tbody></table>")

    if holds:
        parts.append("<h2>Records preserved by legal hold</h2><table><tbody>")
        for entry in holds:
            parts.append(
                f'<tr><th>{_esc(entry.get("dataset"))} / {_esc(entry.get("key"))}</th>'
                f'<td>{_esc(entry.get("hold_id"))} &middot; {_esc(entry.get("basis"))}</td></tr>'
            )
        parts.append("</tbody></table>")

    if unverified:
        parts.append("<h2>Records that could not be verified</h2><table><tbody>")
        for entry in unverified:
            parts.append(
                f'<tr><th>{_esc(entry.get("dataset"))} / {_esc(entry.get("key"))}</th>'
                f'<td>{_esc(entry.get("detail"))}</td></tr>'
            )
        parts.append("</tbody></table>")

    parts.append("</main><footer>")
    parts.append(
        f"Generated by PurgeLedger {TOOL_VERSION} on "
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} from the ledger "
        "shown above. Verify it with <code>purgeledger verify --expect-root &lt;root&gt;</code>."
    )
    parts.append("</footer></body></html>")
    return "\n".join(parts)
