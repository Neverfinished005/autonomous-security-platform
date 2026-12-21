"""Static HTML view of the evidence pack (Task 050, Phase A5).

Built only from the data `evidence_pack.collect` returns, so its numbers can't differ from the
Markdown. One self-contained file: inline CSS, no JavaScript, no forms or buttons, no network
requests. It shows evidence and offers no action: approval stays on GitHub. Every value is escaped,
and a link appears only if it passes the same check as a Slack link.
"""

from __future__ import annotations

from html import escape
from typing import Any

from autosp.notify import PR_URL
from autosp.report import lock_lines

OUTCOMES = {
    "COMPLETED": "Verified and merged",
    "MERGE_REVIEW": "Verified, awaiting review",
    "ESCALATED": "Escalated to a human",
    "CLOSED_INCONCLUSIVE": "Inconclusive",
    "REJECTED": "Rejected by a human",
    "ROLLED_BACK": "Rolled back",
    "INTERRUPTED": "Interrupted (no result either way)",
}
GATES = ("gate1", "gate2", "gate3")

CSS = """
:root{--bg:#fff;--fg:#1a1d21;--muted:#59626e;--line:#d9dee4;--tile:#f4f6f8;--good:#0b6b3a;
--bad:#a3201c;--warn:#8a5a00;--good-bg:#e4f4ea;--bad-bg:#fbe6e4;--warn-bg:#fbf0d9;--link:#0b57a4}
@media (prefers-color-scheme:dark){:root{--bg:#14171a;--fg:#eceff2;--muted:#a3adb8;--line:#333a42;
--tile:#1e2329;--good:#7fdba6;--bad:#f5a19b;--warn:#f0c674;--good-bg:#17352a;--bad-bg:#44201e;
--warn-bg:#3b2f14;--link:#8ac2ff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:18px/1.5 system-ui,-apple-system,"Segoe UI",
Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:1.9rem;line-height:1.2;margin:0 0 4px}
h2{font-size:1.3rem;margin:40px 0 12px}
.sub{color:var(--muted);margin:0 0 24px}
.banner{padding:14px 18px;border-radius:8px;margin:0 0 20px;font-weight:600}
.banner.bad{background:var(--bad-bg);color:var(--bad)}
.banner.info{background:var(--warn-bg);color:var(--warn)}
.tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.tile{background:var(--tile);border-radius:8px;padding:16px 18px}
.tile b{display:block;font-size:2.4rem;line-height:1.1;font-variant-numeric:tabular-nums}
.tile span{color:var(--muted);font-size:.9rem}
table{width:100%;border-collapse:collapse;font-size:.92rem}
th{text-align:left;color:var(--muted);font-weight:600;border-bottom:2px solid var(--line);
padding:8px 10px 8px 0}
td{border-bottom:1px solid var(--line);padding:10px 10px 10px 0;vertical-align:top;
overflow-wrap:anywhere}
code{font:.88em ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
a{color:var(--link)}
.chip{display:inline-block;padding:1px 8px;border-radius:999px;font-size:.8rem;margin:0 4px 4px 0;
white-space:nowrap}
.pass{background:var(--good-bg);color:var(--good)}
.fail{background:var(--bad-bg);color:var(--bad)}
.other{background:var(--warn-bg);color:var(--warn)}
.note{color:var(--muted);font-size:.85rem}
ul{padding-left:20px}
details{margin-top:8px}
summary{cursor:pointer;color:var(--muted)}
@media (max-width:760px){
body{font-size:16px}
main{padding:20px 16px 48px}
.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}
.tile b{font-size:1.9rem}
table,tbody,tr,td{display:block;width:100%}
thead{display:none}
tr{border:1px solid var(--line);border-radius:8px;padding:8px 12px;margin-bottom:12px}
td{border:0;padding:4px 0}
td[data-label]::before{content:attr(data-label) ": ";color:var(--muted)}
}
@media print{body{font-size:12pt}main{max-width:none;padding:0}.tile{border:1px solid #999}
a{color:inherit}}
"""


def _e(value: Any) -> str:
    return escape(str(value), quote=True)


def _link(url: Any) -> str:
    if not url:
        return "-"
    if PR_URL.fullmatch(str(url)):
        number = str(url).rsplit("/", 1)[-1]
        return f'<a href="{_e(url)}">PR #{_e(number)}</a>'
    return '<span class="note">link left out</span>'


def _gates(row: dict[str, Any]) -> str:
    gates = row.get("gates") or {}
    if not gates:
        note = row.get("record_note")
        return f'<span class="note">{_e(note)}</span>' if note else '<span class="note">-</span>'
    chips = []
    for gate in GATES:
        status = str(gates.get(gate, "-"))
        kind = {"pass": "pass", "fail": "fail"}.get(status, "other")
        chips.append(
            f'<span class="chip {kind}">{_e(gate.replace("gate", "Gate "))} {_e(status)}</span>'
        )
    if row.get("record_source") == "report-file":
        chips.append('<span class="note">from a report file, not hash-chained</span>')
    return "".join(chips)


def _cost(row: dict[str, Any]) -> str:
    cost = row.get("cost") or {}
    if cost.get("dev_model"):
        return '<span class="note">not priced (dev model)</span>'
    if not cost or cost.get("unpriced"):
        return '<span class="note">not closed or not priced</span>'
    return f"${float(cost['usd']):.4f}"


def _rows(data: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(
        [
            *data["fixes_verified"],
            *data["verified_awaiting_review"],
            *data["rolled_back"],
            *data["not_fixed"],
            *data["interrupted"],
            *data["in_progress"],
        ],
        key=lambda r: (str(r["assessment_id"]), str(r["location"])),
    )


def _finding_rows(data: dict[str, Any]) -> str:
    out = []
    for r in _rows(data):
        outcome = OUTCOMES.get(str(r["state"]), f"In progress ({r['state']})")
        group = f'<div class="note">group {_e(r["group"])}</div>' if r.get("group") else ""
        reason = r.get("reason") if r["state"] == "INTERRUPTED" else None
        why = f'<div class="note">{_e(reason)}</div>' if reason else ""
        out.append(
            "<tr>"
            f'<td data-label="Class">{_e(r["class"])}</td>'
            f'<td data-label="Location"><code>{_e(r["location"])}</code>{group}</td>'
            f'<td data-label="Outcome">{_e(outcome)}{why}</td>'
            f'<td data-label="Gates">{_gates(r)}</td>'
            f'<td data-label="PR">{_link(r.get("pr_url"))}</td>'
            f'<td data-label="Time">{_e(r.get("measured") or "-")}</td>'
            f'<td data-label="Cost">{_cost(r)}</td>'
            "</tr>"
        )
    return "".join(out)


def _rollbacks(data: dict[str, Any]) -> str:
    rows = data["rolled_back"]
    if not rows:
        return ""
    body = "".join(
        "<tr>"
        f'<td data-label="Location"><code>{_e(r["location"])}</code></td>'
        f'<td data-label="Reason">{_e(r["reason"] or "not recorded")}</td>'
        f'<td data-label="Revert">{_link(r.get("revert_url"))}</td>'
        f'<td data-label="Merged by">{_e(r["merged_by"] or "not recorded")}</td>'
        f'<td data-label="When">{_e(r.get("rolled_back_at") or "not recorded")}</td>'
        "</tr>"
        for r in rows
    )
    return (
        "<h2>Rolled back</h2><table><thead><tr><th>Location</th><th>Reason</th><th>Revert</th>"
        f"<th>Merged by</th><th>When (UTC)</th></tr></thead><tbody>{body}</tbody></table>"
    )


def _lock_upgrades(data: dict[str, Any]) -> str:
    """D-052: every package a lock upgrade changed, as in the markdown pack."""
    fixes = [*data["fixes_verified"], *data["verified_awaiting_review"]]
    items = "".join(
        f"<li>{_e(r['finding_id'])}<ul>"
        + "".join(f"<li>{_e(line.strip().removeprefix('- '))}</li>" for line in lines)
        + "</ul></li>"
        for r in fixes
        if (lines := lock_lines(r.get("upgrade")))
    )
    return f"<h2>Lock upgrades</h2><ul>{items}</ul>" if items else ""


def render_html(data: dict[str, Any]) -> str:
    s = data["summary"]
    integrity = data["integrity"]
    banners = []
    if not integrity["chain_ok"]:
        banners.append(
            '<div class="banner bad">AUDIT CHAIN BROKEN at seq '
            f"{_e(integrity['broken_at_seq'])}: {_e(integrity['reason'])}. "
            "Do not rely on this pack.</div>"
        )
    if data["filter"]:
        names = ", ".join(data["filter"])
        banners.append(
            f'<div class="banner info">Filtered to: {_e(names)}. '
            "This is not the whole tenant.</div>"
        )
    if s["dev_model"]:
        banners.append(
            '<div class="banner info">Dev model: free-tier runs on test targets. Not pricing data, '
            "and not a statement of production quality.</div>"
        )
    tiles = "".join(
        f'<div class="tile"><b>{_e(n)}</b><span>{_e(label)}</span></div>'
        for n, label in (
            (s["findings_in"], "Findings in"),
            (s["prs_opened"], "PRs opened"),
            (s["verified_merged"], "Verified and merged"),
            (s["awaiting_review"], "Verified, awaiting review"),
        )
    )
    outcomes = "".join(f"<li>{_e(label)}: {_e(n)}</li>" for label, n in s["outcomes"])
    times = "".join(f"<li>{_e(x)}</li>" for x in s["time"])
    limits = "".join(f"<li>{_e(x)}</li>" for x in data["limitations"])
    head = _e(integrity["chain_head_sha256"])
    chain = "verified" if integrity["chain_ok"] else "BROKEN"
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>autosp evidence pack</title><style>{CSS}</style></head><body><main>"
        f"{''.join(banners)}"
        "<h1>autosp evidence pack</h1>"
        '<p class="sub">Supports evidence for a security review. It is not a compliance '
        "attestation or a guarantee.</p>"
        f'<div class="tiles">{tiles}</div>'
        f"<h2>Outcomes</h2><ul>{outcomes}</ul>"
        f"<h2>Time</h2><ul>{times}</ul>"
        f"<h2>Cost</h2><p>{_e(s['cost'])}</p>"
        "<h2>Findings</h2><table><thead><tr><th>Class</th><th>Location</th><th>Outcome</th>"
        "<th>Gates</th><th>PR</th><th>Time</th><th>Cost</th></tr></thead>"
        f"<tbody>{_finding_rows(data)}</tbody></table>"
        f"{_rollbacks(data)}"
        f"{_lock_upgrades(data)}"
        f"<h2>Audit chain</h2><p>{_e(chain)}: {_e(integrity['chain_rows'])} rows, whole tenant.</p>"
        f'<p class="note">Head <code>{head}</code></p>'
        f"<h2>Limitations</h2><ul>{limits}</ul>"
        f'<p class="note">Generated {_e(data["generated_at"])}. Approval and merging happen on '
        "GitHub, never here.</p>"
        "</main></body></html>\n"
    )
