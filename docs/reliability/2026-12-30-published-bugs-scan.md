# How many published bugs does autosp's own scanner find? (2026-12-30)

No model, no cost. Source: GitHub's reviewed advisories. Found = the right class reported on the lines
the author's fix changed (3 lines of tolerance). This measures autosp's own rules (`--scan`); findings
from a customer's scanner (Semgrep, CodeQL, Snyk) don't depend on it.

| Set | Before | After changing the rules for it |
|---|---|---|
| 5 bugs in 4 apps, chosen by hand (code-review-mcp-server, nodejs-whisper, mcp-ssh-manager twice, mem0) | 1 of 5, and 1 more with the wrong class | 5 of 5 |
| **10 unseen bugs**, the newest that fit a fixed rule, frozen before the scan | **0 of 10** | not counted: one rule was changed for one of them |

Only the bold number says anything about apps we haven't seen, and ten is a small sample.

## The ten
| Advisory | App | Why it was missed |
|---|---|---|
| GHSA-6x95-wq6m-qwpf | pygeoapi | should be found: a filter built from input, in GDAL's `SetAttributeFilter` |
| GHSA-96p7-33vc-xgf2 | Agenta | should be found: SQLAlchemy's `text(f"...")`. Rule added afterwards (D-209) |
| GHSA-m9x7-h9px-p447 | CircleCI MCP server | should be found: a shell command inside a generated CI file |
| GHSA-hfjj-rfm5-6x53, GHSA-f763-mv98-7rv9, GHSA-w3gc-668g-rf8f | Cube, mysql2, cross-spawn | wrong escaping inside a driver or library |
| GHSA-c7wh-8726-4mmj | Django | inside the framework's own SQL builder |
| GHSA-c4hm-4h84-2cf3, GHSA-8hwc-9vw4-p6q9 | ruflo, Hermes Agent | a missing permission check |
| GHSA-56qh-7rgp-wfgr | mcp-shell-server | an allowlist with a hole |

So 0 of the 3 that these rules could find, and 7 that no rule of this kind can.

## What follows
- autosp's own scanner is a narrow helper, not a selling point. Findings should come from the
  customer's scanner first.
- The next measurement needs a new unseen set. None of these fifteen may be used again as one.
- Limits: only the changed files of each unseen app were scanned; false alarms weren't counted there.
