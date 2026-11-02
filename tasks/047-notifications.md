# Task 047: notifications, Slack adapter (Phase A2)

Status: DONE (2026-11-01). Live test on the dev tenant, all six events sent and accepted by Slack:
merged (#8, real), inconclusive and escalated (real pipeline, scripted models, testapps), revert
opened (#9, real), rolled back (#9 merged by the founder), PR opened (#10, real free-tier run,
first attempt). The founder confirmed all six arrived and read well: no paths, no actions, links work.
The dev tenant now has `notifications = "slack"`; every other tenant stays off.
Approved with: one
message per PR with the count; no path:line; revert opened and rolled back included; env var per
tenant, no migration (revisit encrypted storage before a second real tenant).
As built: refs must be a generated group or job id, not just any safe-looking string.
Window: Phase A (docs/BLUEPRINT_V2.md), freeze lifted for Phase A only. Depends on: 012, 013, 019,
045, 046. WhatsApp: the interface allows it; the adapter is not built.

Known limit (accepted by the founder, 2026-11-01): the link check allows only
`https://github.com/` PR URLs, so a GitHub Enterprise PR link is left out of the message, and the
message says so.

## What I need from you to test Slack
1. A Slack workspace you control (a free one is fine).
2. A test channel, e.g. `#autosp-test`.
3. A Slack app at api.slack.com/apps with **Incoming Webhooks** turned on and a webhook added for
   that channel.
4. The webhook URL in `.env` as `AUTOSP_SLACK_WEBHOOK_URL`. It's a secret: please don't paste it in
   chat. Tell me once it's there.

## Goal
Tell a team when something needs their attention, with a short summary and a link. Approval stays on
GitHub: **a message never carries an approve or merge action.**

## Events
PR opened (fix or group), escalated, closed inconclusive, completed (merged). Rollback events are
decision 3.

## What a message contains
Built only from fixed templates in code: event, class, finding count, job or group id, final state,
and the GitHub PR link.

Never included: code, diffs, file contents, payloads, RED tests, scanner titles or messages (they are
untrusted text and can carry payloads), notes, tokens. Any value placed in a template is checked
against a strict pattern (ids, class names, a `https://github.com/` URL); a value that fails is left
out, and the message says so.

## Design
- `notify.py`: a `Notification` (event, class, count, ids, PR url) and a `Notifier` interface with one
  method, `send(notification)`. `SlackNotifier` is the only adapter. A later `WhatsAppNotifier` adds
  an adapter without touching the pipeline.
- Slack delivery uses the standard library, with a 5-second timeout and one retry, and only POSTs to
  `https://hooks.slack.com/services/...`. Any other URL is refused, and redirects are not followed.
- **Failures never block the pipeline.** Each attempt is audited as `notification.sent` or
  `notification.failed` (event, job, HTTP status only). The webhook URL never appears in logs or the
  audit log.
- Notifications are sent after the state is saved, so a failed send can't change an outcome.

## Policy (per-tenant opt-in)
In `config/tenant_policies.toml`: `notifications = "off"` (default) or `"slack"`, and
`slack_webhook_env = "AUTOSP_SLACK_WEBHOOK_URL"`, which names the environment variable holding the
URL. The file never holds the URL itself. `"slack"` with the variable missing records a
`notification.failed` and carries on. `autosp doctor` reports whether it's configured, never the
value.

## Decisions needed from you
1. **Grouped findings.** (a) Recommended: one message per PR, stating the finding count. (b) One
   message per finding.
2. **File and line in the message.** (a) Recommended: leave them out; class, count and PR link are
   enough, and the PR has the rest. A Slack channel can be wider than the repo's readers. (b) Include
   `path:line`.
3. **Rollback events.** (a) Recommended: include "revert PR opened" and "rolled back"; a team would
   want to know the code is vulnerable again. (b) Stick to the blueprint's four events.
4. **Where the URL lives.** (a) Recommended: an environment variable named per tenant (no migration
   for now). (b) An encrypted per-tenant database column, which needs a migration and a key.

## Tests
- Each event produces the expected message; a test sends a planted secret, payload, code line and
  scanner title through every field and asserts none reach the outgoing body.
- A non-Slack URL, an `http://` URL and a redirect are all refused.
- Timeout, HTTP 500 and connection failure: the job's outcome is unchanged and the failure is audited
  with no URL.
- Tenant policy off: nothing is sent. Tenant isolation: tenant A's event never uses tenant B's URL.
- A fake notifier proves the pipeline only depends on the interface.

## Live test (your workspace, free tier)
With your webhook in `.env`, on the dev tenant only: one real message per event, using `testapps` and
autosp-test. I'll stop when each has appeared and you've confirmed how they read.

## Acceptance
No code, secrets, payloads or file contents in messages; per-tenant opt-in; delivery failures logged,
never blocking; no approve or merge action in any message.
