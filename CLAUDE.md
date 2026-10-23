See AGENTS.md

HARD RULE (also in AGENTS.md): every push goes through `bash scripts/push.sh`, run unpiped, and its
CI result is read. A push that skips it is a failure to report to the user in the same turn.

Edit multi-line strings and code containing `\n` with the Edit tool, not heredocs/sed (see AGENTS.md).
