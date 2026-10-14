# Gate 3 re-scan rules (Task 025, D-039)

Pinned, committed Semgrep CE rules, one file per class autosp remediates. They run offline inside
the sandbox; registry rules are never fetched. Changing a rule changes the rules hash recorded in
every verification record.

There is no CWE-639 (IDOR) rule on purpose: a missing ownership check is not a syntactic pattern,
and a rule that pretended to find it would be noise. IDOR fixes therefore record the re-scan as
"n/a: the finding's rule is not in autosp's pinned set", and the report and PR body say so.
