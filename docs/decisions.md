# Decisions

Status: DECIDED or OPEN. OPEN items need the founder; do not assume an answer in code or docs.

## OPEN
- **D-001 ICP phase (OPEN).** Start with Phase 1 (20-150 engineers, $10-30K budget, deadline-driven)
  or Phase 2 (75-500 employees, VP Eng + CISO, enterprise ACV)? Blueprint recommends Phase 1; depends on
  capital and whether an enterprise sales function exists.
- **D-002 Hosting / data residency (OPEN).** (a) fully hosted, (b) self-hosted/VPC execution plane with
  metadata-only egress, or (c) hybrid sending only minimal diff/context to a model provider. Must be
  decided before enterprise conversations. Regardless: never send whole repos to a model provider when
  targeted context suffices.
- **D-003 Model pricing basis (OPEN).** Blueprint cites Claude Sonnet 4.6 / GPT-5.2-era pricing, which is
  dated. Re-check current models and prices before any cost-per-fix modeling. Do not hard-code model names.

## DECIDED
- **D-010 Wedge.** Remediate and verify findings from existing scanners; no ground-up scanner. Reason:
  the discovery market is crowded and well funded; both source blueprints agreed.
- **D-011 Human merge gate.** Verification alone never merges in v1; not configurable. Reason: legal and
  safety exposure from autonomous patches.
- **D-012 Independent verifier.** BLUE cannot self-certify; verifier outcomes include INCONCLUSIVE.
- **D-013 Suppression accountability.** Every triage-discarded finding keeps a stored reason.
- **D-014 Pricing is provisional.** No final price before 100+ measured assessments; set at about 3-5x
  measured cost-per-verified-fix.
- **D-015 Own scanner.** Build only if a measured detection gap justifies it; decided later with data.
- **D-020 Language/tooling.** Python 3.11+, uv, pytest, ruff, mypy. Reason: matches blueprint backend
  recommendation and security-tooling ecosystem.
- **D-021 Stdlib dataclasses, no pydantic for now.** Reason: zero runtime dependencies while the model is
  small; revisit when API validation arrives.
- **D-022 Frontend deferred.** Next.js excluded from verify.sh until it exists.
- **D-023 No MCP / gh / pnpm installed.** Listed as proposals only in docs/tools.md.
- **D-024 verify.sh requires uv** and runs under Git Bash and Ubuntu CI.
- **D-025 Terminal states.** CLOSED_INCONCLUSIVE and ESCALATED are terminal in the state machine for now.
  Revisit when human escalation handling is designed.
