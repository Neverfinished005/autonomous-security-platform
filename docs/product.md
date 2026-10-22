# Product

Source: Unified Security Platform Blueprint (Sept 2026), Part C. Figures marked UNVERIFIED are not facts.

## What we are building
A white-hat security platform for small-to-mid engineering orgs: it finds vulnerabilities, then for
each one either fixes it with independently verified proof or recommends exactly what to change, with
an auditable, honest evidence trail. (Scope expanded by D-044, 2026-10-22; before it, autosp only
remediated findings from the customer's own scanners.)

## Wedge
Verified fixes: a fix counts only when independent gates prove it, and a human merges it. Discovery
(D0: autosp running Semgrep and osv-scanner itself; later, DAST on an authorized staging copy) feeds
that loop; it is not where autosp competes. Findings from scanners the customer already runs
(Semgrep, Snyk, CodeQL, osv-scanner; OWASP ZAP planned) stay a supported input.

## Users
- Phase 1 (beachhead): engineering lead or security-adjacent engineer at a 20-150 engineer Series A-C
  SaaS/FinTech/HealthTech company, no AppSec headcount, near-term compliance trigger (SOC 2 audit,
  security questionnaire, insurance renewal).
- Phase 2 (expansion, only after cost-per-verified-fix is measured over 100+ assessments): 75-500
  employee orgs with VP Eng + CISO buying committee. Which phase to start with is OPEN
  (docs/decisions.md D-001).

## Goals
- Find vulnerabilities in code the customer authorized (D0.1), then move each from "open" to
  "verified fixed", "recommended change" (advice, never presented as a fix; D0.2) or "honestly
  unresolved", with evidence.
- Measure fully-loaded cost-to-close per finding from assessment #1.
- Keep false-closure rate as the primary trust metric.

## Non-goals
- Not competing on discovery breadth with autonomous discovery/pentesting products: discovery feeds
  the verify-or-recommend loop. Active attacks (DAST, AI pentesting) only against targets named in a
  signed authorization, and frozen until their own decisions (D-044).
- No proprietary detection engine unless a *measured* gap justifies it (D-015); running existing
  open-source scanners ourselves is not that.
- No runtime response (isolating machines, blocking IPs, ending logins) or real-time detection claims.
- A scan with no findings is "no findings from these scanners", never "clean" or "secure".
- No auto-merge in v1. Human merge gate is hard and non-configurable.
- No security score, coverage %, or competitor-superiority claim without a disclosed method.
- No guarantee that an application is secure; reports must say so.

## MVP success
Given a design partner's existing finding: ingest -> reproducible evidence -> patch in isolated
workspace -> functional + security tests -> original-issue retest -> independent verification ->
human approval -> verified-or-unresolved report, with the loop's cost measured end to end.

## Competitive context (blueprint Part B/C.2)
- XBOW, Horizon3.ai, Armadin, RunSybil own autonomous discovery/pentesting. Funding figures were
  VERIFIED in the blueprint's Part B as of Sept 2026 and go stale; re-check before quoting.
- XBOW "embedded in Microsoft Security Copilot/Sentinel": UNVERIFIED.
- Snyk DeepCode AI Fix pricing: UNVERIFIED.
- GitHub Advanced Security: $19 (Secret Protection) to $30 (Code Security) per active committer/month.
- Incumbents (GitHub Copilot Autofix, Snyk, GitLab Duo, Sonar) own the in-workflow surface; do not
  compete there.

## Pricing and unit economics: all UNVERIFIED
- Placeholder tiers: Starter $500/mo, Growth $2,000/mo, overage $50-150/finding. UNVERIFIED.
- Final price = about 3-5x measured cost-per-verified-fix. Do not finalize before 100+ assessments.
- Blueprint's worked example (92% gross margin, $575K LTV, 20.5:1 LTV:CAC, $2.22 COGS/fix) is a
  method illustration only, UNVERIFIED, and assumes mature-SaaS churn/NRR.
- Phase 2 enterprise tiers ($36K-$120K+/yr) are an illustrative ceiling, UNVERIFIED.

## Compliance framing
Reports support evidence for SOC 2 CC7.1 and, where an auditor accepts it, CC4.1. SOC 2 criteria do not
name a required pentest method, yet many auditors still expect a human-attested pentest for Type II.
Never claim the platform "satisfies" SOC 2 or PCI DSS 11.4. Exact PCI DSS v4.0 11.4 text was not
checked: UNVERIFIED.
