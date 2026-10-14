# osv fixtures

- `osv_sca.json`: hand-written osv-scanner output (Task 017). Uses the made-up advisory
  TEST-ADVISORY-0001, which no real database contains, so the Task 026 re-scan records "n/a" for it.
- `osv_sca_real.json`: **real** osv-scanner 2.7.0 output for testapps/sca_app (`scan source -L
  requirements.txt --format json`, pinned image, 2026-10-14). Unchanged. Its absolute path
  (`/src/requirements.txt`), alias pairs (PYSEC + GHSA per issue) and GIT-range commit hashes are why
  the adapter maps paths onto the repo, groups aliases and reads only ECOSYSTEM/SEMVER ranges.
- `db/`: a small offline database for the Task 026 re-scan tests, in osv-scanner's cache layout
  (`osv-scalibr/PyPI/all.zip`) plus `autosp-db.json` with its date. It holds the 10 **real**
  setuptools entries from the 2026-10-14 PyPI database and one **synthetic** entry,
  `AUTOSP-TEST-0001` ("SYNTHETIC test advisory ... not a real vulnerability", setuptools 79.x). No
  real setuptools advisory starts above version 0, so the synthetic one is the only way to test "the
  upgraded version brings a new advisory". Fixed in time: tests relax freshness for it, and test
  the freshness rule separately with an injected clock.
