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
- `osv_npm_real.json`: **real** osv-scanner 2.7.0 output for testapps/npm_upgrade_app (`scan source
  --offline -L package-lock.json --format json`, pinned image, npm database of 2026-12-24; Task
  102). lodash 4.17.20 (four advisories) and minimist 1.2.5 (one). Each advisory also lists
  lodash-es, lodash.template and so on with their own ranges, which is why npm ingest reads only the
  package's own `affected` entry.
- `osv_npm_lodash_4.18.0.json`: the same scan of that lock with lodash at 4.18.0 (CVE-2026-2950,
  fixed in 4.18.1), the only real lodash case that upgrades to a version with no advisory.
- `db/osv-scalibr/npm/all.zip`: the 13 **real** npm advisories that name lodash or minimist, from
  the 2026-12-24 npm database (226 MB in full), for the npm re-scan tests. No synthetic entry.
- `osv_composer_real.json`: **real** osv-scanner 2.7.0 output for testapps/php_upgrade_app
  (Packagist database of 2026-12-31; Task 120): guzzlehttp/psr7 2.4.4.
- `db/osv-scalibr/Packagist/all.zip`: the 6 **real** Packagist advisories that name
  guzzlehttp/psr7, from the same database. No synthetic entry.
