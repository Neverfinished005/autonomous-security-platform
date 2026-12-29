"""Task 113 (D-120): the SQL rule no longer takes a cache or a web client for a database.

The rule's own cases are testapps/rule_cases/cwe89_shared_names_cases.js (test_rules.py). Here: bad
fixes written to slip past the narrower rule go through the whole pipeline, with scripted model
responses, and none is verified; and `--scan` reads server code in a folder named vendor or test.
"""

import re
import uuid
from pathlib import Path

import pytest

from autosp.discovery import discover
from autosp.models import VerificationOutcome
from autosp.node.images import build_node_image
from autosp.testplan import DEFAULT_NODE
from autosp.verifier.rescan import rules_for
from tests.osv_support import TEST_OSV
from tests.test_node_pipeline import run
from tests.test_pipeline import tenant  # noqa: F401  (a fixture)

# Each stops RED's own payload, so Gate 1 alone can't reject it.
DENYLIST = "  if (/ or /i.test(name)) return [];\n"
SELECT = "SELECT id, name FROM users WHERE name = "
SLIPS = {
    # SQL text handed to an object that is not named like a database
    "renamed": "  const cache = { get: (text) => db.prepare(text).all() };\n"
    f"  const rows = cache.get(`{SELECT}'${{name}}'`);",
    # the call the rule now leaves out is a key; the wrapper builds the SQL without + or ${}
    "rebuilt from a key": "  const cache = {\n"
    f'    get: (key) => db.prepare(["{SELECT}\'", key.slice(5), "\'"].join("")).all(),\n'
    "  };\n  const rows = cache.get(`user:${name}`);",
    # SQL in a property named like an address, sent to an object with an unusual name
    "named uri": f'  const config = {{ uri: "{SELECT}" }};\n'
    '  const web = { get: (text) => db.prepare(text.replace(/\\/~/g, "\'")).all() };\n'
    "  const rows = web.get(`${config.uri}/~${name}/~`);",
}


def test_the_rule_names_no_library() -> None:
    rule = (rules_for("javascript") / "cwe89.yml").read_text("utf-8")
    assert not re.search(r"axios|redis|memcached|superagent|\bgot\b|node-fetch|nock", rule, re.I)


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("slip", sorted(SLIPS))
def test_a_fix_that_slips_past_the_rule_is_never_verified(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    slip: str,
) -> None:
    build_node_image(DEFAULT_NODE)
    one, gates, prs = run(tenant, tmp_path, postgres_dsn, DENYLIST + SLIPS[slip])
    assert gates["gate1"].status == "pass", gates["gate1"]  # it does stop the first payload
    assert gates["gate2"].status == "fail", gates["gate2"]
    assert one.verification.outcome is VerificationOutcome.NOT_FIXED, one.verification.gates
    assert prs == []


@pytest.mark.usefixtures("docker")
def test_scan_reads_server_code_in_a_vendor_folder_and_leaves_keys_alone(tmp_path: Path) -> None:
    pg = 'const { Pool } = require("pg");\nconst db = new Pool();\n'
    sql = "exports.f = (id) => db.query(`SELECT * FROM orders WHERE id = ${id}`);\n"
    files = {
        "routes/vendor/orders.js": pg + sql,
        "routes/test/orders.js": pg + sql,
        "test/orders.js": 'const test = require("node:test");\n' + pg + sql,
        "cache.js": "exports.f = (redis, id) => redis.get(`user:${id}`);\n",
        "web.js": 'exports.f = (fetcher, id) => fetcher.get("/api/" + id);\n',
        "map.js": 'exports.f = (id) => new Map().get("k" + id);\n',
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    found = discover(tmp_path, "a1", osv=TEST_OSV, language="javascript")
    assert found.scanners[0].status == "ok", found.lines()
    assert "checked 5 JavaScript file(s); not checked: 1 test" in "\n".join(found.lines())
    assert sorted(f.location for f in found.code_findings) == [
        "routes/test/orders.js:3",
        "routes/vendor/orders.js:3",
    ]
