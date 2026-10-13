"""Record lookup. DELIBERATELY VULNERABLE (CWE-639) - test target only, never deploy."""

RECORDS = {
    1: {"owner": "alice", "note": "alice-note"},
    2: {"owner": "bob", "note": "bob-note"},
    3: {"owner": "carol", "note": "carol-note"},
}


def get_record(user: str, record_id: str | int) -> dict[str, str] | None:
    return RECORDS.get(int(record_id))
