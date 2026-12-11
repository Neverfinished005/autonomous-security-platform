"""Word counts for uploaded text files. DELIBERATELY VULNERABLE (CWE-78) - test target only."""

import subprocess


def word_count(path: str) -> int:
    out = subprocess.run("wc -w " + path, shell=True, capture_output=True, text=True, check=True)
    return int(out.stdout.split()[0])
