# cmdi_app: deliberately vulnerable test target (skills/new-vuln-class, CWE-78 draft)

DO NOT DEPLOY. `app/files.py::word_count` builds a shell command from its argument (OS command
injection, CWE-78). It exists only as the worked example for the new-vuln-class recipe and is only
ever executed inside the autosp sandbox (network `none`, read-only workspace, /tmp on tmpfs).

- Standard library only; needs `wc` (coreutils, present in the autosp test images).
- Functional tests: `python -m unittest discover -s tests -t .` (run from this directory).
