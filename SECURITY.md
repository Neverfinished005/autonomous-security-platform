# Security policy

## Reporting a vulnerability
Please report it privately, not in a public issue or pull request: open this repository's
**Security** tab and choose **Report a vulnerability**. Only the maintainers can see the report.

Please include the affected file or commit, the steps to reproduce it, and what an attacker could do.

## Scope
Everything in this repository except `testapps/`. Those apps contain vulnerabilities and outdated
packages on purpose: they are what autosp is tested on. Never deploy them.

Of most interest: escaping the Docker sandbox, a finding or repository file that steers the agents,
and any way to have a fix marked verified when it isn't.

## Supported versions
The current `main` branch.
