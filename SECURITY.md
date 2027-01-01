# Security policy

readonly-sql-guard is a security control: a statement it lets through that can
write, read a file, open a connection or run a command is a vulnerability.

## Reporting a vulnerability

Please do not open a public issue with the details.

Report it privately on GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**
([direct link](https://github.com/gulmezeren2-byte/readonly-sql-guard/security/advisories/new)).
Only the maintainer can read the report.

A useful report has the statement, the SQL dialect it was checked as, the
versions of readonly-sql-guard and sqlglot, and what the database did with it.

## What counts

- A statement that `assert_read_only` or `is_read_only` accepts but that has a
  side effect on a supported dialect.
- A way to make the guard hang or crash on input.

The guard checks the statement only. What the database login is allowed to do
is outside this project; a read-only login or transaction is still recommended
alongside it.

## Supported versions

Fixes go into the latest release on PyPI.
