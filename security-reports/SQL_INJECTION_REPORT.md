# SQL_INJECTION_REPORT.md

## Scope and method

Static audit of source, SQL/procedure, and text configuration files selectively extracted from the checksum-verified original RAR on a temporary GitHub-hosted runner.
The archive and extracted source were not added to Git. Binary game assets and database/data dumps were excluded. Semgrep `p/sql-injection` and a conservative SQL-string-construction heuristic were used. No public/third-party services were contacted; no dynamic exploit tests were run.

- Candidate source/config text files scanned: 299
- Program/source/SQL files scanned by query heuristics: 6
- Candidate-extension files skipped as binary, unreadable, or over 8 MiB: 185
- Text lines scanned: 56577
- Semgrep SQL injection rule matches: 0
- Distinct static review candidates: 0

## Findings

No SQL injection candidates were emitted by the configured rules and conservative heuristic. This is not proof that SQL injection is absent; inspect the coverage and limitations below.

## Verification and limitations

These are static review candidates, not confirmed vulnerabilities: dynamic dispatch, macros, generated code, indirect data flows, encoding, and application-specific sanitization can cause false positives or false negatives. The public report intentionally omits copyrighted source excerpts and secret values. Exact path and line are supplied for authorized source review. No real credentials or personal data were collected. No database or game server was contacted.
