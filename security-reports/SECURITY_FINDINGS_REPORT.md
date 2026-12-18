# SECURITY_FINDINGS_REPORT.md

Broader static scan of the extracted candidate source/config text using Semgrep `p/security-audit` and `p/owasp-top-ten`.
This report contains only rule IDs, severity and source locations; matched source code and secret values are omitted.

- Semgrep review candidates: 0

No matches were reported by these rule packs. This does not prove that the code is free of security vulnerabilities.

## Caveats

Rule matches are triage candidates, not confirmed vulnerabilities. Validate each data flow and the surrounding application logic before assigning exploitability or applying fixes. Coverage is limited to candidate text files that could be extracted and decoded; binaries, database dumps and files over the scanner's read-size limit are excluded or reported as skipped in the database report. No live service or database was contacted, and no dynamic exploit tests were run.
