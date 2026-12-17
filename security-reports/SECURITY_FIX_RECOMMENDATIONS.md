# SECURITY_FIX_RECOMMENDATIONS.md

Recommendations are conditional on manual confirmation of the listed static candidates; do not change original game files as part of this audit.

1. **Bind data values.** Replace SQL built from user-controlled strings with prepared statements and driver-native parameters. Do not attempt to secure values with ad-hoc quote escaping.
2. **Allowlist identifiers.** SQL parameters cannot represent table names, columns, sort directions, or SQL keywords. Map those choices to fixed server-side constants.
3. **Review security-sensitive flows.** Trace login/password verification, registration, character selection/creation, inventory/item operations, trading, and GM/admin handlers from input source through validation to database sink. Verify authorization independently of query filters.
4. **Use least-privileged DB identities.** Separate runtime and administrative accounts; deny DDL and broad cross-schema access to the game runtime where feasible.
5. **Centralize database access.** Use a small query/data-access layer with typed parameters; prohibit raw SQL APIs unless reviewed and justified.
6. **Validate at boundaries.** Enforce type, range, length, and format constraints before business logic; validation supplements, never replaces, parameterization.
7. **Protect credentials.** Keep DB secrets out of source/config committed to public repositories and logs; rotate any exposed secrets and use a managed secret store.
8. **Test safely.** Add unit/integration tests against disposable local databases and synthetic accounts. Include quote/metacharacter and authorization cases, but never target production or third-party services.
9. **Review stored procedures.** Bind parameters inside procedures too; inspect dynamic EXEC/format calls and enforce least privilege for procedure owners.
10. **Close the loop.** Manually validate each candidate, document false positives, patch only after owner approval, then rerun static checks and regression tests.

Automated static candidates recorded: 0. See `SQL_INJECTION_REPORT.md` and `VULNERABLE_QUERIES.csv`; locations are leads, not confirmed exploitability.
