#!/usr/bin/env python3
"""Generate sanitized static database-security reports from temporary source files.

The scanner records source locations and finding rationale but deliberately does not
copy source snippets or secrets into reports committed to the public repository.
"""
import csv
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(os.environ["SOURCE_ROOT"])
OUT = Path(os.environ["REPORT_ROOT"])
OUT.mkdir(parents=True, exist_ok=True)
SEMGREP = Path(os.environ["SEMGREP_JSON"])
try:
    semgrep_data = json.loads(SEMGREP.read_text(encoding="utf-8", errors="replace"))
except Exception:
    semgrep_data = {"results": []}

CODE_EXTS = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".cs", ".java",
    ".js", ".jsx", ".ts", ".tsx", ".py", ".php", ".phtml", ".go", ".rb", ".rs",
    ".lua", ".pl", ".pm", ".vb", ".aspx", ".asp", ".jsp", ".sql", ".prc", ".proc",
    ".pks", ".pkb", ".sh", ".bat", ".ps1", ".inc", ".def", ".rc", ".mak", ".cmake",
}
TEXT_EXTS = CODE_EXTS | {
    ".ini", ".cfg", ".conf", ".config", ".xml", ".json", ".properties", ".yaml", ".yml",
    ".toml", ".env", ".txt",
}
DB_CONN = re.compile(r"\b(ODBC|OLEDB|ADO|ADO\.NET|SqlConnection|MySqlConnection|NpgsqlConnection|OracleConnection|PDO|mysqli?|mysql_connect|sqlite3?|DBI|Database=|Data Source=|Server=|Host=|ConnectionString|ConnectionStrings|Driver=|dsn=)\b", re.I)
QUERY_WORDS = re.compile(r"\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|REPLACE\s+INTO|CALL\s+\w+|EXEC(?:UTE)?\s+\w+|CREATE\s+(?:OR\s+REPLACE\s+)?(?:PROCEDURE|FUNCTION|TRIGGER)|ALTER\s+PROCEDURE)\b", re.I)
QUERY_CALL = re.compile(r"\b(query|exec(?:ute)?|prepare|execute|rawquery|raw_query|sqlcommand|commandtext|openrecordset|recordset|storedprocedure|callproc|cursor)\b", re.I)
DYNAMIC = re.compile(r"(?:\+\s*[A-Za-z_$]|[A-Za-z_$][\w.$]*\s*\+|\b(?:sprintf|printf|format|String\.Format|fmt\.Sprintf)\s*\(|\$\s*[\"']|\bformat\s*\()", re.I)
PARAM = re.compile(r"\b(prepare|preparedstatement|bind(?:param|value|variable)|parameter(?:s)?|sqlparameter|addwithvalue|execute\s*\(\s*\[|execute\s*\([^)]*,)\b|\?\s*(?:[,)]|$)|@[A-Za-z_]\w*|:[A-Za-z_]\w*", re.I)
AUTH = re.compile(r"\b(login|logon|signin|sign_in|authenticate|authentication|password|credential|account|register|registration|character|inventory|item|trade|gm|admin|administrator|staff|privilege|permission)\b", re.I)
PROC = re.compile(r"\b(create\s+(?:or\s+replace\s+)?(?:procedure|function|trigger)|alter\s+procedure|call\s+\w+|exec(?:ute)?\s+\w+)\b", re.I)

def norm_path(p):
    try:
        return Path(p).resolve().relative_to(ROOT.resolve()).as_posix()
    except Exception:
        return str(p).replace(str(ROOT) + "/", "")

def safe_decode(p):
    try:
        if p.stat().st_size > 8 * 1024 * 1024:
            return None
        b = p.read_bytes()
        if b"\x00" in b[:8192]:
            return None
        return b.decode("utf-8-sig", errors="replace")
    except (OSError, ValueError):
        return None

files = []
skipped_candidates = 0
candidate_paths = [p for p in ROOT.rglob("*") if p.is_file() and p.suffix.lower() in TEXT_EXTS]
for p in candidate_paths:
    text = safe_decode(p)
    if text is not None:
        files.append((p, text))
    else:
        skipped_candidates += 1

connections = []
queries = []
procedure_sites = []
security_sites = []
text_lines = 0
for path, text in files:
    rel = norm_path(path)
    is_code = path.suffix.lower() in CODE_EXTS
    for number, line in enumerate(text.splitlines(), 1):
        text_lines += 1
        # Never place credential-looking literal values in reports.
        if DB_CONN.search(line):
            labels = sorted(set(m.group(0).lower() for m in DB_CONN.finditer(line)))
            connections.append((rel, number, ", ".join(labels)))
        # SQL keywords in interface/layout XML are ordinary UI text; query inventory is source/SQL only.
        if is_code and (QUERY_WORDS.search(line) or (QUERY_CALL.search(line) and re.search(r"\b(sql|query|command|statement)\b", line, re.I))):
            queries.append((rel, number, "SQL statement/query API indicator"))
        if is_code and PROC.search(line):
            procedure_sites.append((rel, number, "stored procedure/function/call indicator"))
        if is_code and AUTH.search(line) and (QUERY_WORDS.search(line) or QUERY_CALL.search(line)):
            security_sites.append((rel, number, "authentication/account/game-management context; review query semantics"))

candidates = {}
for item in semgrep_data.get("results", []):
    start = item.get("start", {})
    rel = norm_path(ROOT / item.get("path", ""))
    key = (rel, int(start.get("line", 0) or 0))
    extra = item.get("extra", {})
    raw_sev = str(extra.get("severity", "WARNING")).upper()
    sev = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(raw_sev, raw_sev)
    candidates[key] = {
        "file": rel,
        "line": key[1],
        "severity": sev if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "MEDIUM",
        "type": "Semgrep SQL injection rule match",
        "evidence": f"Rule {item.get('check_id', 'unknown')} matched this location; static match requires manual data-flow validation.",
        "recommendation": "Trace the value to its source and sink. Use driver-supported bind parameters for values; allowlist identifiers and SQL keywords that cannot be bound.",
    }

for path, text in files:
    if path.suffix.lower() not in CODE_EXTS:
        continue
    rel = norm_path(path)
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        if not (QUERY_WORDS.search(line) or QUERY_CALL.search(line)):
            continue
        # Look in adjacent lines to catch a SQL literal assigned before a query call.
        context = "\n".join(lines[max(0, i - 3):min(len(lines), i + 2)])
        if not QUERY_WORDS.search(context) or not DYNAMIC.search(context):
            continue
        if PARAM.search(context):
            # Parameter API presence lowers confidence but does not erase a Semgrep match.
            continue
        target_line = i
        if not QUERY_WORDS.search(line):
            nearby = [n for n in range(max(1, i - 3), min(len(lines), i + 1) + 1) if QUERY_WORDS.search(lines[n - 1])]
            if nearby:
                target_line = nearby[-1]
        key = (rel, target_line)
        candidates.setdefault(key, {
            "file": rel,
            "line": target_line,
            "severity": "MEDIUM",
            "type": "Possible dynamically constructed SQL without nearby parameter binding",
            "evidence": "SQL/query indicator and dynamic string construction occur in a five-line window; the source-to-sink relationship and untrusted input must be manually verified.",
            "recommendation": "Replace value interpolation/concatenation with parameterized queries. For dynamic table/column/order fragments, map user choices to fixed allowlisted constants.",
        })

# Rule matches are security leads, not assertions of exploitability; classify severity conservatively.
findings = sorted(candidates.values(), key=lambda x: (x["file"].lower(), x["line"]))

with (OUT / "VULNERABLE_QUERIES.csv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["file_path", "line_number", "severity", "vulnerability_type", "vulnerable_code", "evidence", "recommended_secure_correction", "verification_status"])
    for x in findings:
        w.writerow([x["file"], x["line"], x["severity"], x["type"], "[Source excerpt withheld from public report]", x["evidence"], x["recommendation"], "Static candidate; manual source-to-sink validation required"])

source_suffix_counts = Counter(p.suffix.lower() or "[no extension]" for p, _ in files)
code_file_count = sum(1 for p, _ in files if p.suffix.lower() in CODE_EXTS)
semgrep_count = len(semgrep_data.get("results", []))
line_count = len(queries)

sqli = [
    "# SQL_INJECTION_REPORT.md", "",
    "## Scope and method", "",
    "Static audit of source, SQL/procedure, and text configuration files selectively extracted from the checksum-verified original RAR on a temporary GitHub-hosted runner.",
    "The archive and extracted source were not added to Git. Binary game assets and database/data dumps were excluded. Semgrep `p/sql-injection` and a conservative SQL-string-construction heuristic were used. No public/third-party services were contacted; no dynamic exploit tests were run.",
    "", f"- Candidate source/config text files scanned: {len(files)}", f"- Program/source/SQL files scanned by query heuristics: {code_file_count}", f"- Candidate-extension files skipped as binary, unreadable, or over 8 MiB: {skipped_candidates}", f"- Text lines scanned: {text_lines}",
    f"- Semgrep SQL injection rule matches: {semgrep_count}", f"- Distinct static review candidates: {len(findings)}", "",
    "## Findings", "",
]
if findings:
    sqli += ["| Severity | Location | Candidate type | Evidence / verification status |", "|---|---|---|---|"]
    for x in findings:
        sqli.append(f"| {x['severity']} | `{x['file']}:{x['line']}` | {x['type']} | {x['evidence']} |")
else:
    sqli += ["No SQL injection candidates were emitted by the configured rules and conservative heuristic. This is not proof that SQL injection is absent; inspect the coverage and limitations below."]
sqli += ["", "## Verification and limitations", "", "These are static review candidates, not confirmed vulnerabilities: dynamic dispatch, macros, generated code, indirect data flows, encoding, and application-specific sanitization can cause false positives or false negatives. The public report intentionally omits copyrighted source excerpts and secret values. Exact path and line are supplied for authorized source review. No real credentials or personal data were collected. No database or game server was contacted.", ""]
(OUT / "SQL_INJECTION_REPORT.md").write_text("\n".join(sqli), encoding="utf-8")

# Connection strings are identified by mechanism only; literal values are intentionally excluded.
db = [
    "# DATABASE_SECURITY_REPORT.md", "", "## Scope", "",
    "Static inventory of database connection and SQL indicators in selectively extracted source/configuration text. Values of connection strings and credential-like literals are never reported. Database dumps, binary assets, and live servers were not accessed.", "",
    f"- Candidate text files scanned: {len(files)}", f"- Program/source/SQL files queried for SQL indicators: {code_file_count}", f"- Connection/API indicators: {len(connections)}", f"- SQL/query indicators: {len(queries)}", f"- Stored procedure/function/call indicators: {len(procedure_sites)}", f"- Auth/account/game-management-adjacent query indicators: {len(security_sites)}", "",
    "## Database connection/API locations", "",
]
if connections:
    db += ["| Location | Indicator category |", "|---|---|"]
    db += [f"| `{p}:{n}` | {label} |" for p, n, label in connections]
else:
    db.append("No recognized connection indicator was identified in the scanned file types. This does not establish that the game has no database connections.")
db += ["", "## Query and procedure inventory", ""]
if queries:
    db += ["| Location | Indicator |", "|---|---|"] + [f"| `{p}:{n}` | {desc} |" for p, n, desc in queries]
else:
    db.append("No SQL/query indicator was identified by the configured patterns.")
db += ["", "## Authentication and game operation coverage", ""]
if security_sites:
    db += ["Authentication/account, character, inventory/trading, GM/admin and adjacent query locations were flagged for review; contextual presence is not itself a vulnerability.", "", "| Location | Review context |", "|---|---|"]
    db += [f"| `{p}:{n}` | {desc} |" for p, n, desc in security_sites]
else:
    db.append("No query lines coincided with the configured auth/account/game-management keywords. This is a heuristic and does not prove these features are absent.")
db += ["", "## Stored procedures", ""]
if procedure_sites:
    db += ["| Location | Indicator |", "|---|---|"] + [f"| `{p}:{n}` | {desc} |" for p, n, desc in procedure_sites]
else:
    db.append("No procedure/function/call indicator was found in scanned text; database-side routines not included in source/config files cannot be assessed.")
db += ["", "## Parameterization and testing", "", "This inventory does not prove that a query is parameterized or safe. API-level parameter use requires call-site/data-flow review. Dynamic tests were not run: this workflow performs static analysis only and does not create/connect to a database. No production or third-party server was contacted or modified.", ""]
(OUT / "DATABASE_SECURITY_REPORT.md").write_text("\n".join(db), encoding="utf-8")

recs = [
    "# SECURITY_FIX_RECOMMENDATIONS.md", "", "Recommendations are conditional on manual confirmation of the listed static candidates; do not change original game files as part of this audit.", "",
    "1. **Bind data values.** Replace SQL built from user-controlled strings with prepared statements and driver-native parameters. Do not attempt to secure values with ad-hoc quote escaping.",
    "2. **Allowlist identifiers.** SQL parameters cannot represent table names, columns, sort directions, or SQL keywords. Map those choices to fixed server-side constants.",
    "3. **Review security-sensitive flows.** Trace login/password verification, registration, character selection/creation, inventory/item operations, trading, and GM/admin handlers from input source through validation to database sink. Verify authorization independently of query filters.",
    "4. **Use least-privileged DB identities.** Separate runtime and administrative accounts; deny DDL and broad cross-schema access to the game runtime where feasible.",
    "5. **Centralize database access.** Use a small query/data-access layer with typed parameters; prohibit raw SQL APIs unless reviewed and justified.",
    "6. **Validate at boundaries.** Enforce type, range, length, and format constraints before business logic; validation supplements, never replaces, parameterization.",
    "7. **Protect credentials.** Keep DB secrets out of source/config committed to public repositories and logs; rotate any exposed secrets and use a managed secret store.",
    "8. **Test safely.** Add unit/integration tests against disposable local databases and synthetic accounts. Include quote/metacharacter and authorization cases, but never target production or third-party services.",
    "9. **Review stored procedures.** Bind parameters inside procedures too; inspect dynamic EXEC/format calls and enforce least privilege for procedure owners.",
    "10. **Close the loop.** Manually validate each candidate, document false positives, patch only after owner approval, then rerun static checks and regression tests.", "",
    f"Automated static candidates recorded: {len(findings)}. See `SQL_INJECTION_REPORT.md` and `VULNERABLE_QUERIES.csv`; locations are leads, not confirmed exploitability.", "",
]
(OUT / "SECURITY_FIX_RECOMMENDATIONS.md").write_text("\n".join(recs), encoding="utf-8")

# Broader code-only Semgrep results: include locations and rule metadata, never matched source lines.
broad_path = Path(os.environ.get("BROAD_SEMGREP_JSON", ""))
try:
    broad_data = json.loads(broad_path.read_text(encoding="utf-8", errors="replace")) if broad_path.is_file() else {"results": []}
except Exception:
    broad_data = {"results": []}
broad_findings = {}
for item in broad_data.get("results", []):
    start = item.get("start", {})
    rel = norm_path(ROOT / item.get("path", ""))
    line = int(start.get("line", 0) or 0)
    rule = str(item.get("check_id", "unknown")).replace("|", " ").replace("`", "")
    extra = item.get("extra", {})
    raw_sev = str(extra.get("severity", "WARNING")).upper()
    severity = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(raw_sev, raw_sev)
    broad_findings[(rel, line, rule)] = severity
security = [
    "# SECURITY_FINDINGS_REPORT.md", "",
    "Broader static scan of the extracted candidate source/config text using Semgrep `p/security-audit` and `p/owasp-top-ten`.",
    "This report contains only rule IDs, severity and source locations; matched source code and secret values are omitted.",
    "", f"- Semgrep review candidates: {len(broad_findings)}", "",
]
if broad_findings:
    security += ["| Severity | Rule | Location |", "|---|---|---|"]
    for (rel, line, rule), severity in sorted(broad_findings.items()):
        security.append(f"| {severity} | `{rule}` | `{rel}:{line}` |")
else:
    security.append("No matches were reported by these rule packs. This does not prove that the code is free of security vulnerabilities.")
security += ["", "## Caveats", "", "Rule matches are triage candidates, not confirmed vulnerabilities. Validate each data flow and the surrounding application logic before assigning exploitability or applying fixes. Coverage is limited to candidate text files that could be extracted and decoded; binaries, database dumps and files over the scanner's read-size limit are excluded or reported as skipped in the database report. No live service or database was contacted, and no dynamic exploit tests were run.", ""]
(OUT / "SECURITY_FINDINGS_REPORT.md").write_text("\n".join(security), encoding="utf-8")

print(json.dumps({"scanned_files": len(files), "program_source_sql_files": code_file_count, "text_lines": text_lines, "connection_indicators": len(connections), "query_indicators": len(queries), "procedure_indicators": len(procedure_sites), "auth_adjacent_indicators": len(security_sites), "semgrep_matches": semgrep_count, "static_candidates": len(findings), "extensions": dict(source_suffix_counts)}, indent=2))
