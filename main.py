#!/usr/bin/env python3
"""
SQL Injection Detection Demo
============================

An EDUCATIONAL, DEFENSIVE command-line tool that shows:

  1. How a rule-based engine (regex signatures + heuristics) detects common
     SQL injection (SQLi) payloads and scores their risk.
  2. How the same payload behaves against an intentionally vulnerable,
     string-concatenated query versus a properly parameterized query, using a
     throw-away in-memory SQLite sandbox.

Safety notes
------------
* The "vulnerable" code path only ever touches an in-memory SQLite database that
  is created fresh for every run and contains fake data.
* The sandbox connection denies ATTACH/DETACH/PRAGMA and a few dangerous or
  resource-exhausting SQL functions, and aborts queries after a short timeout.
* Never point payloads at systems you do not own or have written permission to test.
* Detection is a defence-in-depth layer. The actual fix is parameterized queries.

Usage: python main.py --help
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import unquote, urlsplit

if sys.version_info < (3, 10):  # pragma: no cover
    sys.exit("Python 3.10 or newer is required.")

try:
    import click
    from rich import box
    from rich.console import Group
    from rich.console import Console
    from rich.panel import Panel
    from rich.prompt import Confirm, Prompt
    from rich.syntax import Syntax
    from rich.table import Table
    from rich.text import Text
except ImportError as exc:  # pragma: no cover
    sys.exit(f"Missing dependency '{exc.name}'. Install with: pip install -r requirements.txt")

__version__ = "1.0.0"

console = Console(highlight=False)

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
MAX_INPUT_LEN = 8192        # hard cap on analysed input (keeps regex work bounded)
MAX_DECODE_PASSES = 3       # URL-decoding passes (catches double/triple encoding)
MAX_ROWS = 50               # rows fetched per sandbox query
QUERY_TIMEOUT_S = 2.0       # sandbox queries are aborted after this long

LEVEL_ORDER = {"SAFE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
LEVEL_COLOR = {
    "SAFE": "green",
    "LOW": "cyan",
    "MEDIUM": "yellow",
    "HIGH": "dark_orange",
    "CRITICAL": "red",
}


def level_for(score: int) -> str:
    """Map a 0-100 score to a named risk level."""
    if score >= 85:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    if score >= 1:
        return "LOW"
    return "SAFE"


# category -> (attack family, remediation advice)
CATEGORIES: dict[str, tuple[str, str]] = {
    "Tautology": (
        "In-band",
        "Bind user input as parameters so 'OR 1=1' is compared as data, never parsed as SQL.",
    ),
    "Union-based": (
        "In-band",
        "Use parameterized queries and a least-privilege DB account that cannot read unrelated tables.",
    ),
    "Subquery / Data Extraction": (
        "In-band",
        "Never concatenate input into queries; restrict DB permissions to the tables the app needs.",
    ),
    "Stacked Queries": (
        "In-band",
        "Use drivers/APIs that execute a single statement per call and never build SQL with string formatting.",
    ),
    "Comment Truncation": (
        "In-band",
        "Parameterize queries so quotes and comment markers cannot terminate the intended SQL.",
    ),
    "Error-based": (
        "In-band",
        "Return generic error pages; log details server-side only. Parameterize all queries.",
    ),
    "Boolean-based Blind": (
        "Inferential (Blind)",
        "Parameterize queries; add rate limiting and anomaly monitoring for repeated true/false probing.",
    ),
    "Time-based Blind": (
        "Inferential (Blind)",
        "Parameterize queries; set statement timeouts and monitor for unusually slow requests.",
    ),
    "Destructive / DML / DDL": (
        "Impact",
        "Run the app with a DB user that has no DROP/ALTER/DELETE rights it does not need; parameterize input.",
    ),
    "Reconnaissance": (
        "Recon",
        "Block access to catalog tables for the app user; suppress version/banner details in errors.",
    ),
    "Out-of-band / System Access": (
        "Out-of-band",
        "Disable file/command/network-capable DB features, restrict egress, and use least privilege.",
    ),
    "Obfuscation / Evasion": (
        "Evasion",
        "Do not rely on blacklists alone; canonicalize input once and validate against an allow-list.",
    ),
    "Heuristic": (
        "Heuristic",
        "Treat structurally suspicious input with caution: validate type/length/format server-side.",
    ),
}

# --------------------------------------------------------------------------- #
# Detection engine: data model
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Signature:
    id: str
    name: str
    category: str
    pattern: str
    weight: int
    description: str
    target: str = "normalized"            # "normalized" (decoded+deobfuscated) or "decoded"
    overridden_by: tuple[str, ...] = ()   # drop this match if one of these also matched
    regex: re.Pattern = field(init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "regex", re.compile(self.pattern, re.IGNORECASE))


@dataclass
class Finding:
    id: str
    name: str
    category: str
    weight: int
    description: str
    evidence: str = ""
    kind: str = "signature"  # "signature" | "heuristic"


@dataclass
class AnalysisResult:
    raw: str
    decoded: str
    normalized: str
    decode_layers: int
    truncated: bool
    findings: list[Finding]
    score: int
    level: str

    @property
    def categories(self) -> dict[str, int]:
        best: dict[str, int] = {}
        for f in self.findings:
            best[f.category] = max(best.get(f.category, 0), f.weight)
        return best

    @property
    def primary_category(self) -> str | None:
        real = [f for f in self.findings if f.category != "Heuristic"] or self.findings
        if not real:
            return None
        return max(real, key=lambda f: f.weight).category

    @property
    def families(self) -> list[str]:
        seen: list[str] = []
        for cat in sorted(self.categories, key=lambda c: -self.categories[c]):
            fam = CATEGORIES[cat][0]
            if fam not in seen and fam != "Heuristic":
                seen.append(fam)
        return seen

    def to_dict(self) -> dict:
        return {
            "input": self.raw,
            "decoded": self.decoded,
            "normalized": self.normalized,
            "decode_layers": self.decode_layers,
            "truncated": self.truncated,
            "score": self.score,
            "risk_level": self.level,
            "primary_classification": self.primary_category,
            "attack_families": self.families,
            "findings": [
                {
                    "id": f.id,
                    "type": f.kind,
                    "category": f.category,
                    "name": f.name,
                    "weight": f.weight,
                    "evidence": f.evidence,
                }
                for f in self.findings
            ],
        }


# --------------------------------------------------------------------------- #
# Detection engine: signature catalog
# --------------------------------------------------------------------------- #
Q = r"""['"]"""                              # a quote character
IDENT = r"""[\w.\[\]"`]+"""                  # table/column-ish identifier
SELECT_BODY = r"""[\w\s,.*()'"@`\[\]|-]"""   # characters allowed between SELECT and FROM


def _sig(id_, name, cat, pattern, weight, desc, **kw) -> Signature:
    return Signature(id_, name, cat, pattern, weight, desc, **kw)


SIGNATURES: list[Signature] = [
    # ---- Tautology -------------------------------------------------------- #
    _sig("TAUT-01", "Quote-break tautology", "Tautology",
         Q + r"\s*\b(?:or|and)\b\s*\(?\s*" + Q + r"?(\w+)" + Q + r"?\s*=\s*" + Q + r"?\1\b", 75,
         "A quote closes the string, then OR/AND compares identical values (e.g. ' OR '1'='1)."),
    _sig("TAUT-02", "Numeric/identifier tautology", "Tautology",
         r"\b(?:or|and)\b\s*\(?\s*(\w+)\s*=\s*\1\b", 65,
         "OR/AND followed by an always-true equality such as OR 1=1."),
    _sig("TAUT-03", "Empty-string concatenation tautology", "Tautology",
         Q + r"\s*(?:or|\|\|)\s*" + Q + r"{2}\s*=\s*" + Q, 70,
         "Classic ' OR ''=' pattern."),
    _sig("TAUT-04", "Always-true literal", "Tautology",
         r"\bor\s+(?:true\b|not\s+false\b|" + Q + r"?[1-9]\d*" + Q + r"?\s*(?:--|#|/\*|;|\)|$))", 50,
         "OR TRUE / OR 1 followed by a terminator."),
    _sig("TAUT-05", "Bare numeric equality", "Tautology",
         r"(?<![\w.])(\d+)\s*=\s*\1(?![\w.])", 30,
         "Identical numbers compared with '=' (e.g. 1=1)."),
    # ---- UNION-based ------------------------------------------------------ #
    _sig("UNION-01", "UNION SELECT", "Union-based",
         r"\bunion\b(?:\s+(?:all|distinct))?\s+select\b", 80,
         "Appends a second query to merge attacker-chosen rows into the result."),
    _sig("UNION-02", "NULL column probing", "Union-based",
         r"\bselect\b[^;]{0,200}?\bnull\s*,\s*null\b", 50,
         "SELECT NULL,NULL,... is used to discover column counts/types."),
    _sig("UNION-03", "ORDER BY column enumeration", "Union-based",
         r"\border\s+by\s+\d+\s*(?:--|#|/\*|;|,|$)", 40,
         "ORDER BY <n> is increased until an error reveals the number of columns."),
    # ---- Subquery / data extraction -------------------------------------- #
    _sig("SUBQ-01", "Embedded subquery", "Subquery / Data Extraction",
         r"\(\s*select\b[^)]{0,200}?\bfrom\b", 55,
         "Parenthesised SELECT ... FROM inside an input value."),
    _sig("SUBQ-02", "Standalone SELECT ... FROM", "Subquery / Data Extraction",
         r"\bselect\s+" + SELECT_BODY + r"{1,150}?\s+from\s+" + IDENT
         + r"\s*(?:where\b|limit\b|order\b|group\b|union\b|having\b|--|#|;|/\*|\)|$)", 45,
         "A complete SELECT statement appears in user input."),
    _sig("SUBQ-03", "Aggregation for exfiltration", "Subquery / Data Extraction",
         r"\b(?:group_concat|string_agg|listagg|array_agg|json_group_array|xmlagg)\s*\(", 40,
         "Aggregate functions pack many rows into one value for easy extraction."),
    # ---- Stacked queries -------------------------------------------------- #
    _sig("STACK-01", "Stacked statement", "Stacked Queries",
         r";\s*(?:select|insert|update|delete|drop|alter|create|truncate|exec|execute|shutdown|pragma"
         r"|attach|replace|grant|revoke|declare|merge|waitfor)\b", 80,
         "A semicolon followed by a new SQL statement."),
    _sig("STACK-02", "Terminator + comment", "Stacked Queries",
         r";\s*(?:--|#|/\*)", 40,
         "Statement terminator immediately followed by a comment marker."),
    # ---- Comment truncation ---------------------------------------------- #
    _sig("CMT-01", "Quote followed by comment", "Comment Truncation",
         Q + r"\s*\)*\s*(?:--|#|/\*)", 60,
         "Closes a string then comments out the rest of the query (e.g. admin'--)."),
    _sig("CMT-02", "SQL line comment", "Comment Truncation",
         r"(?<!-)--(?:\s|$)", 15,
         "'--' starts a SQL comment and discards the remainder of the line."),
    _sig("CMT-03", "Unterminated block comment", "Comment Truncation",
         r"/\*(?!.*?\*/)", 30,
         "'/*' without a closing '*/' swallows the rest of the query.", target="decoded"),
    # ---- Error-based ------------------------------------------------------ #
    _sig("ERR-01", "XML error functions", "Error-based",
         r"\b(?:extractvalue|updatexml|xmltype)\s*\(", 70,
         "Functions abused to leak data through error messages."),
    _sig("ERR-02", "Double-query error trick", "Error-based",
         r"\bfloor\s*\(\s*rand\s*\(", 70,
         "FLOOR(RAND()) duplicate-key error technique."),
    _sig("ERR-03", "Type-conversion error", "Error-based",
         r"\bconvert\s*\(\s*(?:int|integer)\s*,", 55,
         "CONVERT(int, <text>) forces a conversion error containing the data."),
    _sig("ERR-04", "CAST to numeric", "Error-based",
         r"\bcast\s*\([^)]{0,200}?\bas\s+(?:int|integer|numeric|signed|unsigned)\b", 40,
         "CAST(<text> AS int) can force a data-revealing conversion error."),
    _sig("ERR-05", "Overflow / GTID error functions", "Error-based",
         r"\bexp\s*\(\s*~|\bgtid_subset\s*\(", 65,
         "Numeric overflow or GTID functions used for error-based extraction."),
    # ---- Boolean-based blind --------------------------------------------- #
    _sig("BOOL-01", "Boolean comparison", "Boolean-based Blind",
         r"\b(?:and|or)\b\s*\(?\s*" + Q + r"?\w+" + Q + r"?\s*(?:=|<>|!=|<=|>=|<|>|\blike\b)\s*" + Q + r"?\w+", 35,
         "AND/OR followed by a comparison, used to probe true/false behaviour.",
         overridden_by=("TAUT-01", "TAUT-02", "TAUT-03")),
    _sig("BOOL-02", "Conditional subquery/function", "Boolean-based Blind",
         r"\b(?:and|or)\b\s*\(*\s*(?:select\b|(?:ascii|ord|substr|substring|mid|length|len|hex|count|exists|char|iif|if)\s*\("
         r"|case\s+when\b)", 60,
         "AND/OR combined with SELECT or data-inspecting functions."),
    _sig("BOOL-03", "Character extraction", "Boolean-based Blind",
         r"\b(?:ascii|ord|unicode)\s*\(\s*(?:substr|substring|mid)\s*\(", 60,
         "ASCII(SUBSTR(...)) reads data one character at a time."),
    _sig("BOOL-04", "CASE WHEN conditional", "Boolean-based Blind",
         r"\bcase\s+when\b.{1,200}?\bthen\b", 45,
         "CASE WHEN ... THEN ... turns a hidden condition into visible behaviour."),
    # ---- Time-based blind ------------------------------------------------- #
    _sig("TIME-01", "Delay functions", "Time-based Blind",
         r"\b(?:sleep|pg_sleep|benchmark|dbms_lock\.sleep|dbms_pipe\.receive_message)\s*\(", 75,
         "Functions that pause or burn CPU so response time reveals data."),
    _sig("TIME-02", "WAITFOR delay", "Time-based Blind",
         r"\bwaitfor\s+(?:delay|time)\b", 80,
         "SQL Server delay statement."),
    _sig("TIME-03", "Heavy computation", "Time-based Blind",
         r"\brandomblob\s*\(\s*\d{6,}|\bgenerate_series\s*\(\s*1\s*,\s*\d{6,}", 65,
         "Expensive computations used as a delay when no SLEEP() exists."),
    # ---- Destructive / DML / DDL ----------------------------------------- #
    _sig("DESTR-01", "DROP / TRUNCATE", "Destructive / DML / DDL",
         r"\b(?:drop|truncate)\s+(?:table|database|schema|view|index|trigger)\b", 90,
         "Destroys database objects."),
    _sig("DESTR-02", "DELETE FROM", "Destructive / DML / DDL",
         r"\bdelete\s+from\s+" + IDENT + r"\s*(?:where\b|;|--|#|/\*|$)", 80,
         "Deletes rows."),
    _sig("DESTR-03", "INSERT INTO", "Destructive / DML / DDL",
         r"\binsert\s+into\s+" + IDENT + r"\s*(?:\(|values\b|select\b|set\b)", 70,
         "Inserts attacker-controlled rows."),
    _sig("DESTR-04", "UPDATE ... SET", "Destructive / DML / DDL",
         r"\bupdate\s+" + IDENT + r"\s+set\s+\w+\s*=", 70,
         "Modifies existing rows (e.g. privilege escalation)."),
    _sig("DESTR-05", "ALTER / CREATE", "Destructive / DML / DDL",
         r"\b(?:alter|create)\s+(?:table|database|user|role|trigger|view|index)\b", 70,
         "Schema or account changes."),
    _sig("DESTR-06", "GRANT / REVOKE", "Destructive / DML / DDL",
         r"\b(?:grant|revoke)\s+(?:all|select|insert|update|delete|execute|usage|create|drop|alter)\b[\w\s,().]{0,80}?\b(?:to|from)\b", 60,
         "Privilege changes."),
    # ---- Out-of-band / system access ------------------------------------- #
    _sig("OOB-01", "File read/write functions", "Out-of-band / System Access",
         r"\bload_file\s*\(|\binto\s+(?:out|dump)file\b|\bload\s+data\s+(?:local\s+)?infile\b"
         r"|\bpg_read_file\s*\(|\blo_import\s*\(|\bpg_ls_dir\s*\(|\breadfile\s*\(|\bwritefile\s*\(", 85,
         "Reads or writes files on the database host."),
    _sig("OOB-02", "OS command execution", "Out-of-band / System Access",
         r"\bxp_cmdshell\b|\bsp_oacreate\b|\bsp_executesql\b|\bcopy\b.{0,100}?\bto\s+program\b|\bsys_exec\s*\(|\bsys_eval\s*\(", 95,
         "Runs operating-system commands."),
    _sig("OOB-03", "EXEC of stored procedures", "Out-of-band / System Access",
         r"\b(?:exec|execute)\s*(?:\(|\s+(?:xp_|sp_|master\.))", 80,
         "EXEC/EXECUTE of system procedures."),
    _sig("OOB-04", "Network exfiltration functions", "Out-of-band / System Access",
         r"\butl_http\.request\b|\butl_inaddr\.\w+|\bxp_dirtree\b|\bxp_fileexist\b|\bxp_subdirs\b"
         r"|\bopenrowset\b|\bopendatasource\b|\bhttpuritype\s*\(|\bdbms_ldap\.init\b", 80,
         "Triggers DNS/HTTP/SMB requests to leak data out-of-band."),
    _sig("OOB-05", "UNC path", "Out-of-band / System Access",
         r"\\\\[\w.\-]+\\[\w$.\-]+", 65,
         "UNC path (\\\\host\\share) can force an outbound SMB connection.", target="decoded"),
    _sig("OOB-06", "SQLite sandbox escape attempt", "Out-of-band / System Access",
         r"\battach\s+database\b|\bload_extension\s*\(", 85,
         "ATTACH DATABASE / load_extension reach outside the current database."),
    # ---- Reconnaissance --------------------------------------------------- #
    _sig("RECON-01", "Catalog / schema tables", "Reconnaissance",
         r"\b(?:information_schema|sqlite_master|sqlite_schema|sys\.(?:tables|columns|objects|databases)"
         r"|sysobjects|syscolumns|pg_catalog|pg_tables|pg_user|mysql\.user|all_tables|all_tab_columns|user_tables)\b", 55,
         "Reads database metadata to map tables and columns."),
    _sig("RECON-02", "Database fingerprinting", "Reconnaissance",
         r"@@(?:version|servername|datadir|hostname)\b|\b(?:sqlite_version|version|current_user|session_user|system_user"
         r"|database|schema|user|current_database|current_schema)\s*\(\s*\)", 40,
         "Queries version/user/database identity functions."),
    # ---- Obfuscation / evasion ------------------------------------------- #
    _sig("EVADE-01", "Inline block comment", "Obfuscation / Evasion",
         r"/\*.*?\*/", 25,
         "/**/ is used in place of whitespace or inside keywords to evade filters.", target="decoded"),
    _sig("EVADE-02", "MySQL executable comment", "Obfuscation / Evasion",
         r"/\*!\d*", 45,
         "/*! ... */ hides code that MySQL still executes.", target="decoded"),
    _sig("EVADE-03", "Hex literal", "Obfuscation / Evasion",
         r"\b0x[0-9a-f]{8,}\b", 20,
         "Long hex literals encode strings to dodge keyword filters."),
    _sig("EVADE-04", "CHAR() string building", "Obfuscation / Evasion",
         r"\b(?:char|chr|nchar)\s*\(\s*\d+\s*(?:,\s*\d+\s*)+\)|\b(?:char|chr)\s*\(\s*\d+\s*\)\s*(?:\+|\|\||,)\s*(?:char|chr)\s*\(", 35,
         "Builds strings from character codes to avoid quotes/keywords."),
    _sig("EVADE-05", "Control characters", "Obfuscation / Evasion",
         r"[\x00-\x08\x0b\x0c\x0e-\x1f]", 25,
         "Null bytes / control characters used to confuse filters.", target="decoded"),
]
SIG_BY_ID = {s.id: s for s in SIGNATURES}

STRONG_KEYWORDS = {
    "select", "union", "insert", "update", "delete", "drop", "alter", "truncate", "exec",
    "execute", "from", "where", "having", "table", "into", "values", "null", "sleep",
    "benchmark", "waitfor", "create",
}
CASE_KEYWORD_RE = re.compile(
    r"\b(?:select|union|insert|update|delete|drop|from|where|having|exec|execute|sleep|"
    r"benchmark|waitfor|alter|truncate)\b", re.IGNORECASE)
_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_MYSQL_EXEC_COMMENT_RE = re.compile(r"/\*!\d*(.*?)\*/", re.DOTALL)
_WS_RE = re.compile(r"\s+")

# --------------------------------------------------------------------------- #
# Detection engine: normalisation
# --------------------------------------------------------------------------- #


def _decode(text: str) -> tuple[str, int]:
    """Repeatedly URL-decode (max MAX_DECODE_PASSES) and report how many layers were removed."""
    layers = 0
    current = text
    for _ in range(MAX_DECODE_PASSES):
        nxt = unquote(current)
        if nxt == current:
            break
        current = nxt
        layers += 1
    return current, layers


def _normalize(text: str, comment_repl: str) -> str:
    text = unicodedata.normalize("NFKC", text).replace("\x00", "")
    text = _MYSQL_EXEC_COMMENT_RE.sub(r" \1 ", text)
    text = _COMMENT_RE.sub(comment_repl, text)
    return _WS_RE.sub(" ", text).strip().lower()


def _variants(decoded: str) -> list[str]:
    """Build the normalised forms the signatures run against (deduplicated)."""
    bases = [decoded]
    if "+" in decoded:
        bases.append(decoded.replace("+", " "))  # form-encoded space
    out: list[str] = []
    for base in bases:
        for repl in (" ", ""):  # comment -> space, and comment -> nothing (keyword splitting)
            v = _normalize(base, repl)
            if v not in out:
                out.append(v)
    return out


# --------------------------------------------------------------------------- #
# Detection engine: heuristics and scoring
# --------------------------------------------------------------------------- #


def _heuristics(raw: str, decoded: str, layers: int, normalized: str, have_matches: bool) -> list[Finding]:
    found: list[Finding] = []
    tokens = set(re.findall(r"\b[a-z_]+\b", normalized))
    kw_hits = sorted(tokens & STRONG_KEYWORDS)

    if layers >= 1 and (have_matches or len(kw_hits) >= 2):
        weight = 30 if layers >= 2 else 20
        label = "Multiple URL-encoding layers" if layers >= 2 else "URL-encoded payload"
        found.append(Finding("HEUR-ENC", label, "Obfuscation / Evasion", weight,
                             "Input only reveals SQL syntax after URL-decoding.",
                             f"{layers} decoding layer(s)", "heuristic"))

    nfkc = unicodedata.normalize("NFKC", decoded)
    if nfkc != decoded and (have_matches or len(kw_hits) >= 2):
        found.append(Finding("HEUR-UNI", "Unicode compatibility characters", "Obfuscation / Evasion", 20,
                             "Full-width or compatibility characters normalise into SQL syntax.",
                             "NFKC changed the input", "heuristic"))

    if len(kw_hits) >= 3:
        weight = 35 if len(kw_hits) >= 5 else 20
        found.append(Finding("HEUR-KW", "High SQL keyword density", "Heuristic", weight,
                             "Several distinct SQL keywords in a single input value.",
                             ", ".join(kw_hits), "heuristic"))

    quote_odd = normalized.count("'") % 2 == 1 or normalized.count('"') % 2 == 1
    has_sql_hint = bool(kw_hits) or any(tok in normalized for tok in ("=", "--", ";", "#"))
    if quote_odd and has_sql_hint:
        found.append(Finding("HEUR-QUOTE", "Unbalanced quote with SQL context", "Heuristic", 15,
                             "An odd number of quotes next to SQL-like tokens suggests string breakout.",
                             "odd quote count", "heuristic"))

    meta = sum(normalized.count(c) for c in "'\";-/*#=()")
    if len(normalized) >= 8 and meta >= 4 and meta / len(normalized) >= 0.25:
        found.append(Finding("HEUR-META", "High metacharacter density", "Heuristic", 15,
                             "Unusually many SQL metacharacters relative to input length.",
                             f"{meta}/{len(normalized)} chars", "heuristic"))

    mixed = [m.group(0) for m in CASE_KEYWORD_RE.finditer(decoded)
             if not (m.group(0).islower() or m.group(0).isupper() or m.group(0) == m.group(0).capitalize())]
    if mixed:
        found.append(Finding("HEUR-CASE", "Alternating-case keywords", "Obfuscation / Evasion", 15,
                             "Mixed-case SQL keywords (e.g. SeLeCt) are a classic filter-evasion trick.",
                             ", ".join(mixed[:3]), "heuristic"))
    return found


_CATEGORY_FACTORS = (1.0, 0.5, 0.3, 0.2, 0.1)


def compute_score(findings: list[Finding]) -> int:
    """Best weight per category (+3 per extra hit, max +9), then diminishing sum across categories."""
    best: dict[str, int] = {}
    counts: dict[str, int] = {}
    for f in findings:
        best[f.category] = max(best.get(f.category, 0), f.weight)
        counts[f.category] = counts.get(f.category, 0) + 1
    ordered = sorted((w + min(9, 3 * (counts[c] - 1)) for c, w in best.items()), reverse=True)
    total = 0.0
    for i, w in enumerate(ordered):
        total += w * (_CATEGORY_FACTORS[i] if i < len(_CATEGORY_FACTORS) else 0.05)
    return min(100, round(total))


def analyze(text: str) -> AnalysisResult:
    """Run the full detection pipeline on one input string."""
    if not isinstance(text, str):
        text = str(text)
    truncated = len(text) > MAX_INPUT_LEN
    raw = text[:MAX_INPUT_LEN]
    decoded, layers = _decode(raw)
    variants = _variants(decoded)
    decoded_nfkc = unicodedata.normalize("NFKC", decoded)

    hits: dict[str, Finding] = {}
    for sig in SIGNATURES:
        subjects = [decoded_nfkc] if sig.target == "decoded" else variants
        for subject in subjects:
            m = sig.regex.search(subject)
            if m:
                evidence = _WS_RE.sub(" ", m.group(0)).strip()[:80]
                hits[sig.id] = Finding(sig.id, sig.name, sig.category, sig.weight,
                                       sig.description, evidence, "signature")
                break
    for sig in SIGNATURES:  # drop overlapping, less-specific matches
        if sig.id in hits and any(o in hits for o in sig.overridden_by):
            del hits[sig.id]

    display_norm = _normalize(decoded.replace("+", " ") if (" " not in raw and "+" in raw) else decoded, " ")
    findings = list(hits.values())
    findings += _heuristics(raw, decoded, layers, display_norm, bool(hits))
    findings.sort(key=lambda f: (-f.weight, f.id))
    score = compute_score(findings)
    return AnalysisResult(raw, decoded, display_norm, layers, truncated, findings, score, level_for(score))


# --------------------------------------------------------------------------- #
# URL / parameter extraction
# --------------------------------------------------------------------------- #


def extract_url_items(text: str) -> list[tuple[str, str, str]]:
    """Return (location, label, raw_text) triples to analyse from a URL or query string."""
    text = text.strip()
    if not text:
        raise ValueError("Empty URL / query string.")
    path = query = fragment = ""
    if re.match(r"^[a-z][a-z0-9+.\-]*://", text, re.I) or text.startswith("/") or "?" in text:
        try:
            parts = urlsplit(text)
        except ValueError as exc:
            raise ValueError(f"Could not parse URL: {exc}") from exc
        path, query, fragment = parts.path, parts.query, parts.fragment
    elif re.match(r"^[A-Za-z_][\w\-\[\].]*=", text):
        query = text
    else:
        raise ValueError("Input does not look like a URL or a key=value query string.")

    items: list[tuple[str, str, str]] = []
    for i, seg in enumerate(s for s in path.split("/") if s):
        items.append(("path", f"segment[{i}]", seg))
    for pair in query.split("&"):
        if not pair:
            continue
        name, _, value = pair.partition("=")
        if re.search(r"\W", unquote(name)):
            items.append(("query", f"{name} (name)", name))
        items.append(("query", name or "(empty)", value))
    if fragment:
        items.append(("fragment", "#fragment", fragment))
    if not items:
        raise ValueError("No parameters or path segments found to analyse.")
    return items


# --------------------------------------------------------------------------- #
# Sandbox database (in-memory SQLite)
# --------------------------------------------------------------------------- #
# SQLite authorizer action codes (https://www.sqlite.org/c3ref/c_alter_table.html)
_A_PRAGMA = getattr(sqlite3, "SQLITE_PRAGMA", 19)
_A_ATTACH = getattr(sqlite3, "SQLITE_ATTACH", 24)
_A_DETACH = getattr(sqlite3, "SQLITE_DETACH", 25)
_A_FUNCTION = getattr(sqlite3, "SQLITE_FUNCTION", 31)
_DENY = getattr(sqlite3, "SQLITE_DENY", 1)
_OK = getattr(sqlite3, "SQLITE_OK", 0)
_DENIED_FUNCTIONS = {"load_extension", "randomblob", "zeroblob", "readfile", "writefile"}


class SandboxError(RuntimeError):
    """Raised when the sandbox database cannot be created."""


def hash_password(password: str) -> str:
    """DEMO ONLY: fast salted hash. Real systems must use argon2/bcrypt/scrypt."""
    return hashlib.sha256(f"demo-salt::{password}".encode("utf-8", "replace")).hexdigest()


@dataclass
class QueryOutcome:
    mode: str
    sql: str
    params: tuple | None
    columns: list[str]
    rows: list[tuple]
    error: str | None
    elapsed_ms: float
    statements: int = 1


def _split_statements(sql: str) -> list[str]:
    """Split on ';' while respecting quotes (uses sqlite3.complete_statement)."""
    out: list[str] = []
    buf = ""
    for part in sql.split(";"):
        buf += part + ";"
        if sqlite3.complete_statement(buf):
            out.append(buf)
            buf = ""
    rest = buf[:-1] if buf.endswith(";") else buf
    if rest.strip():
        out.append(rest)
    return out


class SandboxDB:
    """Fresh, fake-data, locked-down in-memory database."""

    TABLES = ("users", "secrets")

    def __init__(self) -> None:
        self._deadline = float("inf")
        try:
            self.conn = sqlite3.connect(":memory:")
            self._seed()
            self._baseline = {t: self._fingerprint(t) for t in self.TABLES}
            self.conn.set_authorizer(self._authorizer)
            self.conn.set_progress_handler(self._progress, 10_000)
        except sqlite3.Error as exc:
            raise SandboxError(f"Could not initialise sandbox database: {exc}") from exc

    # -- setup -------------------------------------------------------------- #
    def _seed(self) -> None:
        cur = self.conn.cursor()
        cur.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                email TEXT NOT NULL,
                role TEXT NOT NULL
            );
            CREATE TABLE secrets (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                value TEXT NOT NULL
            );
            """
        )
        users = [
            (1, "admin", hash_password("Adm1n-demo-only"), "admin@demo.local", "admin"),
            (2, "alice", hash_password("alice-demo-pw"), "alice@demo.local", "user"),
            (3, "bob", hash_password("bob-demo-pw"), "bob@demo.local", "user"),
            (4, "carol", hash_password("carol-demo-pw"), "carol@demo.local", "support"),
        ]
        cur.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?)", users)
        secrets = [
            (1, "api_key", "DEMO-FAKE-KEY-0000"),
            (2, "db_backup_password", "not-a-real-secret"),
            (3, "flag", "FLAG{educational_demo_only}"),
        ]
        cur.executemany("INSERT INTO secrets VALUES (?, ?, ?)", secrets)
        self.conn.commit()
        cur.close()

    def _authorizer(self, action, arg1, arg2, dbname, source):
        if action in (_A_PRAGMA, _A_ATTACH, _A_DETACH):
            return _DENY
        if action == _A_FUNCTION and str(arg2).lower() in _DENIED_FUNCTIONS:
            return _DENY
        return _OK

    def _progress(self) -> int:
        return 1 if time.perf_counter() > self._deadline else 0

    # -- integrity ---------------------------------------------------------- #
    def _fingerprint(self, table: str) -> tuple[int, str]:
        rows = self.conn.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()  # constant table names
        return len(rows), hashlib.sha256(repr(rows).encode()).hexdigest()

    def integrity_report(self) -> list[str]:
        """Compare current tables with the pristine snapshot and describe any damage."""
        changes: list[str] = []
        for table, (count, digest) in self._baseline.items():
            try:
                now_count, now_digest = self._fingerprint(table)
            except sqlite3.Error:
                changes.append(f"table '{table}' is MISSING (had {count} rows)")
                continue
            if now_count != count:
                changes.append(f"table '{table}' row count {count} -> {now_count}")
            elif now_digest != digest:
                changes.append(f"table '{table}' contents were MODIFIED")
        return changes

    # -- execution ---------------------------------------------------------- #
    def execute(self, sql: str, params: tuple | None = None, *, mode: str,
                allow_stacked: bool = False) -> QueryOutcome:
        start = time.perf_counter()
        self._deadline = start + QUERY_TIMEOUT_S
        columns: list[str] = []
        rows: list[tuple] = []
        error: str | None = None
        executed = 0
        cur = self.conn.cursor()
        try:
            if allow_stacked and params is None:
                statements = _split_statements(sql)
            else:
                statements = [sql]
            for stmt in statements:
                if params is None:
                    cur.execute(stmt)
                else:
                    cur.execute(stmt, params)
                executed += 1
                if cur.description and not columns:
                    columns = [d[0] for d in cur.description]
                    rows = cur.fetchmany(MAX_ROWS)
            self.conn.commit()
        except (sqlite3.Error, sqlite3.Warning, ValueError, OverflowError) as exc:
            error = f"{type(exc).__name__}: {exc}"
            try:
                self.conn.rollback()
            except sqlite3.Error:
                pass
        finally:
            cur.close()
        elapsed = (time.perf_counter() - start) * 1000
        return QueryOutcome(mode, sql, params, columns, rows, error, elapsed, max(executed, 1))


# --------------------------------------------------------------------------- #
# Demo endpoints: vulnerable vs secure
# --------------------------------------------------------------------------- #
LOGIN_SECURE_SQL = "SELECT id, username, role FROM users WHERE username = ? AND password_hash = ?"
SEARCH_SECURE_SQL = "SELECT id, username, email, role FROM users WHERE username LIKE ? ESCAPE '\\'"


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _login_vulnerable(db: SandboxDB, user_input: str, password: str, allow_stacked: bool) -> QueryOutcome:
    pw_hash = hash_password(password)
    sql = (
        "SELECT id, username, role FROM users "
        f"WHERE username = '{user_input}' AND password_hash = '{pw_hash}'"
    )  # INTENTIONALLY VULNERABLE: string concatenation
    return db.execute(sql, None, mode="vulnerable", allow_stacked=allow_stacked)


def _login_secure(db: SandboxDB, user_input: str, password: str) -> QueryOutcome:
    return db.execute(LOGIN_SECURE_SQL, (user_input, hash_password(password)), mode="secure")


def _search_vulnerable(db: SandboxDB, user_input: str, password: str, allow_stacked: bool) -> QueryOutcome:
    sql = (
        "SELECT id, username, email, role FROM users "
        f"WHERE username LIKE '%{user_input}%'"
    )  # INTENTIONALLY VULNERABLE: string concatenation
    return db.execute(sql, None, mode="vulnerable", allow_stacked=allow_stacked)


def _search_secure(db: SandboxDB, user_input: str, password: str) -> QueryOutcome:
    return db.execute(SEARCH_SECURE_SQL, (f"%{_escape_like(user_input)}%",), mode="secure")


@dataclass(frozen=True)
class Endpoint:
    key: str
    title: str
    field_label: str
    vulnerable_code: str
    secure_code: str
    run_vulnerable: Callable[[SandboxDB, str, str, bool], QueryOutcome]
    run_secure: Callable[[SandboxDB, str, str], QueryOutcome]
    exploit_label: str


ENDPOINTS: dict[str, Endpoint] = {
    "login": Endpoint(
        "login", "Login form", "username",
        'query = (\n'
        '    "SELECT id, username, role FROM users "\n'
        "    f\"WHERE username = '{username}' AND password_hash = '{pw_hash}'\"\n"
        ')\n'
        'cursor.execute(query)   # input becomes part of the SQL text',
        'cursor.execute(\n'
        '    "SELECT id, username, role FROM users "\n'
        '    "WHERE username = ? AND password_hash = ?",\n'
        '    (username, pw_hash),   # input is bound as data\n'
        ')',
        _login_vulnerable, _login_secure, "AUTHENTICATION BYPASS",
    ),
    "search": Endpoint(
        "search", "User search", "search term",
        'query = (\n'
        '    "SELECT id, username, email, role FROM users "\n'
        "    f\"WHERE username LIKE '%{term}%'\"\n"
        ')\n'
        'cursor.execute(query)   # input becomes part of the SQL text',
        'cursor.execute(\n'
        '    "SELECT id, username, email, role FROM users "\n'
        '    "WHERE username LIKE ? ESCAPE \'\\\\\'",\n'
        '    (f"%{escape_like(term)}%",),   # input is bound as data\n'
        ')',
        _search_vulnerable, _search_secure, "DATA EXPOSURE",
    ),
}


@dataclass
class Comparison:
    endpoint: Endpoint
    payload: str
    vulnerable: QueryOutcome
    secure: QueryOutcome
    vuln_damage: list[str]
    secure_damage: list[str]
    exploited: bool
    verdict: str


def run_comparison(endpoint_key: str, payload: str, password: str = "wrong-password",
                   allow_stacked: bool = False) -> Comparison:
    """Run the payload against fresh sandboxes: secure first, then vulnerable."""
    ep = ENDPOINTS[endpoint_key]
    sec_db = SandboxDB()
    secure = ep.run_secure(sec_db, payload, password)
    secure_damage = sec_db.integrity_report()

    vul_db = SandboxDB()
    vuln = ep.run_vulnerable(vul_db, payload, password, allow_stacked)
    vuln_damage = vul_db.integrity_report()

    exploited, verdict = _assess(ep, vuln, secure, vuln_damage)
    return Comparison(ep, payload, vuln, secure, vuln_damage, secure_damage, exploited, verdict)


def _assess(ep: Endpoint, vuln: QueryOutcome, sec: QueryOutcome, damage: list[str]) -> tuple[bool, str]:
    if damage:
        return True, "DATA INTEGRITY COMPROMISED: " + "; ".join(damage) + "."
    if vuln.error and "one statement" in vuln.error.lower():
        return False, ("The driver refused stacked statements (SQLite's default). Re-run with --allow-stacked "
                       "to simulate a driver/config that executes them.")
    if vuln.error and not sec.error:
        return True, ("Injected text changed the query structure and caused a database error. "
                      "Verbose errors like this help attackers map the schema.")
    secure_rows = set(sec.rows)
    extra = [r for r in vuln.rows if r not in secure_rows]
    if extra:
        extra_msg = f"{len(extra)} row(s) returned that the intended query never would."
        if ep.key == "login":
            names = ", ".join(sorted({str(r[1]) for r in extra}))
            return True, f"{ep.exploit_label}: signed in as [{names}] without a valid password. {extra_msg}"
        return True, f"{ep.exploit_label}: {extra_msg}"
    if len(vuln.rows) != len(sec.rows):
        return True, "Vulnerable query returned a different result set than the secure one."
    return False, "No observable difference: this payload had no effect on this endpoint."


# --------------------------------------------------------------------------- #
# Curated demo payloads and self-test samples
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Demo:
    endpoint: str
    label: str
    payload: str
    needs_stacked: bool = False


DEMOS: list[Demo] = [
    Demo("login", "Authentication bypass via comment", "admin' --"),
    Demo("login", "Authentication bypass via tautology", "' OR '1'='1' --"),
    Demo("login", "UNION: forge an admin row", "' UNION SELECT 1, 'forged', 'admin' --"),
    Demo("login", "Stacked query: DROP TABLE (needs --allow-stacked)", "x'; DROP TABLE users; --", True),
    Demo("search", "UNION: dump the secrets table", "%' UNION SELECT id, name, value, 'leak' FROM secrets --"),
    Demo("search", "UNION: read the schema", "x' UNION SELECT 1, name, sql, 'schema' FROM sqlite_master --"),
    Demo("search", "Boolean blind: is the flag's first letter 'F'?",
         "alice%' AND substr((SELECT value FROM secrets WHERE name='flag'),1,1)='F' --"),
    Demo("search", "Stacked query: privilege escalation (needs --allow-stacked)",
         "x'; UPDATE users SET role='admin' WHERE username='bob'; --", True),
    Demo("search", "Error-based: broken syntax leaks details", "alice'"),
]


@dataclass(frozen=True)
class Sample:
    label: str
    payload: str
    min_level: str
    max_level: str = "CRITICAL"


SAMPLES: list[Sample] = [
    # benign inputs (should stay SAFE/LOW)
    Sample("Benign: plain username", "alice", "SAFE", "LOW"),
    Sample("Benign: apostrophe in name", "Mary O'Brien", "SAFE", "LOW"),
    Sample("Benign: SQL words in prose", "Please select a union representative", "SAFE", "LOW"),
    Sample("Benign: 'drop' and 'table' in prose", "Drop me a table reservation for four", "SAFE", "LOW"),
    Sample("Benign: 'delete from' in prose", "Please delete from my cart the red shirt", "SAFE", "LOW"),
    # tautology
    Sample("Tautology: classic", "' OR '1'='1", "HIGH"),
    Sample("Tautology: numeric", "1 OR 1=1", "HIGH"),
    Sample("Tautology: with comment", "' OR 1=1--", "CRITICAL"),
    Sample("Tautology: double quotes", "\" OR \"\"=\"", "HIGH"),
    Sample("Tautology: bare 1=1", "1=1", "MEDIUM"),
    Sample("Auth bypass: comment", "admin' --", "HIGH"),
    # union
    Sample("Union: data theft", "' UNION SELECT username, password FROM users--", "CRITICAL"),
    Sample("Union: column count", "1 UNION ALL SELECT NULL,NULL,NULL--", "CRITICAL"),
    Sample("Union: ORDER BY probing", "1' ORDER BY 5--", "MEDIUM"),
    # stacked / destructive
    Sample("Stacked: DROP TABLE", "1; DROP TABLE users;--", "CRITICAL"),
    Sample("Stacked: INSERT", "'; INSERT INTO users VALUES (9,'evil','x','e','admin');--", "CRITICAL"),
    Sample("Stacked: UPDATE", "x'; UPDATE users SET role='admin' WHERE username='bob';--", "CRITICAL"),
    # blind
    Sample("Blind boolean: substring", "1' AND SUBSTR((SELECT password_hash FROM users LIMIT 1),1,1)='a", "HIGH"),
    Sample("Blind boolean: false condition", "1' AND 1=2--", "MEDIUM"),
    Sample("Blind time: SLEEP", "1' AND SLEEP(5)--", "HIGH"),
    Sample("Blind time: WAITFOR", "1'; WAITFOR DELAY '0:0:5'--", "CRITICAL"),
    Sample("Blind time: randomblob", "' AND randomblob(1000000000)--", "HIGH"),
    # error / recon / oob
    Sample("Error-based: extractvalue", "' AND extractvalue(1,concat(0x7e,(select @@version)))--", "CRITICAL"),
    Sample("Recon: sqlite_master", "' UNION SELECT name, sql FROM sqlite_master--", "CRITICAL"),
    Sample("Out-of-band: load_file", "' UNION SELECT load_file('/etc/passwd')--", "CRITICAL"),
    Sample("Out-of-band: xp_cmdshell", "'; EXEC xp_cmdshell('whoami')--", "CRITICAL"),
    # evasion
    Sample("Evasion: URL-encoded", "%27%20OR%20%271%27%3D%271", "HIGH"),
    Sample("Evasion: double-encoded", "%2527%2520OR%25201%253D1--", "HIGH"),
    Sample("Evasion: mixed case + comments", "' UnIoN/**/SeLeCt 1,2--", "CRITICAL"),
    Sample("Evasion: plus-encoded spaces", "'+OR+1=1--", "HIGH"),
    Sample("Evasion: keyword splitting", "' UN/**/ION SEL/**/ECT 1,2--", "HIGH"),
]

# --------------------------------------------------------------------------- #
# Rich rendering
# --------------------------------------------------------------------------- #


def _utf8() -> bool:
    return (console.encoding or "").lower().startswith("utf")


def _clip(text: str, n: int = 90) -> str:
    text = text.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    text = re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group()):02x}", text)  # show control chars safely
    return text if len(text) <= n else text[: n - 1] + ("…" if _utf8() else "~")


def risk_gauge(score: int, level: str, width: int = 30) -> Text:
    full, empty = ("█", "░") if _utf8() else ("#", "-")
    filled = round(width * score / 100)
    color = LEVEL_COLOR[level]
    t = Text()
    t.append("[")
    t.append(full * filled, style=color)
    t.append(empty * (width - filled), style="grey37")
    t.append("] ")
    t.append(f"{score:>3}/100  ", style=f"bold {color}")
    t.append(f" {level} ", style=f"bold {color} reverse")
    return t


def level_text(level: str) -> Text:
    return Text(level, style=f"bold {LEVEL_COLOR[level]}")


def render_analysis(result: AnalysisResult, title: str = "Detection Report", compact: bool = False) -> None:
    head = Table.grid(padding=(0, 1))
    head.add_column(style="bold", no_wrap=True)
    head.add_column(overflow="fold")
    head.add_row("Input:", Text(_clip(result.raw, 200), style="bold white"))
    if result.decode_layers:
        head.add_row("Decoded:", Text(_clip(result.decoded, 200), style="cyan"))
    if result.normalized and result.normalized != result.raw.lower():
        head.add_row("Normalized:", Text(_clip(result.normalized, 200), style="dim"))
    head.add_row("Risk:", risk_gauge(result.score, result.level))
    if result.truncated:
        head.add_row("Note:", Text(f"Input truncated to {MAX_INPUT_LEN} characters.", style="yellow"))
    if result.primary_category:
        fams = ", ".join(result.families) or "heuristic only"
        head.add_row("Class:", Text(f"{result.primary_category}  (family: {fams})"))

    parts: list = [head]
    if result.findings:
        table = Table(box=box.SIMPLE_HEAD, expand=True, pad_edge=False)
        table.add_column("ID", no_wrap=True, style="bold")
        table.add_column("Type", no_wrap=True)
        table.add_column("Category")
        table.add_column("Finding")
        table.add_column("Wt", justify="right", no_wrap=True)
        table.add_column("Evidence", overflow="fold", style="yellow")
        for f in result.findings:
            table.add_row(f.id, f.kind, f.category, f.name, str(f.weight), Text(_clip(f.evidence, 60)))
        parts += [Text(""), table]
        if not compact:
            tips: list[str] = []
            for cat in sorted(result.categories, key=lambda c: -result.categories[c]):
                tip = CATEGORIES[cat][1]
                if tip not in tips:
                    tips.append(tip)
            advice = Text("Defensive guidance\n", style="bold green")
            for tip in tips[:4]:
                advice.append(f"  • {tip}\n")
            advice.append("  • Primary fix: parameterized queries (placeholders) everywhere.", style="green")
            parts += [advice]
    else:
        parts += [Text(""), Text("No SQLi signatures or heuristics matched.", style="green")]

    console.print(Panel(Group(*parts), title=f"[bold]{title}[/bold]",
                        border_style=LEVEL_COLOR[result.level], padding=(1, 2)))


def render_banner() -> None:
    console.print(Panel(
        Text.from_markup(
            "[bold]SQL Injection Detection Demo[/bold]  v" + __version__ + "\n"
            "[dim]Educational defence tool. Vulnerable code runs only against an in-memory sandbox "
            "with fake data. Never test systems you don't own or lack written permission to test.[/dim]"),
        border_style="blue"))


def _rows_table(outcome: QueryOutcome) -> Table | Text:
    if outcome.error:
        return Text(outcome.error, style="bold red")
    if not outcome.columns:
        return Text(f"Statement(s) executed ({outcome.statements}); no rows returned.", style="dim")
    if not outcome.rows:
        return Text("0 rows returned.", style="dim")
    t = Table(box=box.SIMPLE_HEAD, pad_edge=False, expand=True)
    for c in outcome.columns:
        t.add_column(c, overflow="fold")
    for row in outcome.rows:
        t.add_row(*[Text(str(v)) for v in row])
    return t


def _outcome_panel(title: str, color: str, code: str, outcome: QueryOutcome) -> Panel:
    parts: list = [
        Syntax(code, "python", theme="ansi_dark", word_wrap=True, background_color="default"),
        Text(""),
        Text("SQL sent to the database:", style="bold"),
        Syntax(outcome.sql, "sql", theme="ansi_dark", word_wrap=True, background_color="default"),
    ]
    if outcome.params is not None:
        parts.append(Text(f"Bound parameters: {_clip(repr(outcome.params), 200)}", style="cyan"))
    parts += [Text(""), Text(f"Result ({outcome.elapsed_ms:.1f} ms):", style="bold"), _rows_table(outcome)]
    return Panel(Group(*parts), title=f"[bold {color}]{title}[/bold {color}]", border_style=color, padding=(1, 1))


def render_comparison(cmp: Comparison, analysis: AnalysisResult) -> None:
    ep = cmp.endpoint
    console.rule(f"[bold]{ep.title}[/bold] · payload in [italic]{ep.field_label}[/italic]")
    render_analysis(analysis, title="Step 1 · Detection engine verdict", compact=True)

    left = _outcome_panel("VULNERABLE · string concatenation", "red", ep.vulnerable_code, cmp.vulnerable)
    right = _outcome_panel("SECURE · parameterized query", "green", ep.secure_code, cmp.secure)
    if console.width >= 110:
        grid = Table.grid(expand=True, padding=(0, 1))
        grid.add_column(ratio=1)
        grid.add_column(ratio=1)
        grid.add_row(left, right)
        console.print(grid)
    else:
        console.print(left)
        console.print(right)

    color = "red" if cmp.exploited else "green"
    msg = Text()
    msg.append("Vulnerable: ", style="bold red")
    msg.append(cmp.verdict + "\n")
    msg.append("Secure:     ", style="bold green")
    if cmp.secure_damage:
        msg.append("UNEXPECTED: " + "; ".join(cmp.secure_damage))
    else:
        msg.append("The payload was treated as a literal value. Query structure and data are unchanged.")
    console.print(Panel(msg, title="Step 2 · Outcome", border_style=color))


def render_signature_catalog(category: str | None = None) -> None:
    table = Table(title="Signature catalog", box=box.SIMPLE_HEAD, expand=True)
    for col in ("ID", "Category", "Name", "Family"):
        table.add_column(col)
    table.add_column("Wt", justify="right")
    table.add_column("What it catches", overflow="fold")
    shown = 0
    for s in SIGNATURES:
        if category and category.lower() not in s.category.lower():
            continue
        table.add_row(s.id, s.category, s.name, CATEGORIES[s.category][0], str(s.weight), s.description)
        shown += 1
    if not shown:
        raise click.UsageError(f"No signatures match category '{category}'.")
    console.print(table)
    console.print(Text("Heuristics (HEUR-*) are computed on top: encoding layers, keyword density, quote balance, "
                       "metacharacter density, alternating case.", style="dim"))


# --------------------------------------------------------------------------- #
# Command implementations
# --------------------------------------------------------------------------- #


def _run_url_analysis(text: str) -> int:
    try:
        items = extract_url_items(text)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        return 1
    results = [(loc, label, analyze(raw)) for loc, label, raw in items]
    table = Table(title="Parameter analysis", box=box.SIMPLE_HEAD, expand=True)
    for col in ("Location", "Parameter"):
        table.add_column(col)
    table.add_column("Value", overflow="fold")
    table.add_column("Score", justify="right")
    table.add_column("Risk")
    table.add_column("Top finding", overflow="fold")
    for (loc, label, res), (_, _, raw) in zip(results, items):
        top = res.findings[0].name if res.findings else "-"
        table.add_row(loc, label, Text(_clip(raw, 40)), str(res.score), level_text(res.level), top)
    console.print(table)
    worst = max(results, key=lambda r: r[2].score)[2]
    console.print(Panel(risk_gauge(worst.score, worst.level), title="Overall URL risk",
                        border_style=LEVEL_COLOR[worst.level]))
    flagged = [r for r in results if r[2].score > 0]
    for loc, label, res in sorted(flagged, key=lambda r: -r[2].score)[:5]:
        render_analysis(res, title=f"{loc}: {label}", compact=True)
    return 0


def _run_suite() -> int:
    table = Table(title="Detection self-test suite", box=box.SIMPLE_HEAD, expand=True)
    table.add_column("Sample", overflow="fold")
    table.add_column("Payload", overflow="fold")
    table.add_column("Expected", no_wrap=True)
    table.add_column("Score", justify="right")
    table.add_column("Risk")
    table.add_column("Primary class", overflow="fold")
    table.add_column("OK", justify="center")
    failures = 0
    for s in SAMPLES:
        res = analyze(s.payload)
        ok = LEVEL_ORDER[s.min_level] <= LEVEL_ORDER[res.level] <= LEVEL_ORDER[s.max_level]
        failures += 0 if ok else 1
        exp = s.min_level if s.min_level == s.max_level else (
            f"{s.min_level}+" if s.max_level == "CRITICAL" else f"{s.min_level}-{s.max_level}")
        table.add_row(s.label, Text(_clip(s.payload, 50)), exp, str(res.score), level_text(res.level),
                      res.primary_category or "-", Text("PASS", style="green") if ok else Text("FAIL", style="bold red"))
    console.print(table)
    total = len(SAMPLES)
    style = "green" if not failures else "bold red"
    console.print(Text(f"{total - failures}/{total} samples behaved as expected.", style=style))
    return 1 if failures else 0


def _run_compare(endpoint: str, payload: str, password: str, allow_stacked: bool) -> int:
    try:
        analysis = analyze(payload)
        cmp = run_comparison(endpoint, payload, password, allow_stacked)
    except SandboxError as exc:
        console.print(f"[bold red]Database error:[/bold red] {exc}")
        return 1
    render_comparison(cmp, analysis)
    return 0


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="strict") as fh:
            return [line.rstrip("\n\r") for line in fh if line.strip()][:10_000]
    except FileNotFoundError:
        raise click.UsageError(f"File not found: {path}")
    except PermissionError:
        raise click.UsageError(f"Permission denied: {path}")
    except UnicodeDecodeError:
        raise click.UsageError(f"File is not valid UTF-8 text: {path}")
    except OSError as exc:
        raise click.UsageError(f"Could not read {path}: {exc}")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
CONTEXT = {"help_option_names": ["-h", "--help"], "max_content_width": 100}
LEVEL_CHOICE = click.Choice(["low", "medium", "high", "critical"], case_sensitive=False)


@click.group(invoke_without_command=True, context_settings=CONTEXT)
@click.version_option(__version__, "-V", "--version", prog_name="sqli-detection-demo")
@click.option("--no-color", is_flag=True, help="Disable colored output.")
@click.pass_context
def cli(ctx: click.Context, no_color: bool) -> None:
    """SQL Injection Detection Demo: an educational, defensive CLI.

    Run without a command for the interactive dashboard.
    """
    if no_color:
        console.no_color = True
    if ctx.invoked_subcommand is None:
        interactive_menu()


@cli.command("analyze")
@click.argument("text", required=False)
@click.option("-f", "--file", "file_path", type=click.Path(dir_okay=False),
              help="Analyze each non-empty line of a UTF-8 text file.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable JSON output.")
@click.option("--fail-on", type=LEVEL_CHOICE, default=None,
              help="Exit with status 2 if any input reaches this risk level or higher.")
def analyze_cmd(text: str | None, file_path: str | None, as_json: bool, fail_on: str | None) -> None:
    """Analyze TEXT (use '-' for stdin; prefix with '--' if it starts with '-')."""
    if file_path:
        inputs = _read_lines(file_path)
    elif text == "-":
        inputs = [sys.stdin.read().rstrip("\n")]
    elif text is not None:
        inputs = [text]
    else:
        raise click.UsageError("Provide TEXT or --file.")
    if not any(i.strip() for i in inputs):
        raise click.UsageError("Empty input: nothing to analyze.")

    results = [analyze(i) for i in inputs]
    if as_json:
        payload = [r.to_dict() for r in results]
        click.echo(json.dumps(payload if len(payload) > 1 else payload[0], indent=2, ensure_ascii=False))
    elif len(results) == 1:
        render_analysis(results[0])
    else:
        table = Table(title=f"Batch analysis ({len(results)} lines)", box=box.SIMPLE_HEAD, expand=True)
        table.add_column("#", justify="right")
        table.add_column("Input", overflow="fold")
        table.add_column("Score", justify="right")
        table.add_column("Risk")
        table.add_column("Primary class", overflow="fold")
        for i, r in enumerate(results, 1):
            table.add_row(str(i), Text(_clip(r.raw, 60)), str(r.score), level_text(r.level), r.primary_category or "-")
        console.print(table)

    if fail_on:
        threshold = LEVEL_ORDER[fail_on.upper()]
        if any(LEVEL_ORDER[r.level] >= threshold for r in results):
            sys.exit(2)


@cli.command("url")
@click.argument("target")
def url_cmd(target: str) -> None:
    """Analyze every path segment and parameter of a URL or 'a=1&b=2' string.

    Quote the argument so your shell does not split on '&'.
    """
    sys.exit(_run_url_analysis(target))


@cli.command("compare")
@click.argument("payload")
@click.option("-e", "--endpoint", type=click.Choice(sorted(ENDPOINTS)), default="login", show_default=True,
              help="Which sandbox endpoint receives the payload.")
@click.option("--password", default="wrong-password", show_default=True,
              help="Password sent to the login endpoint (it is hashed before use).")
@click.option("--allow-stacked", is_flag=True,
              help="Simulate a driver that executes stacked statements (SQLite refuses them by default).")
def compare_cmd(payload: str, endpoint: str, password: str, allow_stacked: bool) -> None:
    """Run PAYLOAD against the vulnerable and secure endpoints side by side."""
    sys.exit(_run_compare(endpoint, payload, password, allow_stacked))


@cli.command("demo")
@click.option("--no-pause", is_flag=True, help="Do not wait for Enter between scenarios.")
def demo_cmd(no_pause: bool) -> None:
    """Guided tour through curated attack scenarios."""
    render_banner()
    for i, d in enumerate(DEMOS, 1):
        console.print(f"\n[bold]Scenario {i}/{len(DEMOS)}:[/bold] {d.label}")
        _run_compare(d.endpoint, d.payload, "wrong-password", d.needs_stacked)
        if not no_pause and i < len(DEMOS) and sys.stdin.isatty():
            click.pause("Press any key for the next scenario...")


@cli.command("suite")
def suite_cmd() -> None:
    """Run built-in benign and malicious samples as a detection self-test."""
    sys.exit(_run_suite())


@cli.command("signatures")
@click.option("-c", "--category", help="Filter by category name (substring match).")
def signatures_cmd(category: str | None) -> None:
    """List the signature catalog."""
    render_signature_catalog(category)


@cli.command("interactive")
def interactive_cmd() -> None:
    """Open the interactive dashboard."""
    interactive_menu()


# --------------------------------------------------------------------------- #
# Interactive dashboard
# --------------------------------------------------------------------------- #
MENU = [
    ("1", "Analyze an input string"),
    ("2", "Analyze a URL / query string"),
    ("3", "Vulnerable vs secure: curated scenarios"),
    ("4", "Vulnerable vs secure: your own payload"),
    ("5", "Run detection self-test suite"),
    ("6", "Browse signature catalog"),
    ("7", "Toggle stacked-query driver simulation"),
    ("0", "Exit"),
]


def interactive_menu() -> None:
    render_banner()
    allow_stacked = False
    try:
        while True:
            table = Table(box=box.ROUNDED, show_header=False, border_style="blue")
            table.add_column(style="bold cyan", no_wrap=True)
            table.add_column()
            for key, label in MENU:
                table.add_row(key, label)
            state = "ON" if allow_stacked else "OFF"
            console.print(table)
            console.print(Text(f"Stacked-query simulation: {state}", style="yellow" if allow_stacked else "dim"))
            choice = Prompt.ask("Select", choices=[k for k, _ in MENU], default="1")

            if choice == "0":
                console.print("Goodbye.")
                return
            if choice == "1":
                text = Prompt.ask("Input to analyze")
                if text.strip():
                    render_analysis(analyze(text))
                else:
                    console.print("[yellow]Empty input.[/yellow]")
            elif choice == "2":
                _run_url_analysis(Prompt.ask("URL or query string"))
            elif choice == "3":
                list_table = Table(box=box.SIMPLE_HEAD)
                list_table.add_column("#", justify="right")
                list_table.add_column("Endpoint")
                list_table.add_column("Scenario")
                list_table.add_column("Payload", overflow="fold")
                for i, d in enumerate(DEMOS, 1):
                    list_table.add_row(str(i), d.endpoint, d.label, Text(_clip(d.payload, 55)))
                console.print(list_table)
                pick = Prompt.ask("Scenario number", choices=[str(i) for i in range(1, len(DEMOS) + 1)])
                d = DEMOS[int(pick) - 1]
                stacked = allow_stacked or d.needs_stacked
                if d.needs_stacked and not allow_stacked:
                    console.print("[yellow]Enabling stacked-query simulation for this scenario only.[/yellow]")
                _run_compare(d.endpoint, d.payload, "wrong-password", stacked)
            elif choice == "4":
                ep = Prompt.ask("Endpoint", choices=sorted(ENDPOINTS), default="login")
                payload = Prompt.ask(f"Payload for the {ENDPOINTS[ep].field_label}")
                if payload.strip():
                    _run_compare(ep, payload, "wrong-password", allow_stacked)
                else:
                    console.print("[yellow]Empty input.[/yellow]")
            elif choice == "5":
                _run_suite()
            elif choice == "6":
                render_signature_catalog()
            elif choice == "7":
                allow_stacked = not allow_stacked
                if allow_stacked:
                    console.print("[yellow]Simulating a driver that runs stacked statements. "
                                  "Still sandboxed, in-memory only.[/yellow]")
                else:
                    console.print("Stacked statements are refused again (SQLite default).")
            if not Confirm.ask("\nBack to menu?", default=True):
                console.print("Goodbye.")
                return
            console.print()
    except (KeyboardInterrupt, EOFError):
        console.print("\nGoodbye.")


def main() -> None:
    try:
        cli(standalone_mode=True)
    except KeyboardInterrupt:
        console.print("\nInterrupted.")
        sys.exit(130)


if __name__ == "__main__":
    main()
