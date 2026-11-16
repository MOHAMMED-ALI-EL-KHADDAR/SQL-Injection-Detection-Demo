# SQL Injection Detection Demo

An **educational, defensive** command-line project that shows two things side by side:

1. **Detection** – a rule-based engine (regex signatures + heuristics) that recognises common SQL injection (SQLi) payloads, classifies them and scores their risk (`SAFE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
2. **Prevention** – the same payload run against an *intentionally vulnerable* string-concatenated query and a *secure* parameterized query, inside a throw-away in-memory SQLite sandbox with fake data.

> **Use responsibly.** The vulnerable code path only touches an in-memory database created fresh for every run. Do not use payloads against systems you do not own or do not have written permission to test.

---

## Contents

- [Quick start](#quick-start)
- [CLI usage](#cli-usage)
- [How SQL injection works](#how-sql-injection-works)
- [How the detection engine works](#how-the-detection-engine-works)
- [Vulnerable vs. secure: parameterization](#vulnerable-vs-secure-parameterization)
- [Sandbox safety measures](#sandbox-safety-measures)
- [Limitations](#limitations)
- [Extending the engine](#extending-the-engine)
- [Tested environment](#tested-environment)
- [References](#references)

---

## Quick start

Requires **Python 3.10+**.

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python main.py                       # interactive dashboard
python main.py suite                 # run the built-in self-test
python main.py demo                  # guided tour of attack scenarios
```

Dependencies: [`rich`](https://pypi.org/project/rich/) (terminal UI) and [`click`](https://pypi.org/project/click/) (CLI). Everything else is the standard library (`sqlite3`, `re`, `urllib`, `unicodedata`, …).

---

## CLI usage

| Command | Purpose |
|---|---|
| `python main.py` | Interactive dashboard (menu-driven). Same as `interactive`. |
| `analyze TEXT` | Analyze one string (`-` reads stdin; `-f FILE` analyzes each line). |
| `url TARGET` | Analyze every path segment and parameter of a URL or `a=1&b=2` string. |
| `compare PAYLOAD` | Run a payload against the vulnerable and secure endpoints side by side. |
| `demo` | Guided tour through 9 curated attack scenarios. |
| `suite` | Detection self-test with benign and malicious samples (exit code 1 on failure). |
| `signatures` | Print the signature catalog (`-c tautology` filters by category). |

Global options: `--no-color`, `-V/--version`, `-h/--help`.

### Examples

```bash
# 1. Analyze an input string
python main.py analyze "' OR '1'='1' --"

# 2. Inputs starting with '-' need '--' so the shell/CLI does not read them as options
python main.py analyze -- "-1 OR 1=1"

# 3. Analyze a mock URL (quote it so the shell does not split on '&')
python main.py url "https://shop.example/item/5?id=1%27%20UNION%20SELECT%20NULL--&sort=price"

# 4. Bare query string
python main.py url "id=1' OR '1'='1&page=2"

# 5. Machine-readable output, and a CI-style gate (exit status 2 at HIGH or above)
python main.py analyze --json "1; DROP TABLE users;--"
python main.py analyze --fail-on high -f suspicious_inputs.txt

# 6. Vulnerable vs. secure on the login endpoint
python main.py compare "admin' --"
python main.py compare "' OR '1'='1' --"

# 7. Vulnerable vs. secure on the search endpoint (UNION-based data extraction)
python main.py compare -e search "%' UNION SELECT id, name, value, 'leak' FROM secrets --"

# 8. Stacked queries: SQLite's Python driver refuses them by default.
#    --allow-stacked simulates a driver/configuration that executes them.
python main.py compare "x'; DROP TABLE users; --"
python main.py compare --allow-stacked "x'; DROP TABLE users; --"
```

### What the output shows

* **Detection verdict** – input, decoded/normalized forms, a colour-coded risk gauge, a table of matched signatures and heuristics (ID, category, weight, evidence), classification (primary class and attack family) and remediation hints.
* **Side-by-side execution** – the code pattern, the exact SQL sent to the database, bound parameters (secure side), result rows or the database error, and execution time.
* **Outcome** – whether the vulnerable query was exploited (auth bypass, extra rows, error leakage, data integrity changes) and confirmation that the parameterized query was not.

Each `compare` run builds **two fresh sandbox databases** (secure first, then vulnerable), so one scenario never affects the next.

### Sandbox schema (fake data)

| Table | Columns | Used by |
|---|---|---|
| `users` | `id, username, password_hash, email, role` (admin, alice, bob, carol) | `login`, `search` endpoints |
| `secrets` | `id, name, value` (fake API key, fake backup password, a fake flag) | Target of UNION/blind demos |

Passwords are hashed with a salted SHA-256 *for demo purposes only*; real systems should use a slow password hash (Argon2, bcrypt, scrypt).

> **Note on the login endpoint:** the password is hashed before it reaches the SQL, so injection through the password field fails by accident. The username field is the injection point. Hashing is not a substitute for parameterization.

---

## How SQL injection works

SQLi happens when untrusted input is concatenated into SQL text, so the database parser treats part of the data as *code*. Given:

```python
query = f"SELECT id FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
```

the input `admin' --` produces:

```sql
SELECT id FROM users WHERE username = 'admin' --' AND password_hash = '...'
```

The quote closes the string and `--` comments out the password check.

SQLi techniques are commonly grouped into three classes. This grouping is a widely used industry taxonomy rather than a formal standard, and this project uses it to organise categories.

### 1. In-band SQLi
The attacker uses the same channel to inject and read results.

| Technique | Idea | Example |
|---|---|---|
| **Tautology / auth bypass** | Make a condition always true | `' OR '1'='1' --` |
| **UNION-based** | Append a second `SELECT` whose rows are merged into the response | `' UNION SELECT name, sql FROM sqlite_master --` |
| **Error-based** | Force an error whose message contains data | `' AND extractvalue(1,concat(0x7e,(select @@version)))--` |
| **Stacked queries** | End the statement with `;` and run another | `x'; DROP TABLE users; --` |

### 2. Inferential (blind) SQLi
No data is returned directly; the attacker infers it from behaviour.

| Technique | Idea | Example |
|---|---|---|
| **Boolean-based** | The page differs when a condition is true vs. false | `alice%' AND substr((SELECT value FROM secrets WHERE name='flag'),1,1)='F' --` |
| **Time-based** | A delay reveals whether a condition is true | `1' AND SLEEP(5)--`, `WAITFOR DELAY '0:0:5'` |

### 3. Out-of-band SQLi
The attacker makes the database send data through another channel (DNS, HTTP, SMB, files), which helps when responses are not visible or timing is unreliable. Examples are `LOAD_FILE()`, `xp_dirtree`, `UTL_HTTP.REQUEST`, and `xp_cmdshell` on SQL Server. SQLite itself has none of these built in, so this demo only *detects* them.

> Several of the example payloads above target other database engines (MySQL, SQL Server, Oracle). They are included because the detector is engine-agnostic. In the sandbox, SQLite will report an error for engine-specific functions.

---

## How the detection engine works

The engine is a pipeline: **normalize → match signatures → run heuristics → score → classify**.

### 1. Normalization (defeating common evasion)

| Step | Why |
|---|---|
| Length cap (8192 chars) | Keeps regex work bounded (basic ReDoS protection) |
| Repeated URL-decoding (up to 3 passes) | `%27%20OR…` and double-encoded `%2527…` |
| `+` treated as a space (as an extra variant) | Form-encoded payloads such as `'+OR+1=1--` |
| Unicode NFKC normalization | Full-width / compatibility characters |
| Null-byte removal | `%00` tricks |
| `/*! … */` unwrapping | MySQL executable comments |
| Comments replaced by a space **and** by nothing | `UNION/**/SELECT` and keyword splitting like `UN/**/ION` |
| Whitespace collapse + lower-casing | Tabs/newlines/odd spacing, `UnIoN` |

Signatures run against every normalized variant; a match in any variant counts once.

### 2. Signature catalog (regular expressions)

47 signatures, each with an ID, category, weight (1-100), and description. Run `python main.py signatures` to list them all.

| Category | Examples of what is matched |
|---|---|
| **Tautology** | `' OR '1'='1`, `OR 1=1`, `' OR ''='`, `OR TRUE`, bare `1=1` |
| **Union-based** | `UNION [ALL] SELECT`, `SELECT NULL,NULL`, `ORDER BY n--` |
| **Subquery / Data Extraction** | `(SELECT … FROM …)`, standalone `SELECT … FROM`, `GROUP_CONCAT(` |
| **Stacked Queries** | `; DROP`, `; INSERT`, `; --` |
| **Comment Truncation** | `'--`, `') #`, `-- `, unterminated `/*` |
| **Error-based** | `extractvalue(`, `updatexml(`, `floor(rand(`, `convert(int,` |
| **Boolean-based Blind** | `AND SUBSTR((SELECT …`, `ASCII(SUBSTR(`, `CASE WHEN … THEN` |
| **Time-based Blind** | `SLEEP(`, `pg_sleep(`, `BENCHMARK(`, `WAITFOR DELAY`, huge `randomblob(` |
| **Destructive / DML / DDL** | `DROP TABLE`, `DELETE FROM … WHERE`, `INSERT INTO … VALUES`, `UPDATE … SET x=`, `ALTER`, `GRANT` |
| **Out-of-band / System Access** | `LOAD_FILE(`, `INTO OUTFILE`, `xp_cmdshell`, `UTL_HTTP`, UNC paths, `ATTACH DATABASE` |
| **Reconnaissance** | `information_schema`, `sqlite_master`, `@@version`, `database()` |
| **Obfuscation / Evasion** | inline `/**/`, `/*!…*/`, long hex literals, `CHAR(…)` string building, control characters |

Signatures are written to limit false positives on ordinary prose. For example, `DELETE FROM` only matches when followed by an identifier and then `WHERE`, `;`, a comment marker, or end of input. Overlapping matches are suppressed: `BOOL-01` is dropped when a more specific tautology signature also matched.

### 3. Heuristics

Non-regex checks that add context (listed as `HEUR-*`):

* URL-encoded or multiply-encoded payloads, and Unicode compatibility characters, when something else also matched
* SQL keyword density (3+ distinct strong keywords)
* Unbalanced quotes next to SQL-like tokens (so `O'Brien` alone stays `SAFE`)
* Metacharacter density
* Alternating-case keywords (`SeLeCt`)

### 4. Scoring and risk levels

1. For each category, take the highest signature weight and add **+3 per extra match in that category (max +9)**.
2. Sort the category scores in descending order and combine them with diminishing factors **1.0, 0.5, 0.3, 0.2, 0.1** (0.05 beyond that).
3. Round and cap at 100.

Worked example, `admin' --` (output of `python main.py analyze "admin' --"`):

| Finding | Category | Weight |
|---|---|---|
| `CMT-01` Quote followed by comment | Comment Truncation | 60 |
| `CMT-02` SQL line comment | Comment Truncation | 15 |
| `HEUR-QUOTE` Unbalanced quote | Heuristic | 15 |

* Comment Truncation: 60 + 3 (one extra match) = 63 → × 1.0 = **63**
* Heuristic: 15 → × 0.5 = **7.5**
* Total 70.5 → rounded to **70** → `HIGH`

| Score | Level |
|---|---|
| 0 | `SAFE` |
| 1-29 | `LOW` |
| 30-59 | `MEDIUM` |
| 60-84 | `HIGH` |
| 85-100 | `CRITICAL` |

The weights and thresholds are design choices made for this demo, not an industry standard. Tune them for your own data.

### 5. Classification

The *primary class* is the category of the highest-weighted non-heuristic finding. The report also lists the attack *families* (In-band, Inferential (Blind), Out-of-band, plus Impact/Recon/Evasion) and category-specific remediation advice.

---

## Vulnerable vs. secure: parameterization

**Vulnerable**: the input becomes part of the SQL text.

```python
query = (
    "SELECT id, username, role FROM users "
    f"WHERE username = '{username}' AND password_hash = '{pw_hash}'"
)
cursor.execute(query)
```

**Secure**: the SQL text is fixed; values travel separately as bound parameters.

```python
cursor.execute(
    "SELECT id, username, role FROM users WHERE username = ? AND password_hash = ?",
    (username, pw_hash),
)
```

With a placeholder the database parses and plans the statement *first*, then binds values as data. A value such as `admin' --` is just a string that matches no username, so it cannot change the query structure.

Principles shown by the demo:

1. **Always use placeholders for values** (`?` in `sqlite3`; `%s`/`%(name)s` in other drivers).
2. **Placeholders cannot parameterize identifiers** (table or column names, `ORDER BY` columns). For those, map user choices to a hard-coded allow-list.
3. **Parameterization is not escaping.** It prevents injection but not application semantics: in the search endpoint, `%` and `_` are still `LIKE` wildcards, so the secure code escapes them and uses `ESCAPE '\'`.
4. **Defense in depth:** least-privilege database accounts, generic error messages (log details server-side), statement timeouts, input validation, monitoring and, optionally, a WAF. None replaces parameterized queries.
5. **Stored procedures and ORMs are not automatically safe**: they are safe only when they bind parameters rather than concatenating strings internally.

---

## Sandbox safety measures

The vulnerable endpoint is intentionally exploitable, so the sandbox is locked down:

* In-memory database only, rebuilt for every run; no files are read or written.
* SQLite **authorizer** denies `ATTACH`, `DETACH`, `PRAGMA`, and the functions `load_extension`, `randomblob`, `zeroblob`, `readfile`, `writefile`.
* A **progress handler** aborts any query running longer than 2 seconds (for example, an infinite recursive query).
* At most 50 rows are fetched per query.
* Stacked statements are refused by default. `--allow-stacked` only splits the SQL into separate statements to simulate a permissive driver, and it is still limited to the in-memory sandbox.

Because of the function deny-list, the sandbox rejects the `randomblob(...)` time-based payload. The detector still flags it.

---

## Limitations

* **Signature matching is not a security boundary.** It can miss novel or heavily obfuscated payloads (false negatives) and flag harmless text (false positives, e.g. a forum post literally containing `UNION SELECT`).
* Patterns are engine-agnostic and tuned to common textbook payloads. Engine-specific syntax may be missed.
* It analyses single values. It does not model second-order injection (payload stored now, executed later) or multi-parameter attacks.
* Only the SQLite behaviour is actually executed. Behaviour for MySQL, PostgreSQL or SQL Server is described, not simulated.
* **The real fix is parameterized queries.** Use detection for monitoring, alerting, logging and defense in depth.

---

## Extending the engine

Add a `_sig(...)` entry to the `SIGNATURES` list in `main.py`:

```python
_sig("RECON-03", "Example: pg_sleep probe", "Time-based Blind",
     r"\bpg_sleep\s*\(", 75, "Describes what it catches.")
```

* `target="decoded"` runs the pattern on the decoded (not comment-stripped, not lower-cased) text, which is useful for comment and control-character checks.
* `overridden_by=("TAUT-01",)` drops the match when a more specific signature also matched.
* Keep patterns bounded (e.g. `{0,200}`) to avoid catastrophic backtracking.
* Add a benign and a malicious entry to `SAMPLES`, then run `python main.py suite`.

New categories need an entry in the `CATEGORIES` dictionary (family and remediation text).

---

## Tested environment

The 31-sample `suite` passes, the nine `demo` scenarios run, and the sandbox restrictions were exercised on **Python 3.12.3**, **SQLite 3.45.1**, `rich` 15.0.0 and `click` 8.5.0. Other Python 3.10+ versions and library versions have not been tested here.

Behaviour worth knowing: on this Python/SQLite combination `cursor.execute()` raises `sqlite3.ProgrammingError` ("You can only execute one statement at a time") when given multiple statements. The code catches both `sqlite3.Error` subclasses and `sqlite3.Warning`, in case another Python version reports this case with a different exception class (not tested here).

---

## References

* OWASP Cheat Sheet Series – [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) (prepared statements with parameterized queries as the first defense option)
* OWASP Cheat Sheet Series – [Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html) (also notes that injection is category A05:2025 in the OWASP Top 10:2025)
* OWASP Cheat Sheet Series – [Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html) (allow-list validation is "not a complete defense")
* OWASP Community – [SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
* SQLite – [Authorizer action codes](https://www.sqlite.org/c3ref/c_alter_table.html) and [`sqlite3_set_authorizer`](https://www.sqlite.org/c3ref/set_authorizer.html)
* Python – [`sqlite3` module](https://docs.python.org/3/library/sqlite3.html)

License: provided for educational use. Add your preferred license before redistributing.
