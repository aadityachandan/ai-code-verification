"""Source of the knowledge base. Run `python -m triage.kb.build_kb` to regenerate knowledge.json.

Entries are original summaries written for this project; each cites the
authoritative page (MITRE CWE, OWASP Cheat Sheet Series, Python docs) it is based on.
"""
import json
import os

CWE_URL = "https://cwe.mitre.org/data/definitions/{}.html"
OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/{}.html"

E = []


def add(cwe, title, section, text, url, source):
    E.append({"id": f"{cwe}:{section}:{len([e for e in E if e['cwe'] == cwe])}",
              "cwe": cwe, "title": title, "section": section, "text": " ".join(text.split()),
              "url": url, "source": source})


# --- CWE-78 OS command injection -------------------------------------------------
t = "OS Command Injection"
add("CWE-78", t, "definition", """A program builds an operating-system command from
external input and runs it through a shell or process API. Shell metacharacters such
as ; | & $( ) and backticks let an attacker append or substitute commands, so the
process runs whatever the attacker wants with the program's privileges.""",
    CWE_URL.format(78), "MITRE CWE-78")
add("CWE-78", t, "python", """In Python the dangerous calls are os.system, os.popen,
subprocess.run/call/Popen/check_output with shell=True, and any subprocess call where
the attacker chooses the executable. Passing a list of arguments with shell=False keeps
the input as a single argument and avoids shell parsing.""",
    "https://docs.python.org/3/library/subprocess.html#security-considerations",
    "Python docs: subprocess security considerations")
add("CWE-78", t, "fix", """Prefer a library API over spawning a command at all. If a
process is needed, call subprocess.run([...], shell=False) with a fixed executable and
pass user data only as arguments. Validate input against an allowlist (for example a
hostname regex or a set of permitted values). shlex.quote is a last resort when a shell
string is unavoidable.""",
    OWASP.format("OS_Command_Injection_Defense_Cheat_Sheet"),
    "OWASP OS Command Injection Defense Cheat Sheet")

# --- CWE-88 argument injection ---------------------------------------------------
t = "Argument Injection"
add("CWE-88", t, "definition", """A program is started without a shell, but untrusted input becomes one
of its arguments. If the value starts with a dash the program reads it as an option instead of data,
and some options run commands or write files (git --upload-pack, ssh -oProxyCommand, tar --to-command).""",
    CWE_URL.format(88), "MITRE CWE-88")
add("CWE-88", t, "fix", """Put "--" before untrusted operands where the program supports it, reject values
that start with a dash, or check the value against an allowlist or strict pattern. An argument list
instead of a shell string stops command injection but not argument injection.""",
    CWE_URL.format(88), "MITRE CWE-88")

# --- CWE-95 eval injection ---------------------------------------------------
t = "Eval Injection"
add("CWE-95", t, "definition", """Code that passes externally influenced text to a
dynamic evaluation function such as eval or exec lets an attacker run arbitrary code in
the interpreter, with full access to the process, its files and its credentials.""",
    CWE_URL.format(95), "MITRE CWE-95")
add("CWE-95", t, "python", """Python's eval and exec execute any expression or statement,
and attempts to sandbox them by restricting __builtins__ can be bypassed through object
introspection (for example walking __subclasses__). compile followed by exec is equally
dangerous.""",
    "https://docs.python.org/3/library/functions.html#eval", "Python docs: eval")
add("CWE-95", t, "fix", """Never evaluate untrusted text. To parse Python literals
(numbers, strings, lists, dicts) use ast.literal_eval; to parse data use json.loads; for
arithmetic expressions write a small parser over the ast module or use a dedicated
expression library. Map user choices to functions through an explicit dictionary
instead of evaluating names.""",
    "https://docs.python.org/3/library/ast.html#ast.literal_eval", "Python docs: ast.literal_eval")

# --- CWE-89 SQL injection -----------------------------------------------------
t = "SQL Injection"
add("CWE-89", t, "definition", """A SQL query is built by concatenating or formatting
external input into the query text. Quotes and SQL syntax in the input change the
meaning of the query, letting an attacker read or modify any data the database user can
reach, bypass authentication, or in some databases run commands.""",
    CWE_URL.format(89), "MITRE CWE-89")
add("CWE-89", t, "python", """In Python the risky pattern is cursor.execute(query) where
the query was built with +, f-strings, % or str.format. DB-API drivers such as sqlite3
and psycopg accept parameters separately: cursor.execute("SELECT * FROM users WHERE
id = ?", (user_id,)). SQLAlchemy text() and Django raw()/extra() are also sinks when
given formatted strings.""",
    "https://docs.python.org/3/library/sqlite3.html#sqlite3-placeholders",
    "Python docs: sqlite3 placeholders")
add("CWE-89", t, "fix", """Use parameterized queries (prepared statements) for every
value, or an ORM query builder. Identifiers such as table or column names cannot be
parameters, so choose them from an allowlist. Run the application with a least-privilege
database account.""",
    OWASP.format("SQL_Injection_Prevention_Cheat_Sheet"), "OWASP SQL Injection Prevention Cheat Sheet")

# --- CWE-22 path traversal ------------------------------------------------------
t = "Path Traversal"
add("CWE-22", t, "definition", """A file path is built from external input without
confining it to an intended directory. Sequences such as ../ or an absolute path let
an attacker read or overwrite files elsewhere on the system, such as configuration,
keys or source code.""",
    CWE_URL.format(22), "MITRE CWE-22")
add("CWE-22", t, "python", """Python sinks include open, pathlib.Path.read_text and
write_text, os.remove, shutil functions, and web helpers like flask.send_file. Note that
os.path.join discards earlier parts when a later part is absolute, so joining a base
directory with user input does not by itself confine the path.""",
    "https://docs.python.org/3/library/os.path.html#os.path.join", "Python docs: os.path.join")
add("CWE-22", t, "fix", """Resolve the final path and verify it stays inside the base
directory: p = (BASE / name).resolve(); require p.is_relative_to(BASE.resolve()). Or
reduce the name to its basename, or map user input to file IDs from an allowlist. In
Flask prefer send_from_directory, which performs this check.""",
    OWASP.format("Input_Validation_Cheat_Sheet"), "OWASP Input Validation Cheat Sheet")

# --- CWE-502 deserialization ------------------------------------------------------
t = "Deserialization of Untrusted Data"
add("CWE-502", t, "definition", """Deserializing attacker-supplied bytes with a format
that can reconstruct arbitrary objects lets the attacker trigger code during loading,
typically achieving remote code execution.""",
    CWE_URL.format(502), "MITRE CWE-502")
add("CWE-502", t, "python", """pickle, cPickle, dill, shelve, jsonpickle, marshal and
joblib/torch.load (which use pickle) can execute code while loading because objects may
define __reduce__. yaml.load with the default or full Loader can construct arbitrary
Python objects.""",
    "https://docs.python.org/3/library/pickle.html", "Python docs: pickle (security warning)")
add("CWE-502", t, "fix", """Use a data-only format such as JSON for anything that crosses
a trust boundary. For YAML use yaml.safe_load or SafeLoader. If pickle is unavoidable,
sign the data with an HMAC and verify it before loading, and only load data your own
service produced.""",
    OWASP.format("Deserialization_Cheat_Sheet"), "OWASP Deserialization Cheat Sheet")

# --- CWE-798 hardcoded credentials -----------------------------------------------
t = "Use of Hard-coded Credentials"
add("CWE-798", t, "definition", """Passwords, API keys, tokens or private keys are
embedded in source code. Anyone with access to the repository, a package, a container
image or the version history can recover them, and rotating them requires a code change.""",
    CWE_URL.format(798), "MITRE CWE-798")
add("CWE-798", t, "fix", """Load secrets at runtime from environment variables or a
secrets manager (for example os.environ["API_KEY"]), keep .env files out of version
control, and rotate any credential that was ever committed, since removing it from the
latest commit does not remove it from history. Secret scanning in CI catches regressions.""",
    OWASP.format("Secrets_Management_Cheat_Sheet"), "OWASP Secrets Management Cheat Sheet")

# --- correctness CWEs -------------------------------------------------------------
add("CWE-369", "Divide By Zero", "definition", """A division or modulo whose divisor can
be zero raises ZeroDivisionError in Python, crashing the request or process if it is not
handled. Guard the divisor or handle the exception explicitly, and decide what the
correct result is rather than substituting a different divisor.""",
    CWE_URL.format(369), "MITRE CWE-369")
add("CWE-835", "Infinite Loop", "definition", """A loop whose exit condition can never
be met consumes CPU forever and can be used for denial of service when attacker input
controls it. Make sure every loop changes the state its condition depends on, or add
an iteration bound.""",
    CWE_URL.format(835), "MITRE CWE-835")
add("CWE-129", "Improper Validation of Array Index", "definition", """An index derived
from data is used without checking it lies inside the sequence. In Python this raises
IndexError, and negative indices silently read from the end. Validate the index range or
iterate directly over the elements.""",
    CWE_URL.format(129), "MITRE CWE-129")
add("CWE-390", "Detection of Error Condition Without Action", "definition", """An
exception is caught and ignored (an except block containing only pass). Failures become
invisible, data may be left inconsistent, and security checks that raise can be
silently bypassed. Log the error, handle it, or let it propagate.""",
    CWE_URL.format(390), "MITRE CWE-390")
add("CWE-396", "Declaration of Catch for Generic Exception", "definition", """Catching
Exception or using a bare except hides unrelated bugs and can swallow KeyboardInterrupt
or SystemExit. Catch the specific exception types the code can actually handle.""",
    CWE_URL.format(396), "MITRE CWE-396")
add("CWE-595", "Comparison of Object References Instead of Object Contents", "definition",
    """Using is or == against None, True or literals the wrong way can give surprising
results. Compare with None using is None, and compare values with == rather than is.""",
    CWE_URL.format(595), "MITRE CWE-595")

if __name__ == "__main__":
    out = os.path.join(os.path.dirname(__file__), "knowledge.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(E, f, indent=1)
    print(f"wrote {len(E)} entries to {out}")
