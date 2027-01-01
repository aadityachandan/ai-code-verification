# How it works

```
source code ──► taint engine ──► findings ──► triage ──► exploit replay ──► repair loop
               (cross-file)      (CWE)       (score,     (sandbox,          (rules → LLM,
                                              citations)  payloads)          5-stage verifier)
```

## 1. Taint engine (`aiverify/detectors/taint/`)

Each expression gets a value in the lattice `CLEAN < UNKNOWN < TAINTED`.
Statements are analysed in order; branches are analysed separately and joined.

- **Sources:** `input()`, `sys.argv`, `sys.stdin`, `socket.recv`; Flask/Django/FastAPI/aiohttp
  request data (`request.args`, `request.GET`, `self.request.POST`, `await request.post()` ...);
  parameters of route handlers and Django views (URL captures).
- **AI models as sources:** what a model replies (`AI model output`, OWASP LLM05:2025) and the arguments a model
  chooses for agent and MCP tools (`AI tool argument`, OWASP LLM06:2025). Numbers validated by the tool schema and
  parameters injected by the framework (`Context`, `RunContext`) are not attacker-controlled.
- **Sanitisers and guards:** `int()`, `shlex.quote`, `basename`, `escape`, ...;
  `if x not in ALLOWED: raise`, `startswith`, `fullmatch` and `isinstance` checks.
- **Interprocedural:** calls are analysed with the actual argument taint (context-sensitive,
  memoised summaries). With a folder, every module gets its own analysis and calls through
  `import`/`from ... import` (absolute and relative) are followed across files, keeping the
  original source and the call site as provenance.
- **Objects:** each class records which attributes ever received attacker data. Methods, constructors,
  `super()`, inherited methods and classes from other modules are resolved, and the analysis repeats (up to
  three passes) until no new attribute is affected, so the order of methods does not matter.
- **Verdicts at sinks:** TAINTED → confirmed finding (e.g. `CommandInjection`, CRITICAL);
  UNKNOWN → risk finding (e.g. `OSCommand`, HIGH; MEDIUM when a path or an SQL text is only passed on); CLEAN → nothing, except inherently
  dangerous APIs.
- **Critical means an outsider was seen to control it.** A record that is looked up by key is of unknown origin, and command-line arguments
  or data without a known entry point are HIGH at most.
- **Safe for one purpose:** `safe_join()` makes a path safe but not the contents of the file, and text after `?` does not pick the site of a redirect.
  Such marks follow a value through variables and helper functions.
- **Fetched addresses:** when a function downloads whatever address its caller passes and nothing in the scanned code calls it, that is
  a medium `SSRFRisk`. If the code does call it, those calls decide. Checking only that an address starts with `https://` does not count as a check.

Classes: command and argument (option) injection, code, SQL and template injection, path traversal and tar-slip,
deserialisation, SSRF, XSS, open redirect, XXE, hard-coded secrets, JWT without
verification, disabled TLS verification, weak password hashing, insecure randomness for
secrets and Flask debug mode. Each finding carries a CWE id.

### Findings ruled out by proof (`aiverify/detectors/proof/`)

Code checks its input in a thousand styles, and no list of known-good patterns covers them:

```python
if set(host) - set(string.ascii_lowercase + "."):
    abort(400)
os.system("ping -c 1 " + host)
```

For every injection finding the prover follows the strings along each path to the call and asks the
[Z3](https://github.com/Z3Prover/z3) solver: *is there any input that passes the checks and still leaves its place?* The place
depends on the call: one word of a shell command, the quotes of an SQL string, one name inside a folder, the text of a page. If
Z3 answers that no such input exists, the finding is ruled out and listed as such (`ruled_out` in the JSON output).

- **It understands** string methods, regular expressions, character sets, lookup tables, loops over characters,
  comprehensions, conversions, `try`/`except`, and helper functions of the same file.
- **It never guesses.** Whatever it does not understand counts as "any string at all", so unclear code only makes a proof fail.
  An `assert` proves nothing, because `python -O` removes it.
- **All of Unicode is covered** with 155 letters: ASCII, plus one character for each group that Python's own text functions
  treat alike.
- **It assumes** a POSIX shell, that constants of a file are not changed from another file, and that annotations such as
  `name: str` are true.

Proofs are tested against Python itself: `tests/proof_fuzz.py` makes random programs, and whenever one is called safe it is run
with hundreds of inputs, none of which may leave its place.

## 2. Triage (`aiverify/triage/`)

`score = CWE impact × source reachability × path factor`, each factor explained in a
rationale. Explanations are retrieved with BM25 from a CWE/OWASP knowledge base and every
citation is checked against the retrieved passages (an LLM may only reword them).

## 3. Exploit confirmation (`aiverify/verifier/exploit*.py`)

The code runs in a subprocess where sources return attack payloads and sinks are
recorders, so nothing dangerous happens. A finding is **CONFIRMED** only when the recorded
argument proves the attack survived: the shell would run an injected command (a
quote-aware tokenizer decides), the SQL text contains the tautology, the path escapes its
base directory, the outbound URL points at the cloud metadata host, the template source
contains `{{ 7*7 }}`, the HTML response contains `<script>` unescaped, and so on.
Payloads only passed into a function directly give **CONDITIONAL**.

## 4. Verified repair (`aiverify/repair/`, `aiverify/verifier/patch_verifier.py`)

Rule-based fixes are tried first, then an LLM with structured JSON output and the
verifier's feedback on each failed attempt. A candidate is **VERIFIED** only if:

1. **syntax** – it parses;
2. **program** – it is still the same program: no function, web address, setting or input is gone, it uses no invented
   module or undefined name, and no query lacks its value;
3. **security** – re-analysis shows the targeted findings gone and nothing new, and a hardcoded secret is neither left
   in the file nor replaced by another fixed text;
4. **behaviour** – Hypothesis-driven differential testing finds no input where the patched
   functions behave differently (minimal counterexamples are fed back to the LLM). Input that makes the original
   crash (`"ping " + 5`) is left out, because nobody can rely on it;
5. **effect** – the patch still does its job. Both programs get the same harmless input, and the commands, queries, file
   names, addresses and pages they produce are compared (`verifier/effects.py`). `ping -c 1 x` and `["ping", "-c", "1", "x"]` are the
   same command; `WHERE name = 'x'` and `WHERE name = ?` with `x` are the same query. A patch that runs `echo done` instead, reads
   another table or refuses everybody is rejected;
6. **exploit** – when an attack works on the original, the patch is attacked with every payload
   variation and with payloads built from the patch's own checks (`verifier/attacks.py`): constants in
   `startswith`/`endswith`/`in` tests, text matching an unanchored regular expression, and sibling folders
   of the allowed one. All must fail. A patch that crashes on every input is inconclusive, not safe.

A fix may refuse some input or treat special characters differently: that is often its purpose. So the behaviour check accepts
this where the effect check has shown that the job is still done. If only values from a list inside the patch still work, the result
is PARTIAL with the question whether the list is right, because only the developer can know.

The report has a status for the file and one for every finding. When a fix fails a check, the findings are fixed again one by
one and only the fixes that pass are kept.

A finding that turns from "attacker input reaches `os.system`" into "`os.system` is called with cleaned
input" counts as resolved only if this last stage passes, because static analysis cannot tell whether the
cleaning suits the sink.

## Sandbox modes (`aiverify/verifier/sandbox.py`)

| Mode | What it is |
|---|---|
| `process` (default) | A separate Python process in a temporary folder with dangerous calls replaced by recorders. Not a security boundary |
| `docker` | A throwaway container: no network, read-only root, `noexec` scratch folder, no capabilities, `no-new-privileges`, unprivileged user, memory/CPU/process limits |

Choose with `--sandbox docker` or `AIVERIFY_SANDBOX=docker`. If Docker is not available the check fails;
it never falls back.
