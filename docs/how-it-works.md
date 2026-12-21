# How it works

```
source code ──► taint engine ──► findings ──► triage ──► exploit replay ──► repair loop
               (cross-file)      (CWE)       (score,     (sandbox,          (rules → LLM,
                                              citations)  payloads)          4-stage verifier)
```

## 1. Taint engine (`aiverify/detectors/security_detector.py`)

Each expression gets a value in the lattice `CLEAN < UNKNOWN < TAINTED`.
Statements are analysed in order; branches are analysed separately and joined.

- **Sources:** `input()`, `sys.argv`, `sys.stdin`, `socket.recv`; Flask/Django/FastAPI/aiohttp
  request data (`request.args`, `request.GET`, `self.request.POST`, `await request.post()` ...);
  parameters of route handlers and Django views (URL captures).
- **Sanitisers and guards:** `int()`, `shlex.quote`, `basename`, `escape`, ...;
  `if x not in ALLOWED: raise`, `startswith`, `fullmatch` and `isinstance` checks.
- **Interprocedural:** calls are analysed with the actual argument taint (context-sensitive,
  memoised summaries). With a folder, every module gets its own analysis and calls through
  `import`/`from ... import` (absolute and relative) are followed across files, keeping the
  original source and the call site as provenance.
- **Verdicts at sinks:** TAINTED → confirmed finding (e.g. `CommandInjection`, CRITICAL);
  UNKNOWN → risk finding (e.g. `OSCommand`, HIGH); CLEAN → nothing, except inherently
  dangerous APIs.

Classes: command, code, SQL and template injection, path traversal and tar-slip,
deserialisation, SSRF, XSS, open redirect, XXE, hard-coded secrets, JWT without
verification, disabled TLS verification, weak password hashing, insecure randomness for
secrets and Flask debug mode. Each finding carries a CWE id.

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
2. **security** – re-analysis shows the targeted findings gone and nothing new;
3. **behaviour** – Hypothesis-driven differential testing finds no input where the patched
   functions behave differently (minimal counterexamples are fed back to the LLM);
4. **exploit** – every payload variant that worked on the original fails on the patch
   (stops "fixes" that only strip spaces or block one encoding).
