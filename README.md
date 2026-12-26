# 🚀 AI Code Verification & Automated Repair System
    
<p align="center">
<b>🔍 Detect • 🧠 Analyze • 🛠️ Repair • 🛡️ Secure Python Code</b><br>
<i>AST-based static analysis with taint tracking and intelligent fixing</i>
</p>

<p align="center">
<a href="https://aadityachandan.github.io/ai-code-verification/"><b>📖 Documentation &amp; technical report</b></a>
</p>

<p align="center">
<img src="https://raw.githubusercontent.com/aadityachandan/ai-code-verification/main/docs/demo.gif" alt="Demo: a SQL injection is found, the exploit is confirmed in the sandbox, and the fix is verified" width="800">
</p>
    
---
    
## 📌 Overview
    
The **AI Code Verification & Automated Repair System** is a security-focused static analysis tool that detects **bugs, vulnerabilities, and unsafe coding patterns** in Python programs.
    
 Unlike traditional linters, this system performs **taint analysis**, allowing it to track how user input flows through code and identify real-world security threats.
    
---
    
## 🧠 Key Features
    
### 🔍 AST-Based Analysis
- Uses Python Abstract Syntax Tree (AST)
- No code execution → **safe by design**
- Deep structural code understanding
    
---
    
### 🔥 Taint Analysis (Core Innovation)
    
Tracks unsafe data flow from **source → propagation → sink**
    
```python
a = input()
b = a
c = b
eval(c)
```
    

✔ Identifies `c` as user-controlled<br>✔ Flags `eval(c)` as **critical vulnerability**
 
---
 

### 🛡️ Security Detection
 
🔴 Critical Vulnerabilities
 

*   `eval(user_input)`
     
*   `exec(user_input)`
     
*   `os.system(user_input)` → Command Injection
     
*   SQL Injection
     
*   Path Traversal
     
*   `pickle.loads(user_input)`
     

🟡 Risky Patterns
 

*   `eval(variable)`
     
*   Dynamic file paths
     
*   SQL query concatenation
     

---
 

### 🐞 Bug Detection
 

*   Division by zero
     
*   Infinite loops
     
*   Index out-of-bounds
     
*   Empty `except` blocks
     
*   Overly broad exception handling
     

---
 

### 🛠️ Automated Code Repair
 
❌ Vulnerable Code
 

    user_input = input()
    result = eval(user_input)

✅ Safe Fix
 

    import ast
    
    user_input = input()
    result = ast.literal_eval(user_input)

✔ Eliminates code execution risk<br>✔ Preserves functionality
 
---
 

### ✅ Verified Repair Loop (Agentic)

Every fix, whether it comes from the rule engine or the LLM, has to **prove** it is correct before it is accepted:

```
issues ──► Attempt 0: rule-based AST rewrite ──► verify ──► VERIFIED? ── yes ──► done
                                                    │ no
                                                    ▼
           Attempt 1..N: LLM structured JSON patch ◄── verifier feedback (why it failed)
                                                    │
                                                    ▼
                                                 verify ──► best candidate wins
```

| Stage | What it checks |
|-------|----------------|
| 1. Syntax | The patched file parses |
| 2. Security | Re-running the static analyser shows every targeted issue is gone and **no new issue types** were introduced |
| 3. Behaviour | **Differential property-based testing**: Hypothesis generates inputs for every top-level function, runs the original and patched versions in a sandboxed subprocess (dangerous calls such as `os.system`, `subprocess`, file writes and sockets are stubbed out; timeout; empty env), and compares the results. Divergences are reported with a minimal counterexample |
| 4. Exploit | The attack that works on the original, up to about 20 variations that beat common incomplete fixes, and **payloads built from the patch's own checks** (a `startswith("https://api.example.com")` check is attacked with `https://api.example.com@169.254.169.254/`) must all fail |

Each result is labelled **VERIFIED** (all stages pass), **PARTIAL** (safer, but not every check passed) or **REJECTED** (the original code is kept). When the LLM's patch is rejected, the verifier's report, including counterexamples, is sent back to it for the next attempt.

> By default the code under test runs in a separate process with dangerous calls replaced, which is **not** a
> security boundary. For code you do not trust use `aiverify --sandbox docker` (or `AIVERIFY_SANDBOX=docker`):
> a throwaway container with no network, a read-only file system, no capabilities, an unprivileged user and
> memory, CPU and process limits. It never falls back to the weaker mode.

### Does "verified" mean anything?

[`benchmark/badfix`](benchmark/badfix/catalog.py) holds 122 fixes that look right but still let an attack
through (a deny-list that misses newlines, `html.escape` in front of a shell, a folder check that
`uploads_private` passes) and 48 that work. Every label is proven against the real shell, SQLite, file
system, Flask, Django, Jinja or browser. On the 51 written after the checker was finished:

| Check | Bad fixes accepted | Good fixes accepted |
|---|---|---|
| Bandit reports nothing any more | 17/35 (49%) | 11/16 |
| aiverify's re-scan alone | 2/35 (6%) | 6/16 |
| Attacks alone | 2/35 (6%) | 16/16 |
| **Re-scan and attacks (what VERIFIED requires)** | **0/35** | **6/16** |

So a VERIFIED label is hard to get wrongly, at a price: 10 of 16 good fixes written in styles the scanner does
not recognise were not accepted. [Full results](benchmark/results/BADFIX.md).

---

### 📊 Risk Scoring System
 
Each issue is evaluated based on:
 

*   Severity
     
*   Confidence
     
*   Taint involvement
     

Example:
 

    Original Score: 12.53
    Fixed Score:    51.05
    Improvement:    +38.52

---
 

## 🎨 User Interface
 
Built using **Streamlit**
 

*   Interactive code editor
     
*   Real-time vulnerability detection
     
*   Fix suggestion panel
     
*   Risk score visualization
     
*   Clean dark-themed UI
     

---
 

## 🧱 Project Structure
 

    ai-code-verification-system/
    │
    ├── app.py                 # `python app.py ...` shim for the CLI
    ├── ui.py                  # Streamlit UI (with taint-flow graph)
    ├── aiverify/              # the installable package
    │   ├── cli.py             # `aiverify` command
    │   ├── detectors/         # Taint engine (cross-file) + bug detection
    │   ├── analyzer/engine.py # Runs all detectors; project-wide analysis
    │   ├── repair/            # Rule fixes, LLM patches, agentic repair loop
    │   ├── verifier/          # Syntax / security / behaviour / exploit stages
    │   ├── triage/            # Exploitability scoring + cited explanations
    │   ├── api/               # FastAPI server
    │   └── utils/             # Scoring, SARIF, PR baseline mode
    ├── benchmark/             # Labelled corpus, CVE + real-app evaluations
    ├── docs/                  # MkDocs site (incl. technical report)
    │
    ├── examples/              # Sample vulnerable code
    ├── tests/                 # pytest suite (run in GitHub Actions CI)
    │
    ├── requirements.txt
    └── README.md

---
 
## ⚙️ Installation

```bash
git clone https://github.com/aadityachandan/ai-code-verification.git
cd ai-code-verification
pip install -r requirements.txt
```

---
 

## ▶️ Run the Application
 

    streamlit run ui.py

Command line:

    python app.py examples/test_os_command.py            # rules + AI repair
    python app.py examples/ --no-ai --json               # rules only, JSON output

Set `GEMINI_API_KEY` in `.env` to enable AI repair. The model can be changed with `GEMINI_MODEL` (default `gemini-3.5-flash`).

## 📈 Benchmark vs Bandit

The tool is measured on a labelled corpus of 116 cases across 6 CWE classes. 34 of the cases are
a **held-out set** written after the detector and never used to tune it. Details are in
[benchmark/README.md](benchmark/README.md).

Held-out results:

| Tool | Precision | Recall | F1 | FP rate |
|---|---|---|---|---|
| Phase 1 detector | 100.0% | 45.5% | 62.5% | 0.0% |
| **Phase 2 taint engine** | **90.0%** | **81.8%** | **85.7%** | **16.7%** |
| Bandit 1.9.4 | 81.0% | 77.3% | 79.1% | 33.3% |

    python -m benchmark.run

---

## 🔬 Taint Analysis Engine (Phase 2)

`detectors/security_detector.py` is a flow-sensitive, interprocedural taint engine:

- **Three-point lattice:** CLEAN (constant or sanitised) < UNKNOWN (e.g. a parameter of
  unknown origin) < TAINTED (attacker-controlled). A TAINTED value reaching a sink is a confirmed
  **CRITICAL** finding. An UNKNOWN value gives a lower-confidence *risk* finding.
- **Sources:** `input()`, `sys.argv`, `sys.stdin`, Flask/Django `request.*`, `socket.recv`.
- **Sinks:**
  - code execution: `eval`, `exec`
  - shell commands: `os.system`, `os.popen`, `subprocess(shell=True)`
  - SQL: `execute`, `raw`, `text`
  - file paths: `open`, `pathlib`, `send_file`
  - deserialization: `pickle`, `marshal`, `yaml.load`, `jsonpickle`
- **Sanitisers and guards:** `int()`, `shlex.quote`, `os.path.basename`, and allowlist or
  `startswith` checks that raise or return.
- **Flow-sensitive:** if/else branches are joined, loops are iterated, and `with`/`try` blocks are
  modelled. Calls into functions are analysed with the real argument taint
  (positional, keyword and return values).
- **Object-aware:** a value stored on `self` in one method is followed into the others, through
  constructors, inherited methods and classes imported from other modules.
- **MCP server:** `pip install "aiverify-scanner[mcp] @ git+https://github.com/aadityachandan/ai-code-verification"`, then `claude mcp add aiverify -- aiverify-mcp` (or add
  `aiverify-mcp` to any MCP client) lets AI coding tools scan and check the code they write. It never runs submitted
  code unless you opt in, and then only in Docker. See [docs/mcp.md](docs/mcp.md).
- **AI agents:** a model's reply and the arguments of agent or MCP tools count as attacker-controlled, because a
  prompt injection can steer them (OpenAI, Anthropic, Gemini, LiteLLM, Ollama, LangChain, LlamaIndex, CrewAI,
  AutoGen, Pydantic AI, smolagents, OpenAI Agents, MCP). `--confirm` replays a hijacked model to prove it.
- **Option injection:** `["git", "clone", url]` has no shell, but a `url` starting with `-` is read as an option;
  reported for programs whose options can run commands or write files.
- **Hardcoded secrets** are found by variable name and by known token formats (GitHub, Stripe,
  AWS, Slack, PEM, Bearer).
- Every finding carries a **CWE** ID.

**SARIF / CI integration:**

    python app.py src/ --scan-only --sarif results.sarif --fail-on high

This writes SARIF 2.1.0, which GitHub code scanning displays as alerts (upload it with
`github/codeql-action/upload-sarif`). The command exits 1 if there are findings at or above the
`--fail-on` severity.

---

## 📦 Install & Use (Phase 4)

```bash
pip install "git+https://github.com/aadityachandan/ai-code-verification"            # CLI only
pip install "aiverify-scanner[ai,api] @ git+https://github.com/aadityachandan/ai-code-verification"  # + LLM repair + REST API
```

### CLI

```bash
aiverify src/ --scan-only                      # scan files and folders
aiverify src/ app.py --scan-only -q --exclude "tests" --exclude "migrations"
aiverify src/ --scan-only --sarif out.sarif --fail-on high   # CI gate + GitHub code scanning
aiverify bad.py --no-ai                        # rule-based repair, verified
aiverify bad.py                                # + Gemini repair loop (needs GEMINI_API_KEY)
```

Silence a reviewed finding inline with `# aiverify: ignore` (all findings on that line) or
`# aiverify: ignore[CommandInjection]` (one type). Bandit's `# nosec` is honoured too.

### REST API

```bash
aiverify-api                                   # http://127.0.0.1:8000/docs (OpenAPI)
curl -X POST localhost:8000/v1/scan -H 'content-type: application/json' \
     -d '{"code": "import os\nos.system(input())\n"}'
```

| Endpoint | Purpose |
|---|---|
| `GET /health` | Status, version, and whether code execution or AI are enabled |
| `POST /v1/scan` | Findings with CWE, severity, confidence and score (never executes code) |
| `POST /v1/scan/sarif` | Same as `/v1/scan`, returned as SARIF 2.1.0 |
| `POST /v1/repair` | Verified repair: diff, attempt history and per-stage checks |
| `GET /v1/scans`, `GET /v1/scans/{id}` | Scan history (SQLite; stores a SHA-256 of the code, never the code itself) |

Configure it with environment variables:

- `AIVERIFY_API_KEY`: require an `X-API-Key` header.
- `AIVERIFY_MAX_CODE_BYTES`: request size limit.
- `AIVERIFY_DB`: database path.
- `AIVERIFY_ALLOW_EXECUTION=1`: allow behaviour checks. These **run submitted code** in the
  sandbox, so they are **off by default** and should only be enabled in an isolated container.

### Docker

```bash
docker build -t aiverify . && docker run --rm -p 8000:8000 aiverify
docker compose up --build                       # API with a read-only filesystem, no capabilities, memory/PID limits
docker compose --profile ui up --build          # + Streamlit UI on :8501
```

### GitHub Action

```yaml
- uses: aadityachandan/ai-code-verification@main
  id: aiverify
  with:
    path: src
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3     # findings appear in the Security tab and on PRs
  if: always()
  with:
    sarif_file: ${{ steps.aiverify.outputs.sarif-file }}
```

### pre-commit

```yaml
repos:
  - repo: https://github.com/aadityachandan/ai-code-verification
    rev: main
    hooks:
      - id: aiverify
```

---

## 🎯 Exploitability Triage & Grounded Explanations (Phase 5)

Not every finding is equally urgent. `--triage` ranks findings by how exploitable they
are and explains each one with cited sources:

```bash
aiverify app/ --scan-only --triage                 # rank + explain
aiverify app/ --scan-only --min-score 7 --fail-on high   # only gate on likely-exploitable findings
aiverify app/ --scan-only --triage --explain-ai    # LLM wording, citations enforced
```

```
[CRITICAL] CommandInjection CWE-78 (line 9): Attacker-controlled input reaches os.system()
    Exploitability: 9.4/10 (likely exploitable)
      - Reachability 1: request.args: HTTP request data: controllable by any remote client
      - Data flow: request.args -> host -> cmd -> os.system() (line 9)
      - Context: inside web request handler ping()
    Why it matters: A program builds an operating-system command from external input ... [1]
      [1] MITRE CWE-78 - https://cwe.mitre.org/data/definitions/78.html
      [2] Python docs: subprocess security considerations - ...
      [3] OWASP OS Command Injection Defense Cheat Sheet - ...
[HIGH] OSCommand CWE-78 (line 12): Use of os.system() is dangerous; prefer a safer API
    Exploitability: 1.0/10 (unlikely)
      - Reachability 0.1: only constant or sanitised data reaches this API
```

- **Source provenance and attack paths.** The taint engine records *which* source reaches each sink
  (through assignments, function parameters, return values and `from x import y as z` aliases),
  and the shortest source-to-sink path through the flow graph is reported.
- **Explainable scoring** (`triage/exploitability.py`): score = impact of the CWE × attacker
  reachability of the source (HTTP request > socket > stdin > argv/`input()`; unverified values
  weigh more inside web handlers; constant data almost nothing) × a small path-length factor. Every
  factor appears in the rationale, so a ranking can be audited rather than trusted.
- **Retrieval-grounded explanations** (`triage/retriever.py`, `triage/explain.py`): a dependency-free
  BM25 index over a CWE/OWASP/Python-docs knowledge base (`triage/kb/`, written for this project, each
  entry linking its source). Without an LLM the explanation is extractive and fully cited. With
  `--explain-ai`, Gemini may only use the retrieved passages and must cite them; answers with
  missing or out-of-range citations are discarded in favour of the extractive text.
- Available in the CLI, the REST API (`triage` is on by default for `/v1/scan`; `explain_with_ai`
  is honoured only when the server allows AI), SARIF (`rank`, exploitability and reference URLs, so
  GitHub sorts alerts by it) and the Streamlit UI.

**Evaluation** ([benchmark/results/TRIAGE.md](benchmark/results/TRIAGE.md), `python -m benchmark.triage_eval`):

| Held-out split | ROC AUC | Average precision |
|---|---|---|
| Ranking by severity + confidence | **0.929** | **98.4%** |
| Ranking by exploitability | 0.849 | 96.4% |

BM25 retrieves a passage for the correct CWE first for 96% of the distinct finding texts, with the
CWE id withheld from the query. Caveats: the corpus is small and the detector is already precise,
so there is little noise to rank away (3 noise findings on the held-out split, 8 overall). **Severity now ranks
better than the exploitability score**, here and over all cases (0.839 vs 0.818): as the engine learned to give uncertain
findings a lower severity, the score lost its early advantage. What it still adds is the written reasons. The model also deliberately rates local `input()`/`argv` flows below remote HTTP flows, so the 7+ "likely
exploitable" band keeps only web-reachable findings.

---

## 🌍 Real-world validation and web coverage (Phase 6)

| Evaluation | Result |
|---|---|
| Labelled corpus, held-out split (142 cases, 11 CWE classes) | **F1 90.9%** vs Bandit 79.1% (93.0% since a false alarm seen in this split was fixed; 90.9% is the last untouched score) |
| Deliberately vulnerable apps (pygoat, dvpwa, vulpy; hand-labelled) | **13/13 found, 2 false positives** vs Bandit 11/13 with 6 (2 of the 13 were labelled after aiverify found them) |
| AI agent code (25 held-out programs, scored once) | **15/15 found, 0/10 false alarms** vs Bandit 11/15 and 4/10, Semgrep 8/15 and 2/10; 13/15 proven by replay. Small set by the scanner's author |
| Exploit replay in the sandbox | **69/72 findings confirmed (96%), 0 false confirmations** |
| Plausible but wrong fixes accepted as VERIFIED (35 held out) | **0/35**, vs 17/35 when trusting a Bandit re-scan; 6/16 good fixes accepted |
| Verified repair, rules only (no LLM) | **55/85 verified (65%)**; exploit eliminated in 52/52 replayable cases |
| Verified repair, rules then Gemini (held-out split, up to 3 attempts) | **16/22 verified**, vs 14/22 with rules alone ([how this was counted](benchmark/results/REPAIR_ai3.md)) |
| Known CVEs from the GitHub Advisory Database (266 advisories, files changed by the fix) | detected **47%** vs Bandit 40%; localized **35%** vs 26%; fix-sensitive **18%** vs 11%; path traversal **62% vs 2%**, SQL localized **45% vs 40%**; command injection still behind (18% vs 24% localized). Development set: its misses guided the scanner |

New in this phase:

- **Web classes:** SSRF, server-side template injection, XSS, open redirect, XXE, tar-slip,
  JWT without verification, disabled TLS checks, weak password hashing, insecure randomness,
  debug mode. Framework models for Flask, Django (function and class-based views),
  FastAPI and aiohttp, including route parameters.
- **Cross-file taint:** a folder is analysed as one project, so taint follows imports
  (absolute and relative) into other modules, with the original source and call site as
  provenance.
- **Exploit-confirmed findings** (`--confirm`) and an **exploit-replay stage** in the repair
  verifier: a patch that blocks one payload but not its bypass variants is rejected.
- **PR mode:** `--baseline origin/main` reports only new findings; `--markdown` writes a PR
  comment with verified patches; the GitHub Action can post it.
- **Package layout:** everything lives under `aiverify/` (ready for PyPI); `render.yaml`
  deploys a scan-only public demo; `mkdocs.yml` builds the docs site.

The first CVE run (detected 32% vs 40%) showed two blind spots: commands passed as variables
or through `bash -c`, and SQL built with f-strings/`%`/`+` and handed to project-specific
wrappers. Modelling both raised real-world detection to 41% and SQL localization from 20%
to 42% while the labelled false-positive rate and the real-app false positives stayed the
same. A later fix, for same-named methods in different classes being scanned only once, brought
detection to 44%, and following values through objects brought it to 46%. Command injection remains behind Bandit, which flags every `subprocess` call; see
`benchmark/results/REALWORLD.md`.

Reproduce: `python -m benchmark.run`, `python -m benchmark.exploit_eval`,
`python -m benchmark.realapps.evaluate`, `python -m benchmark.repair_eval --mode rules`.

### Web platform

Paste a GitHub address and get a scan of the whole repository, a page for each finding with the path of the attacker's input, a fix that
is checked by scanning the project again, and a pull request with one click. FastAPI, a background worker and
React with TypeScript. Repository code is read, never run. See [docs/platform.md](docs/platform.md).

![A finding with its fix](docs/platform-finding.png)

```bash
pip install "aiverify-scanner[api] @ git+https://github.com/aadityachandan/ai-code-verification"
aiverify-api   # http://127.0.0.1:8000
```

### Large projects and unknown libraries

- **Ten large open-source projects (1.28 million lines)** scan without a crash; the largest, Salt, takes about a minute.
  I read all 20 critical findings by hand: **none is a real vulnerability**, and 14 are plain false alarms. These projects also guided the
  noise fixes (93 critical findings before), so treat it as a volume check, not an accuracy claim: [LARGE.md](benchmark/results/LARGE.md).
- **`aiverify-learn`** asks a language model to label risky functions in libraries the scanner does not know. Only function
  names are sent, and a label can add a warning but never silence one. Use the result with `--rules FILE`: [docs/library-rules.md](docs/library-rules.md).
- **`--cache DIR`** makes repeat scans of an unchanged project about ten times faster.

## 🧪 Tests

    pip install -r requirements-dev.txt
    pytest

---
 

## 🧪 Example
 

    user_input = input()
    os.system(user_input)

👉 Detects **Command Injection**<br>👉 Suggests secure alternative
 
---
 

## 🚧 Upcoming Features
 

*   🔐 User Authentication (Login/Signup)
     
*   📊 User-specific History Tracking
     
*   🗄️ Database Integration (SQLite → PostgreSQL)
     
*   🌐 Deployment-ready backend
     
*   🧩 Multi-language support
     

---
 

## 💡 Why This Project is Unique
 
✔ Goes beyond syntax → understands **data flow**<br>✔ Combines **security analysis + automated repair**<br>✔ Detects real-world vulnerabilities<br>✔ Designed for scalability and future AI integration
 
---
 



## ⭐ Support
 
If you like this project:
 

*   ⭐ Star the repository
     
*   🍴 Fork it
     
*   🚀 Share it
     

---
 

## 🔥 Final Note
 
This is not just a bug detector.
 
👉 It is a **security-aware code intelligence system**.
