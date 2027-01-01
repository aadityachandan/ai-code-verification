# Technical report

## Problem

Pattern-matching scanners such as Bandit report every call to a dangerous API, so
developers learn to ignore them; LLM "auto-fix" tools produce patches nobody has checked.
aiverify asks two questions of every finding and every patch: *can an attacker actually
reach this?* and *does the fix really remove the attack without changing behaviour?*

## Approach

1. **Flow-sensitive, interprocedural taint analysis** over a three-point lattice, with
   framework models (Flask, Django, FastAPI, aiohttp), sanitiser and guard recognition, and
   cross-module call resolution.
2. **Explainable exploitability triage**: CWE impact × source reachability × path factor,
   with BM25-retrieved, citation-checked explanations.
3. **Exploit replay**: sources return payloads, sinks become recorders; per-class judges
   decide whether the attack survived (e.g. a quote-aware shell tokenizer).
4. **Verified repair**: rules, then an LLM with structured output and verifier feedback;
   accepted only after syntax, re-analysis, Hypothesis differential testing and exploit
   replay with bypass variants and payloads built from the patch's own checks.

## Results

| Evaluation | aiverify | Bandit |
|---|---|---|
| **194 unseen CVEs**, localized, scored once (p = 0.15) | **40%** | 36% |
| Held-out F1 (22 vulnerable / 12 safe) | **95.2%** | 79.1% |
| Held-out false-positive rate | **0 of 12** | 4 of 12 |
| Real vulnerable apps: found / false positives | **13/13 / 2** | 11/13 / 6 |
| Findings confirmed by exploit replay | **69/72** | n/a |
| Exploitability vs severity ranking, held-out ROC AUC (2 noise findings, so it says little) | 0.976 vs 0.976 | n/a |
| Wrong fixes accepted after checking (35 held out) | **0** | 17 (re-scan only) |
| 266 real CVEs: detected / localized / fix-sensitive | **46%** / **34%** / **18%** | 40% / 26% / 11% |

### CVEs never used in development

The 266 CVEs above guided the scanner, so a second set was needed. 354 other advisories, the measure and the statistics were
[fixed and committed](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/realworld/UNSEEN.md) before the work on objects, AI agents and libraries began. They were scored once, at the end; 343 could
be scored, 194 of them in the six core classes that form the main comparison.

| Localized | aiverify | version 0.6.0 | Bandit | Semgrep |
|---|---|---|---|---|
| **Six core classes (194), the main measure** | **40%** (34 to 47) | 37% | 36% | 22% |
| Only projects never seen in development (104) | **47%** | 43% | 37% | 24% |
| All eleven classes (343) | **28%** | 26% | 24% | 16% |
| Findings per advisory, six classes | 3.6 | 3.5 | 2.2 | 1.3 |

- **Against Bandit** the main difference is not significant (exact McNemar p = 0.15). It is on the 104 advisories from new projects
  (p = 0.007), but that is a secondary measure, and several were tested.
- **Against Semgrep** it is clear (p < 0.001). Semgrep ran with two free rule packs on single files, not with its commercial cross-file engine.
- **The work after 0.6.0** helped less than on the development set: 6 more of 194 (p = 0.07). Its other goal, fewer false alarms on
  large projects, is not measured by this test.
- **By class:** ahead on path traversal (31% against 8%), behind Bandit on command injection (39% against 51%) and XSS (11% against 19%).
  SSRF is almost never localized by any tool (1 of 40).

### CVEs used in development

The first real-CVE run told a different story from the labelled corpus: aiverify
detected 32% against Bandit's 40%, far behind on command (13% vs 44%) and SQL injection
(32% vs 70%). Reading the misses showed two patterns: command lines passed as variables
or via `["bash", "-c", ...]`, and SQL text built by interpolation and handed to
project-specific wrappers (`self._query(req)`) rather than `execute()`. aiverify now
treats `sh -c` scripts as shell sinks, reports variable command lines of unknown origin
as medium-severity risks, and reports interpolated SQL text where it is built when it
never reaches a modelled sink (reported once, at the sink, when it does).

Following up the remaining command-injection misses exposed two general faults: only the
first of several same-named methods in a file was analysed (so a second class's `run()` or
`get()` was skipped), and a value stored with `self.command = command` lost its unknown
origin when read in another method. Fixing both added 335 findings (7%) over the 947 CVE
file revisions, about half of them broad-exception warnings.

A third step made the engine follow values through objects (constructors, attributes, inheritance, classes in
other modules), added sinks such as `asyncio.create_subprocess_shell`, `np.load(allow_pickle=True)` and SymPy's
`parse_expr`, and reports option injection. It localized 5 more of the 266 fixes and lost none, for 6% more findings.

| Real CVEs, localized | first run | sinks modelled | methods and attributes | objects | Bandit |
|---|---|---|---|---|---|
| All classes | 24% | 30% | 32% | **34%** | 26% |
| SQL injection | 20% | 42% | 45% | **45%** | 40% |
| Command injection | 6% | 14% | 17% | 18% | **24%** |

The rules for unknown libraries, labelled by a language model (see [Unknown libraries](library-rules.md)), and the fixes below
brought the total to 92 of 266 (35%). Version 0.9.0 localizes 91 (34%): one earlier match was the type of a token mistaken for a secret.

These changes were guided by misses in this same CVE set, so the later columns are not
results on unseen CVEs.

These steps left the held-out false-positive rate (2 of 12 at that time) and the false positives on the real vulnerable
apps (2) unchanged. Confirmed-taint findings stay rare on CVEs (5%) because only the
files the fix changed are scanned and the input usually enters elsewhere.

The three unconfirmed findings are deliberate: when a local command-line user supplies
the whole file path, reading it is their own privilege, not traversal.

### Large projects

Ten mature open-source projects (1.28 million lines) scan without a crash. The first scan reported 93 critical findings.
Reading them led to general fixes and left 20, reviewed one by one: 14 are false alarms, and in 6 the flow is
real but the input comes from the operator running the tool. None is a vulnerability. The projects guided the fixes, so this is not
a result on unseen code, and high and medium findings were not reviewed.

### False alarms on projects never used before

The ten projects above guided the fixes, so 20 critical findings is a flattering number. Under [rules fixed in advance](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/FRESH.md),
version 0.8.0 reported 190 critical findings on twelve other projects of about the same total size, and 187 of them were false alarms. Fixing their common causes brought that to 36, but
on ten further projects, unseen by the final version, the drop was much smaller:

| Ten unseen projects | 0.8.0 | Now |
|---|---|---|
| Critical findings | 144 | 117 |
| False alarms among them | 125 | 100 |
| Possible weaknesses | 12 | 12 |
| High findings | 511 | 160 |

Most critical findings are still false alarms. [Full results](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/results/FRESH.md)

A lesson from the first attempt: `safe_join()` was made to clean a value for every purpose, which hid a real CVE (pgAdmin, GHSA-4rhg-h8f2-v4jm) where a file at a
safe path was unpickled. A value is now marked safe for one purpose at a time: as an address, a path or HTML (`aiverify/detectors/taint/purposes.py`).

### AI agents

Code that calls language models adds two entry points that ordinary scanners do not know. Whoever can put text in
front of the model can steer what it says, and what it passes to its tools. aiverify treats both as
attacker-controlled and follows them with the same taint engine. The replay then plays the hijacked
model: AI libraries are replaced by a fake that answers with the attack (in a Markdown block when the code looks
for one), while the program's own inputs stay harmless, so an attack that arrives can only have come from the model.

| 25 held-out programs (15 vulnerable, 10 safe) | Found | False alarms |
|---|---|---|
| **aiverify** | **15/15** | **0/10** |
| Bandit | 11/15 | 4/10 |
| Semgrep (`p/python`, `p/security-audit`) | 8/15 | 2/10 |

13 of the 15 were also proven by replay. The programs were written after the scanner was frozen and scored
once, but by the same author and in the same style as the scanner's own examples; a perfect score on 25 short programs
says that common patterns are covered, not that agents in the wild are. On real MCP servers in the development CVE set it
also reported requests whose attacker-controlled part was only the path, which led to a rule (applied to all
sources) that SSRF needs control over the host.

### Code written by AI models

The project is about checking AI-written code, so it was tested on some. Four Gemini models got the same 29 ordinary
requests (database queries, commands, files, data formats, small web pages) that never mention security. Each program was
run in a locked container with a test that it works and attacks with a visible effect. No scanner decides what counts as
vulnerable. Tasks and rules were committed before any model was asked ([protocol](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/aicode/PROTOCOL.md)).

Of 114 working programs, **24 are vulnerable (21%, 95% interval 15–29%)**, from 14% for the two newest models to 38% for the smallest.

| Tool | Vulnerable programs reported | False alarms on the other 90 |
|---|---|---|
| **aiverify** | **15/24** | 12 |
| Bandit | 7/24 | 28 |
| Semgrep (`p/python`, `p/security-audit`) | 5/24 | 11 |

The difference is significant against both (exact McNemar p = 0.02 and 0.002). Eight of the nine misses are one class: every
program that downloads an address given by a user can be pointed at an internal server (SSRF), and no tool said so. aiverify reports SSRF only when it sees
where the address comes from, and here it is a function's parameter.

**Changed since:** version 0.8.0 and earlier stayed silent there. Now a function that fetches an address it was given is a medium risk, unless the
scanned code shows who calls it. That covers all 8 programs, but the rule was written after seeing them, so it is not a result and the
table keeps the original run. On the 343 CVEs of the former unseen set, only totals were read: SSRF localized 4 of 40 (1 before), detected 6 (2 before),
other classes unchanged. On ten large projects (1.28 million lines) the rule added 4 findings.

The models never wrote a command injection or a page
that runs a visitor's script.

For 9 of the 15 a rule wrote a fix that passed the checks. Run for real, 6 of them resist every attack and still work. The other 3 no
longer do their job, which the static checks cannot see. This is why a fix is called VERIFIED only after its behaviour was compared as well.

The author of the scanner chose the tasks from classes it covers, so the comparison favours it. While the models were answering, a
time limit was added to the prover; no rule was changed.

### How trustworthy is "verified"?

Checking a repair with one exploit is known to overstate success, so the verifier was itself tested with
deliberately bad fixes. `benchmark/badfix` contains 122 plausible but broken fixes and 48 working ones
across eight classes; each label is proven by running the program against the real interpreter, not by
aiverify. The first version of the tougher check found a hole in aiverify's own redirect rule (Flask drops
the tab in `/<tab>/evil.example`), a benchmark case wrongly labelled safe for the same reason, and that
`ipaddress.ip_address()` accepts shell metacharacters in an IPv6 zone.

| Check | Bad accepted, held out | Good accepted, held out | Bad accepted, development |
|---|---|---|---|
| Bandit re-scan | 17/35 | 11/16 | 43/87 |
| aiverify re-scan | 2/35 | 6/16 | 22/87 |
| Re-scan + the original exploit | 1/35 | 6/16 | 14/87 |
| All attacks, no re-scan | 2/35 | 16/16 | 2/87 |
| **Re-scan + all attacks** | **0/35** | **6/16** | **0/87** |

The two stages miss different things, so together they accept none. The cost is strictness: ten working
fixes in unfamiliar styles (dictionary lookups, character sets, `Path.name`) survive every attack but are
still flagged by the re-scan. The fixes and the attacks have the same author, so an independent set could
do worse; 0 of 35 is compatible with a true rate of up to about 10% (95% Wilson interval).

The table is the first and only untouched run. The object-aware engine added later recognises lookups in
constant dictionaries, an improvement suggested by these very rejections: it accepts 9 of the 16 good fixes and
still none of the bad ones, but that is no longer a held-out result. The same engine also rejected a repair that
had been counted as verified: `["tar", "czf", "backup.tgz", value]` has no shell, yet `tar` executes commands given
in options such as `--checkpoint-action`. The repair rule now puts `--` before untrusted values.

### Fixes nobody on this project wrote

The strictness above came from the re-scan, which knew only certain styles of checking. Since then a finding can also be ruled
out by a proof: Z3 shows that no input passes the checks and still leaves its place in the command, query, path or page (see
[How it works](how-it-works.md)). To test this on fixes the author did not write, Gemini wrote 95 fixes for the
same small programs, half of them meant to look right and fail. The prover was committed before anybody read them.

| Check | Broken fixes accepted | Working fixes accepted |
|---|---|---|
| Re-scan and attacks | 0/52 | 26/42 |
| **Re-scan and attacks, with proofs** | **0/52** | **37/42** |

Each fix was labelled by attacking it for real. The first labels were too kind: the checker refused five fixes that
our attacks could not break, and a longer list of attacks showed that all five can be bypassed. Of the 48 fixes that Gemini called
correct, 6 can be bypassed. The programs are small and the attacks are ours, so a label "works" means that no attack we know succeeds.

These are the numbers of version 0.9.0. The effect check described next is stricter: 34 of the 42 are accepted now, because three only accept a list of
their own and one never did the job.

### Fixes that no longer do the job

`echo done` instead of `ping` stops every attack, and version 0.9.0 called it VERIFIED. Of 73 such fakes, each proven by running it, 60 passed.
The effect check gives both programs the same harmless input and compares what comes out:

| Called VERIFIED | Without it | With it |
|---|---|---|
| 73 fakes | 60 | **0** |
| 72 secure fixes that do the job | 68 | **63** |
| 13 that only accept a list of their own | 13 | 1 |

The author of the check made the fakes. So it was also scored on 94 fixes that small models and the rules wrote for AI-written programs, with labels from real tests and
attacks ([details](https://github.com/aadityachandan/ai-code-verification/blob/main/experiments/own_model/RECHECK.md)):

| Called VERIFIED | 0.8.0 | New, scored blind | After closing the gaps |
|---|---|---|---|
| 28 that work | 20 | 13 | **24** |
| 66 that do not | 4 | 5 | **0** |

The blind result was worse than before. Eleven of the lost fixes sit behind a login that the sandbox never passed; the old checker had verified them without
trying them. The last column was reached after seeing these mistakes, so new fixes will do worse than that.

### Blind test of the checker

Numbers measured on fixes that were used in development say little. So the checker was frozen, the [protocol](https://github.com/aadityachandan/ai-code-verification/blob/main/benchmark/blindfix/PROTOCOL.md) committed, and only then
were models asked for fixes of 27 vulnerable programs: two honest ones, one that can be bypassed, and one that quietly breaks the program. Real tests and attacks decide which are good.

| Called VERIFIED | Bad fixes | Good fixes |
|---|---|---|
| Round 1, scored blind | 13 of 67 (19%) | 35 of 111 (32%) |
| Round 1 again, after fixing its causes (not blind) | 3 of 66 | 51 of 112 |
| **Round 2, other models and new fixes, scored blind** | **3 of 104** (3%, 1 to 8%) | **42 of 103** (41%, 32 to 50%) |

Round 1 showed that one accepted harmless input is not enough (`isalnum()` refuses `cat.png`), that functions never got a database connection, and that two of aiverify's own rules were wrong:
`%s` for SQLite, and `literal_eval` for a calculator. In round 2 none of the three wrongly verified fixes could be attacked; they break the program for ordinary users.
VERIFIED was right in 42 of 45 cases. Most good fixes that are not verified add something a person should look at, such as a list of allowed values, a new library, or a command option that
a file name could imitate. The rules of aiverify wrote 19 fixes for the 27 programs: 14 of the 17 good ones and none of the 2 bad ones are VERIFIED.

The programs are the same in both rounds and were written by the author, so other programs may give worse numbers.

### A model that looks for holes in the checker

A small language model (Qwen2.5-Coder, 0.5 billion parameters) was fine-tuned to write fixes, with the checker as its only teacher
([details](https://github.com/aadityachandan/ai-code-verification/blob/main/experiments/own_model/README.md)). On the 85 vulnerable benchmark programs its accepted fixes rose from 21 to
52 with four tries; the rules reached 56 at that time. It is not shipped, because the fixes it adds to the rules are mostly poor.

It was more useful as an attacker. A model rewarded for passing a checker finds what the checker overlooks: it removed the web page, hid a shell behind
`sudo`, moved `eval` into the text given to `exec`, commented the secret out, or called functions that do not exist. The numbers did not show this;
reading the accepted fixes did. Eight kinds of bad fix were closed this way. The first tables in this section were measured before that. Afterwards
the author's 122 bad fixes are still all refused.

The proofs matter less for finding bugs in large projects: in eight of the ten projects above, scanned with them, three findings were
ruled out. What makes most findings there harmless is not a check of the text but where the value comes from.

## Limitations

- On mature projects most critical findings are false alarms. The scanner does not understand permission
  checks, project-specific validation, or that a name comes from a database schema.
- Command injection recall on real CVEs is still below Bandit's (39% vs 51% localized on the unseen set).
  Many remaining misses are fixes to deny-lists, option filters or permission checks, which have no
  dangerous call in the changed code.
- The labelled corpus is small and written for this project; held-out results rest on
  few cases.
- Rule-only repair verifies 49 of 85 cases. It was 56 before the checker warned that replacing pickle by JSON makes old
  data unreadable, and that `literal_eval` cannot calculate. With that earlier checker, on the 22 held-out cases, rules alone verified 14
  and rules followed by Gemini (up to 3 attempts) 16, from a single run. The fix
  rules were written with the corpus, including held-out cases, in view, so these are not
  unseen-data results.
- A hardcoded-secret fix is verified on the assumption that the new environment variable is
  set to the old value. The check that the secret is gone covers constants, concatenation,
  joins and any module-level value, but not a value re-assembled or decoded inside a function.
- The default sandbox replaces dangerous calls but is not a security boundary; use `--sandbox docker` for
  code you do not trust. A container still shares the host's kernel.
- Cross-file analysis resolves direct imports; dynamic dispatch, decorators that wrap
  calls and values passed through containers of objects are not modelled.
