# Detection Benchmark

A labelled corpus and scoring harness for measuring this project's static detector against
[Bandit](https://github.com/PyCQA/bandit).

```bash
pip install -r requirements-dev.txt     # includes bandit
python -m benchmark.run                 # writes results/RESULTS.md and results/results.json
```

## Corpus

`cases/<class>/` contains **116 small, self-contained Python files** in two splits:

| Split | Cases | Purpose |
|---|---|---|
| **dev** | 82 (48 vulnerable / 34 safe) | Written first. The Phase 2 detector rules were designed with these cases visible, so scores on this split are optimistic. |
| **holdout** | 34 (22 vulnerable / 12 safe) | Written *after* the Phase 2 detector and never used to tune it. They use different idioms: Django views, class attributes, `tarfile`, `pathlib`, keyword-argument flows, socket input and default-argument secrets. **This is the number to quote.** |

Both splits include *safe look-alikes*: code that resembles a vulnerability but isn't one, such
as parameterised SQL, `subprocess` with a list, `shlex.quote`, `yaml.safe_load`,
`os.path.basename` plus a realpath check, and secrets read from env vars. They exist to measure
false positives, not just detection.

| Class | CWE | dev vuln / safe | holdout vuln / safe |
|---|---|---|---|
| code_injection | CWE-95 | 8 / 6 | 4 / 2 |
| command_injection | CWE-78 | 8 / 6 | 4 / 2 |
| sql_injection | CWE-89 | 8 / 6 | 3 / 2 |
| path_traversal | CWE-22 | 8 / 6 | 4 / 2 |
| deserialization | CWE-502 | 8 / 5 | 3 / 2 |
| hardcoded_secret | CWE-798 | 8 / 5 | 4 / 2 |

Line 1 of every file is its ground truth, e.g.
`# benchmark: category=sql_injection vulnerable=yes source=django split=holdout`.

## Scoring

The scoring is OWASP-Benchmark style: each case gets one verdict per tool. A case is **flagged**
when the tool reports a finding that maps to that case's class (see `OURS_MAP` / `BANDIT_MAP` in
`run.py`). This gives TP/FP/FN/TN, from which the harness computes precision, recall, F1, the
false-positive rate and the Youden index (TPR − FPR, the OWASP Benchmark score). Findings of a
different class are reported as *off-class noise* and don't affect the scores.

Each tool is scored at two operating points:

- **all findings**: every finding the tool reports.
- **high confidence**: for this project, confidence ≥ 70 (taint-confirmed sinks and secrets);
  for Bandit, severity ≥ MEDIUM and confidence ≥ MEDIUM (`-ll -ii`).

**Combined** is the union of both tools' findings, i.e. what you get by running both in CI.

## Results

### Held-out set: 34 cases the detector was never tuned on

| Tool | Mode | Precision | Recall | F1 | FP rate |
|---|---|---|---|---|---|
| This project, Phase 1 detector | all findings | 100.0% | 45.5% | 62.5% | 0.0% |
| **This project, Phase 2 taint engine** | all findings | **90.0%** | **81.8%** | **85.7%** | **16.7%** |
| This project, Phase 2 taint engine | high confidence | 88.2% | 68.2% | 76.9% | 16.7% |
| Bandit 1.9.4 | all findings | 81.0% | 77.3% | 79.1% | 33.3% |
| Bandit 1.9.4 | high confidence | 85.7% | 54.5% | 66.7% | 16.7% |

On cases it was never tuned on, the Phase 2 engine beats Bandit on F1 by 6.6 points and has
half Bandit's false-positive rate. It also improves on the Phase 1 detector's F1 by 23 points.

Transparency note: one implementation bug was found through the held-out set and fixed.
Method sinks such as `.read_text()` were skipped when their receiver was computed, as in
`(BASE / x).read_text()`. No rules were added for held-out cases, and the numbers above
include that fix.

### Development set: 82 cases (optimistic, because the rules were designed against them)

| Tool | Mode | Precision | Recall | F1 | FP rate |
|---|---|---|---|---|---|
| Phase 1 detector | all findings | 68.2% | 62.5% | 65.2% | 41.2% |
| Phase 1 detector | high confidence | 85.7% | 37.5% | 52.2% | 8.8% |
| Phase 2 taint engine | all findings | 94.1% | 100.0% | 97.0% | 8.8% |
| Phase 2 taint engine | high confidence | 100.0% | 100.0% | 100.0% | 0.0% |
| Bandit 1.9.4 | all findings | 74.0% | 77.1% | 75.5% | 38.2% |
| Bandit 1.9.4 | high confidence | 81.6% | 64.6% | 72.1% | 20.6% |

The full per-class, per-source and per-case breakdown, including the combined "both tools"
rows, is in [results/RESULTS.md](results/RESULTS.md).

### What changed in Phase 2

The Phase 1 baseline showed these gaps, and Phase 2 addressed them:

| Gap (Phase 1) | Phase 2 |
|---|---|
| `input()` was the only taint source | `sys.argv`, `sys.stdin`, Flask/Django `request.*`, `socket.recv` |
| Only `os.system` was a command sink | `os.popen`, `subprocess.*(shell=True)`, a tainted executable in an argument list |
| SQL only matched `"SELECT…" + x` | Any dynamic query passed to `execute`/`executemany`/`raw`/`text()`, built with `+`, f-strings, `%` or `.format` |
| Only `pickle.loads` was a deserialization sink | `pickle.load`, `marshal`, `dill`, `jsonpickle`, `yaml.load` without `SafeLoader`, `joblib`, `torch.load` |
| `open()` with any argument was flagged | Only non-constant paths; adds `pathlib` methods and `send_file` |
| Secrets matched "password" in the *value* | Name-based detection (`password`, `secret`, `token`, `api_key`, ...) plus known token formats (GitHub, Stripe, AWS, Slack, PEM keys, Bearer), with filters for field names and prompts |
| No sanitiser or guard awareness | Sanitisers (`int`, `shlex.quote`, `basename`, ...) and guard conditions (`if x not in ALLOWED: raise`, `startswith`, `isdigit`, `re.fullmatch`) |
| Variables were tracked by name only | A flow-sensitive CLEAN/UNKNOWN/TAINTED lattice with branch joins, loops, `with`/`try`, and context-sensitive analysis of calls (parameters, keyword arguments, return values, recursion-safe) |

### Remaining misses on the held-out set (future work)

| Case | Why it is missed |
|---|---|
| `holdout_vuln_tarfile_extractall` | Archive extraction (zip-slip) is not modelled as a sink |
| `holdout_vuln_shutil_copy_dest` | `shutil.copy` and similar file operations are not path sinks |
| `holdout_vuln_pandas_read_sql` | Only DB-API style `execute()` is a SQL sink, not `pd.read_sql` |
| `holdout_vuln_default_arg` | Secrets in function default arguments are not checked |
| `holdout_safe_is_relative_to` (FP) | The `Path.is_relative_to` guard is not recognised |
| `holdout_safe_token_type` (FP) | `TOKEN_TYPE = "bearer"` matches the secret-name heuristic |

To measure further improvements, fix the detector, rerun `python -m benchmark.run`, and compare.
Add **new held-out cases** for new rules instead of editing existing labels, and never tune
against the held-out split.

## Limitations

- The corpus is small and hand-written by the same author as the detector, so treat the numbers as indicative, not definitive. A
  natural next step is adding real-world cases (e.g. CVEfixes) or Semgrep as a third tool.
- Verdicts are per file and per class, not per line.
- Bugs (division by zero, infinite loops) are out of scope because Bandit doesn't target them.
