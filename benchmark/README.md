# Benchmarks

Test sets, scoring scripts and results. What each report measures and the command that regenerates it:
[docs/benchmarks.md](../docs/benchmarks.md).

| Path | Contents |
|---|---|
| `cases/` | 142 labelled files in 11 classes. Line 1 of each file is its label |
| `agent_cases/` | Programs that use language models |
| `badfix/` | Wrong and right fixes, to test the verifier |
| `realapps/` | Labels for three deliberately vulnerable apps |
| `realworld/` | Lists of real CVEs, and [the rules of the unseen test](realworld/UNSEEN.md) |
| `results/` | Generated reports |

## Rules

- `split=dev` cases were visible while the rules were written; `split=holdout` cases were not. Quote the held-out score.
- Safe look-alikes (bound SQL, `shlex.quote`, `yaml.safe_load`) are part of the set, so false alarms count.
- A case counts as flagged when the tool reports a finding of that case's class.
- Add new held-out cases for new rules. Do not edit existing labels or tune against the held-out split.
- The unseen CVEs have been scored. To measure later versions fairly, collect a new set.
