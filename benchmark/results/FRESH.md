# False alarms on new projects

Protocol: [FRESH.md](../FRESH.md), committed before the changes and before any finding was read. Scans:
`python -m benchmark.fresh_projects DIR --save FILE [--second]`. Every critical finding of either version was read by hand, in a
shuffled list that did not say which version reported it.

## Second round: ten projects, 486,000 lines, unseen by the final version

| | 0.8.0 | Now |
|---|---|---|
| **Critical findings** | 144 | **117** |
| of these, false alarms | 125 | 100 |
| by design (the program is meant to do this for its user) | 7 | 5 |
| possible weaknesses | 12 | 12 |
| High findings | 511 | **160** |
| Medium findings | 1649 | 1745 |

So critical findings fell by 19% and high findings by 69%, and no possible weakness was lost. **Most critical findings are still false alarms (85%).**
The 12 possible weaknesses lie in three projects. They were judged by reading the code, not by running it, and are not described here.

A random sample of 40 high findings of version 0.8.0 contained no weakness. Of these, 18 are gone and 8 are medium now.

## First round: twelve projects, 1.24 million lines

| | 0.8.0 | First new version | Final version |
|---|---|---|---|
| **Critical findings** | 190 | 135 | 36 |
| of these, false alarms | 187 | 134 | 35 |
| by design | 2 | 0 | 0 |
| real weakness (in an example program) | 1 | 1 | 1 |
| High findings | 709 | 442 | 388 |

The first new version had not seen these projects. The final version was changed after reading their findings, so **36 is not a fair result**.
The second round is. The gap between the two (81% fewer against 19% fewer) shows how much a number measured on familiar projects flatters.

## Were real bugs lost?

On the 567 real CVEs of both older sets, where the scanner points into the function that was fixed:

| | 0.8.0 | Now |
|---|---|---|
| CVEs with any finding there | 168 | 170 |
| with a critical one | 31 | 30 |
| with a critical or high one | 152 | 148 |

Both sets have been used in development, so this only checks for losses. Exploit replay, the vulnerable apps, the wrong and right fixes
and rule repair are unchanged.

## What the false alarms had in common

- A record looked up by a key was treated as text written by the visitor.
- `url_has_allowed_host_and_scheme(url=...)`, `safe_join()` and `relative_to()` were not recognised everywhere.
- Text after `?` was thought to pick the site of a redirect.
- SQLAlchemy queries built by helper functions were taken for SQL text.
- Command-line arguments and findings without a known entry point were rated critical.

What remains is mostly checks the scanner does not understand: a pattern matched in another function, a helper that adds parameters to a safe
address, files whose names come from the program's own database.
