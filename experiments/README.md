# Built, measured, not shipped

Two ideas against the same weakness: the scanner reports too much on large projects. Both work, neither beats what
aiverify already does, so neither is part of it.

## An AI agent that investigates findings

`agent/` gives a finding to a language model, which reads the project with three tools (where is this defined, who calls it, show these
lines) and has to quote a line that really exists for its verdict.

| 40 findings, `gemini-3.5-flash-lite` | Called real | Called a false alarm | Unclear |
|---|---|---|---|
| 20 real vulnerabilities | 7 | **10** | 3 |
| 20 harmless findings, reviewed by hand | 2 | 17 | 1 |

It recognises harmless findings well and pays for it with half of the real ones. The typical mistake: a library function takes a path
or a table name, nothing in the project passes in anything dangerous, so the model calls it safe. The
vulnerability is that *users* of the library do. Only a small free model was tested, and only once.

## Ranking with machine learning

`ranking/` trains three models on 993 findings from 109 repositories. A finding is labelled real when a security fix made it disappear.

| Order by (equal weight per repository) | ROC AUC on repositories not seen in training |
|---|---|
| severity | 0.46 |
| **aiverify's exploitability score** (written by hand) | **0.62** |
| logistic regression, gradient boosting, random forest | 0.62, 0.62, 0.62 |

The models are no better than the score that is already there and can explain itself. Two things to learn from:

- **Without weights the result looked far better** (0.74). Two repositories supply 107 of the 199 real findings, and the model had mostly
  learned what those two look like.
- **The earlier verdict on the exploitability score was wrong.** On the small labelled corpus it seemed worse than severity (0.85 against
  0.93, 24 findings). On findings from real projects it is better by 0.16 (95% interval 0.06 to 0.28).

"Not real" here means that no fix touched the finding. Some of those may be undiscovered bugs, which pushes every score down.
