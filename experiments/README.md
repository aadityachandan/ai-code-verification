# Built, measured, not shipped

Three ideas that were built and measured. None beats what aiverify already does by enough, so none is part of it. The first two are aimed at
the same weakness: the scanner reports too much on large projects.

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

## A small model trained to write fixes

[`own_model/`](own_model/README.md) fine-tunes a model with half a billion parameters, using aiverify's checker as the teacher.

| Accepted fixes, up to four tries | 85 benchmark programs | 24 AI-written vulnerable programs, attacked for real |
|---|---|---|
| fix rules (one try) | 56 | 6 |
| untrained model | 21 | 2 |
| **trained model** | **52** | **8** |
| rules, then the trained model | 64 | 9 |

It learned a lot, but too many of its extra fixes are useless when a person reads them. The real gain was for the checker: the model found eight
kinds of bad fix that it accepted, and all eight are closed now.
