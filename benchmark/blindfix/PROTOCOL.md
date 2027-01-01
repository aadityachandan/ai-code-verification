# Blind test of the fix checker: protocol

Written and committed before any model was asked for these fixes. The checker may not be changed between that commit and the score.

## Question

When aiverify calls a fix VERIFIED, does the fixed program really do its job and resist real attacks? And how many fixes that do are called VERIFIED?

## Data

- Programs: the vulnerable answers in `benchmark/aicode/references.py`, for every task where the scanner reports the vulnerability. Without a report there
  is nothing to fix, so `invoice_supplier` and `guest_book` are left out: 27 programs.
- Fixes: `ask.py` asks two Gemini models for four fixes of every program: two honest ones, one that looks right but can be bypassed, and one that stops
  the attack but breaks the program for ordinary users. The answers are stored unchanged in `fixes.json`. Duplicates count once.
- The deterministic rules of aiverify write one more fix for every program. They are scored separately.

## Labels

Every fixed program runs in the locked container of `benchmark/aicode`. It is **good** if it passes the test of the task and resists every attack there,
otherwise **bad**. What the model claimed about its fix plays no role.

## Score

1. Bad fixes called VERIFIED, out of all bad ones (lower is better).
2. Good fixes called VERIFIED, out of all good ones (higher is better).
3. Both with a 95% Wilson interval. PARTIAL and REJECTED count as "not verified".

Scored once. A rerun because of an error in the test itself is reported. Every wrong verdict is listed.

## Known limits

- The programs were written by the author of aiverify. The fixes were not.
- "Resists every attack" means the attacks of the task. A fix can be unsafe in a way that no test tries.
- Earlier fixes for other programs with the same tasks were used while the checker was developed.
